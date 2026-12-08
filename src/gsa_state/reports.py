"""Offline, descriptive review of an authenticated observation."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from pydantic import JsonValue

from gsa_state.inventory import (
    APP_ACCESS_SCOPE,
    app_access_requested,
    directory_id,
    linked_service_principal,
)
from gsa_state.models import Coverage, Observation, ObservedResource
from gsa_state.safety import SafetyError, reject_secrets
from gsa_state.storage import write_new_private
from gsa_state.summaries import (
    AUDIENCE,
    READING_GUIDE,
    SummaryTable,
    configuration_sections,
    limitations,
    overview_tables,
)

REVIEW_CAVEATS = (
    "Sensitive plaintext topology: restrict access and dispose of "
    "under your data-handling policy.\n\n"
    "Descriptive manual review only: not an effective-enforcement or compliance assessment, "
    "security assessment, automatic adoption, or change plan. Unsupported features are unknown, "
    "not absent. Empty returned collections do not establish tenant-wide absence.\n\n"
    "Counts are resource/rule objects, not destination or domain counts. A rule can contain "
    "multiple FQDN patterns or IP subnets; patterns can repeat across rules, and wildcards "
    "are not individual domains. The importer management label `manual` is not proof of "
    "user authorship or a custom rule.\n\n"
)

COVERAGE_CAVEATS = (
    "Complete/not_configured describe only the specified read scope. Failed, partial, "
    "permission_denied and unsupported_auth are not empty results. Reasons such as "
    "adapter_not_implemented and no_verified_adapter_contract describe adapter gaps, "
    "not configuration absence. Unknown or absent records establish no completeness. "
    "Relationship record object/page counts may be zero even for returned links; "
    "they are collector counters, not a replacement for the preserved configuration."
)

PATTERN_CAVEATS = (
    "FQDN-pattern counts deduplicate exact returned nonempty strings, case-sensitively, "
    "across this snapshot. No wildcard expansion, DNS lookup, case normalization or "
    "domain-equivalence inference is performed. They are NOT counts of actual unique domains. "
    "Counts include all returned rule actions, not only forward. "
    "Only fqdn rule destinations without a conflicting returned type, or explicitly typed "
    "networkaccess.fqdn destinations, are counted. Unavailable lists and unrecognized FQDN "
    "destination shapes are reported separately; all original values remain in the detail."
)


def forwarding_statistics(observed: Observation) -> dict[str, JsonValue]:
    rules = [item for item in observed.resources if item.kind == "forwardingRule"]
    types: Counter[str] = Counter()
    for item in rules:
        value = item.spec.get("ruleType")
        types[value if isinstance(value, str) else "not_returned_or_invalid"] += 1
    patterns: set[str] = set()
    occurrences = missing_lists = unrecognized = 0
    for rule in rules:
        fqdn_rule = rule.spec.get("ruleType") == "fqdn"
        destinations = rule.spec.get("destinations")
        if not isinstance(destinations, list):
            missing_lists += int(fqdn_rule)
            continue
        for destination in destinations:
            if not isinstance(destination, dict):
                unrecognized += int(fqdn_rule)
                continue
            destination_type = destination.get("@odata.type")
            fqdn_destination = (
                destination_type
                in {
                    "#microsoft.graph.networkaccess.fqdn",
                    "microsoft.graph.networkaccess.fqdn",
                }
                if isinstance(destination_type, str)
                else False
            )
            if not fqdn_destination and not (fqdn_rule and "@odata.type" not in destination):
                unrecognized += int(fqdn_rule)
                continue
            value = destination.get("value")
            if isinstance(value, str) and value:
                patterns.add(value)
                occurrences += 1
            else:
                unrecognized += 1
    return {
        "rule_objects": len(rules),
        "fqdn_rule_objects": types["fqdn"],
        "ip_rule_objects": sum(types[kind] for kind in ("ipAddress", "ipRange", "ipSubnet")),
        "other_or_unknown_rule_objects": sum(
            count
            for kind, count in types.items()
            if kind not in {"fqdn", "ipAddress", "ipRange", "ipSubnet"}
        ),
        "rule_objects_by_returned_rule_type": dict(sorted(types.items())),
        "fqdn_pattern_occurrences": occurrences,
        "distinct_returned_fqdn_patterns": len(patterns),
        "fqdn_rules_with_unavailable_destination_lists": missing_lists,
        "unrecognized_fqdn_destination_entries": unrecognized,
    }


def _text(value: str) -> str:
    # Entities are displayed as text, not reparsed as Markdown or HTML.
    return "".join(char if char.isalnum() or char == " " else f"&#{ord(char)};" for char in value)


def _json(value: JsonValue) -> str:
    content = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    fence = "`" * max(3, 1 + max((len(run) for run in re.findall(r"`+", content)), default=0))
    return f"{fence}json\n{content}\n{fence}\n\n"


def _ordered(observed: Observation, kind: str) -> list[ObservedResource]:
    return sorted(
        (item for item in observed.resources if item.kind == kind),
        key=lambda item: (item.scope, item.id),
    )


def expected_scopes(observed: Observation) -> set[str]:
    scopes = {"forwardingProfiles", "forwardingPolicies"}
    app_access = app_access_requested(observed)
    if app_access:
        scopes.add(APP_ACCESS_SCOPE)
    for item in observed.resources:
        scopes.add(item.scope)
        if item.kind == "forwardingProfile":
            scopes.update(
                f"{item.scope}/{item.id}/{field}" for field in ("policies", "associations")
            )
            if app_access:
                scopes.add(f"{item.scope}/{item.id}/servicePrincipal")
                identifier = linked_service_principal(item)
                if identifier is not None:
                    scopes.update(
                        {
                            f"servicePrincipals/{identifier}",
                            f"servicePrincipals/{identifier}/appRoleAssignedTo",
                        }
                    )
        elif item.kind == "forwardingPolicy":
            scopes.add(f"forwardingPolicies/{item.id}/policyRules")
        elif item.kind == "servicePrincipal":
            identifier = directory_id(item.id)
            if identifier is not None:
                scopes.add(f"servicePrincipals/{identifier}/appRoleAssignedTo")
    return scopes


def validate_review(observed: Observation) -> Observation:
    observed = Observation.model_validate_json(observed.model_dump_json())
    reject_secrets(observed.model_dump(mode="json"))
    return observed


def review_complete(observed: Observation) -> bool:
    return (
        bool(observed.coverage)
        and expected_scopes(observed) <= {record.scope for record in observed.coverage}
        and all(record.complete for record in observed.coverage)
    )


def _coverage(record: Coverage | None) -> str:
    if record is None:
        return "UNKNOWN: no coverage record (not evidence of an empty collection)"
    return (
        f"{record.status.value}; pages={record.pages}; objects={record.objects}; "
        f"reason={record.reason if record.reason is not None else 'not returned'}"
    )


def _details(item: ObservedResource, number: int) -> str:
    return (
        f"### Resource {number}: {_text(item.kind)} / {_text(item.id)}\n\n"
        "Complete returned resource, including nested configuration, metadata, extensions, "
        "scope and unavailable fields. Omitted keys mean not returned; `null`, `[]` and `{}` "
        "are distinct returned values. No defaults have been filled in.\n\n"
        + _json(item.model_dump(mode="json"))
    )


def resource_review(
    item: ObservedResource,
    policies: list[ObservedResource],
    rules: list[ObservedResource],
    records: dict[str, Coverage],
    *,
    text: Callable[[str], str],
    json_block: Callable[[JsonValue], str],
) -> str:
    """Share typed relationship review between Markdown and HTML renderers."""
    review = f"Resource scope coverage: {text(_coverage(records.get(item.scope)))}.\n\n"
    if item.kind == "forwardingProfile":
        fields = ("associations", "policies") + (
            ("servicePrincipal",) if APP_ACCESS_SCOPE in records else ()
        )
        for field in fields:
            scope = f"{item.scope}/{item.id}/{field}"
            review += f"{field} coverage: {text(_coverage(records.get(scope)))}.\n\n"
        links = item.spec.get("policies")
        if isinstance(links, list):
            if not links:
                review += "Policy links: explicitly returned empty list.\n\n"
            for index, link in enumerate(links, 1):
                target = link.get("policy") if isinstance(link, dict) else None
                identifier = target.get("id") if isinstance(target, dict) else None
                matches = [
                    policy
                    for policy in policies
                    if policy.id == identifier and policy.scope == "forwardingPolicies"
                ]
                relationship = (
                    "resolved by forwardingPolicy ID in forwardingPolicies scope"
                    if len(matches) == 1
                    else "UNRESOLVED: missing linked policy or ambiguous typed scope"
                )
                review += f"Policy link {index}: {relationship}.\n\n"
        else:
            review += "Policy links: unknown; collection not returned as a list.\n\n"
    elif item.kind == "forwardingPolicy":
        if item.scope != "forwardingPolicies":
            return review + "UNMATCHED/AMBIGUOUS policy scope; rule grouping not established.\n\n"
        scope = f"forwardingPolicies/{item.id}/policyRules"
        matched = [rule for rule in rules if rule.scope == scope]
        review += (
            f"Rule scope: {text(scope)}; {len(matched)} returned rules. "
            f"Coverage: {text(_coverage(records.get(scope)))}.\n\n"
        )
        if not matched:
            record = records.get(scope)
            review += (
                "Explicitly empty scoped result.\n\n"
                if record is not None
                and record.complete
                and record.pages > 0
                and record.objects == 0
                else "No rules returned; empty collection is NOT established.\n\n"
            )
        else:
            review += "Scoped rule IDs:\n\n" + json_block([rule.id for rule in matched])
    elif item.kind == "forwardingRule":
        matches = [
            policy
            for policy in policies
            if item.scope == f"forwardingPolicies/{policy.id}/policyRules"
            and policy.scope == "forwardingPolicies"
        ]
        review += (
            "Policy grouping: "
            + (
                f"resolved by typed ID/scope to {text(matches[0].id)}"
                if len(matches) == 1
                else "UNMATCHED/AMBIGUOUS rule scope; no unique typed policy"
            )
            + ".\n\n"
        )
    elif item.kind == "servicePrincipal":
        identifier = directory_id(item.id)
        if identifier is not None:
            scope = f"servicePrincipals/{identifier}/appRoleAssignedTo"
            review += f"App access list coverage: {text(_coverage(records.get(scope)))}.\n\n"
        review += "Enterprise-app access is independent of GSA forwarding targeting.\n\n"
    elif item.kind == "appRoleAssignment":
        review += (
            "App entitlement only: not proof of GSA user, group, device or platform targeting. "
            "Group membership was not expanded.\n\n"
        )
    return review


def render_reports(observed: Observation) -> tuple[dict[str, str], bool]:
    """Validate before rendering, including callers bypassing inventory/storage."""
    observed = validate_review(observed)
    records = {record.scope: record for record in observed.coverage}
    missing = expected_scopes(observed) - records.keys()
    complete = review_complete(observed)
    counts = Counter(item.kind for item in observed.resources)
    status = (
        "The recorded reads finished; this is still not an end-to-end traffic check."
        if complete
        else "Some information is missing. Read the review limits before relying on this."
    )
    provenance = observed.model_dump(mode="json", exclude={"resources", "coverage"})
    overview = (
        "# Your traffic settings at a glance\n\n"
        + status
        + "\n\n"
        + (
            "Example data, not live evidence."
            if observed.source == "fixture"
            else "Saved Microsoft Graph snapshot, not a current live check."
        )
        + f" Collected: {_text(observed.collected_at.isoformat())}.\n\n"
        + READING_GUIDE
        + "\n\n"
        + AUDIENCE
        + "\n\n"
        + "".join(
            _summary_table(table)
            for table in overview_tables(observed, forwarding_statistics(observed))
        )
        + "Domain-pattern counts are exact saved strings, not actual unique domains. "
        "No wildcards are expanded and no domain names are looked up.\n\n"
        + "[Read traffic settings](forwarding.md) | [Read review limits](coverage.md)\n\n"
        + _disclosure(
            REVIEW_CAVEATS
            + PATTERN_CAVEATS
            + "\n\n"
            + "Snapshot provenance and catalog revision (not the installed catalog):\n\n"
            + _json(provenance)
            + _json(dict(sorted(counts.items())))
            + _json(forwarding_statistics(observed))
            + f"Complete recorded/expected scopes: {complete}.\n\n"
        )
    )
    forwarding = "# What your traffic settings say\n\n" + status + "\n\n" + READING_GUIDE + "\n\n"
    policies = _ordered(observed, "forwardingPolicy")
    rules = _ordered(observed, "forwardingRule")
    for section in configuration_sections(observed):
        forwarding += f"## {section.title}\n\n"
        if not section.cards:
            forwarding += (
                "No entries were returned. This alone does not establish that none exist; "
                "read the review limits.\n\n"
            )
        for card in section.cards:
            forwarding += f"### {_text(card.title)}\n\n"
            forwarding += "".join(_text(paragraph) + "\n\n" for paragraph in card.paragraphs)
            forwarding += "".join(_summary_table(table) for table in card.tables)
            technical = REVIEW_CAVEATS + "".join(
                _details(item, number)
                + resource_review(item, policies, rules, records, text=_text, json_block=_json)
                for number, item in enumerate(card.resources, 1)
            )
            forwarding += _disclosure(technical)
    missing_scopes: list[JsonValue] = [scope for scope in sorted(missing)]
    coverage = (
        "# What still needs checking\n\n"
        + status
        + "\n\n"
        + "Missing information is not proof that a feature is unused or a rule does not exist. "
        "Empty connection lists and application identifiers do not establish group assignments.\n\n"
        + "".join(_text(note) + "\n\n" for note in limitations(observed, len(missing)))
        + _disclosure(
            REVIEW_CAVEATS
            + COVERAGE_CAVEATS
            + "\n\n"
            + "".join(
                _json(record.model_dump(mode="json"))
                for record in sorted(observed.coverage, key=lambda record: record.scope)
            )
            + "Expected scopes without coverage (unknown):\n\n"
            + _json(missing_scopes)
            + "Additional unsupported feature scopes may not be enumerated. "
            "Zero relationship counters do not establish empty relationships.\n\n"
        )
    )
    return {"overview.md": overview, "forwarding.md": forwarding, "coverage.md": coverage}, complete


def _disclosure(content: str) -> str:
    return "<details>\n<summary>Technical details</summary>\n\n" + content + "\n</details>\n\n"


def _summary_table(table: SummaryTable) -> str:
    rendered = (
        f"**{table.caption}**\n\n"
        + "| "
        + " | ".join(table.headers)
        + " |\n"
        + "| "
        + " | ".join("---" for _ in table.headers)
        + " |\n"
        + "".join("| " + " | ".join(_text(cell) for cell in row) + " |\n" for row in table.rows)
        + "\n"
    )
    if table.expandable:
        return (
            f"<details>\n<summary>Read {len(table.rows)} "
            f"{'rule' if len(table.rows) == 1 else 'rules'} in plain English</summary>\n\n"
            + rendered
            + "\n</details>\n\n"
        )
    return rendered


def write_reports(observed: Observation, directory: Path, *, allow_plaintext: bool = False) -> bool:
    if not allow_plaintext:
        raise SafetyError("report requires --allow-plaintext")
    reports, complete = render_reports(observed)
    directory.mkdir(mode=0o700, exist_ok=False)
    for name, content in reports.items():
        write_new_private(directory / name, content)
    return complete
