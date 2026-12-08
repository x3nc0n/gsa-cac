"""Deterministic explanations of saved forwarding settings, not effective traffic."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

from pydantic import JsonValue

from gsa_state.inventory import (
    app_access_requested,
    directory_id,
    linked_service_principal,
)
from gsa_state.models import Observation, ObservedResource

AUDIENCE = "Who receives this? Group/user targeting was not captured in this snapshot."
READING_GUIDE = (
    "These are saved settings, not a check of live traffic or effective enforcement. "
    "A profile or connection being on does not prove end-to-end traffic handling.\n\n"
    "The order shown is for reading, not the order traffic is evaluated. "
    "Missing priority is unknown. Rule counts are not destination or domain counts. "
    "A rule can contain several domain patterns or IP networks; "
    "wildcards are not individual domains, and patterns can repeat across rules.\n\n"
    "This review contains sensitive configuration. Restrict access and dispose of it "
    "under your data-handling policy."
)
_PURPOSES = {
    "m365": "Microsoft 365 traffic",
    "internet": "Internet traffic",
    "private": "Private application traffic",
    "entra": "Microsoft Entra service traffic",
}
_KINDS = {
    "forwardingProfile": "profile",
    "forwardingPolicy": "policy",
    "forwardingRule": "rule",
}


@dataclass(frozen=True)
class SummaryTable:
    caption: str
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    expandable: bool = False


@dataclass(frozen=True)
class SummaryCard:
    title: str
    paragraphs: tuple[str, ...]
    resources: tuple[ObservedResource, ...]
    tables: tuple[SummaryTable, ...] = ()


@dataclass(frozen=True)
class SummarySection:
    title: str
    cards: tuple[SummaryCard, ...]


def _ordered(observed: Observation, kind: str) -> list[ObservedResource]:
    return sorted(
        (item for item in observed.resources if item.kind == kind),
        key=lambda item: (item.scope, item.id),
    )


def labels(observed: Observation) -> dict[tuple[str, str], str]:
    result: dict[tuple[str, str], str] = {}
    counts: Counter[str] = Counter()
    for item in sorted(observed.resources, key=lambda item: (item.kind, item.scope, item.id)):
        counts[item.kind] += 1
        name = _display_name(
            item.spec.get("displayName" if item.kind == "servicePrincipal" else "name"),
            item.id,
        )
        result[(item.kind, item.id)] = (
            name
            if name is not None
            else f"Unnamed {_KINDS.get(item.kind, 'saved item')} {counts[item.kind]}"
        )
    return result


def _display_name(value: JsonValue, identifier: JsonValue) -> str | None:
    return (
        value
        if isinstance(value, str)
        and value.strip()
        and value != identifier
        and not re.fullmatch(r"[{]?[0-9a-fA-F-]{32,38}[}]?", value.strip())
        else None
    )


def switch(setting: dict[str, JsonValue]) -> str:
    if "state" not in setting:
        return "On/off setting not captured"
    value = setting["state"]
    if value == "enabled":
        return "On in this snapshot"
    if value == "disabled":
        return "Off in this snapshot"
    if value is None:
        return "On/off setting returned without a value"
    return "On/off setting not recognized; see technical details"


def purpose(item: ObservedResource) -> str:
    if "trafficForwardingType" not in item.spec:
        return "Traffic purpose not captured"
    value = item.spec["trafficForwardingType"]
    if value is None:
        return "Traffic purpose returned without a value"
    if isinstance(value, str):
        return _PURPOSES.get(value, "Traffic purpose not recognized; see technical details")
    return "Traffic purpose not recognized; see technical details"


def action(rule: ObservedResource) -> str:
    if "action" not in rule.spec:
        return "Traffic action not captured"
    value = rule.spec["action"]
    if value == "forward":
        return "Send matching traffic through Global Secure Access"
    if value == "bypass":
        return "Leave matching traffic unforwarded by this rule (bypass, not a block)"
    if value is None:
        return "Traffic action returned without a value"
    return "Traffic action not recognized; see technical details"


def _destination(value: JsonValue, rule_type: JsonValue) -> str:
    if not isinstance(value, dict):
        return "Unrecognized destination; see technical details"
    destination_type = value.get("@odata.type")
    if "@odata.type" in value:
        if not isinstance(destination_type, str):
            return "Unrecognized destination type; see technical details"
        prefix = destination_type.removeprefix("#")
        if not prefix.startswith("microsoft.graph.networkaccess."):
            return "Unrecognized destination type; see technical details"
        kind: JsonValue = prefix.removeprefix("microsoft.graph.networkaccess.")
    else:
        kind = rule_type
    names = {
        "fqdn": "Domain pattern",
        "url": "Web address pattern",
        "ipAddress": "IP address",
        "ipSubnet": "IP network",
    }
    if kind == "ipRange":
        begin, end = value.get("beginAddress"), value.get("endAddress")
        if isinstance(begin, str) and begin and isinstance(end, str) and end:
            return f"IP range: {begin} to {end}"
        return "IP range endpoints not fully captured; see technical details"
    label = names.get(kind) if isinstance(kind, str) else None
    if label is None:
        return "Destination type not captured or not recognized; see technical details"
    if "value" not in value:
        return f"{label} value not captured"
    target = value["value"]
    if target is None:
        return f"{label} returned without a value"
    if not isinstance(target, str) or not target:
        return f"{label} value not recognized; see technical details"
    return f"{label}: {target}"


def matching(rule: ObservedResource) -> str:
    if "destinations" not in rule.spec:
        destinations = "Destinations not captured"
    elif rule.spec["destinations"] is None:
        destinations = "Destinations returned without a value"
    elif rule.spec["destinations"] == []:
        destinations = "No destination entries returned; this does not mean match all"
    elif isinstance(rule.spec["destinations"], list):
        destinations = "; ".join(
            _destination(value, rule.spec.get("ruleType")) for value in rule.spec["destinations"]
        )
    else:
        destinations = "Destinations not recognized; see technical details"
    protocol = rule.spec.get("protocol")
    if "protocol" not in rule.spec:
        transport = "Protocol not captured"
    elif protocol is None:
        transport = "Protocol returned without a value"
    elif isinstance(protocol, str) and protocol.lower() in {"tcp", "udp", "icmp"}:
        transport = protocol.upper()
    else:
        transport = "Protocol not recognized; see technical details"
    ports = rule.spec.get("ports")
    if "ports" not in rule.spec:
        port_text = "Ports not captured"
    elif ports is None:
        port_text = "Ports returned without a value"
    elif ports == []:
        port_text = "No port entries returned; this does not mean all ports"
    elif isinstance(ports, list):
        values = [
            str(port)
            if (
                isinstance(port, int)
                and not isinstance(port, bool)
                and 0 <= port <= 65535
                or isinstance(port, str)
                and re.fullmatch(r"\d+(?:-\d+)?", port)
            )
            else "Unrecognized port entry (see technical details)"
            for port in ports
        ]
        port_text = "Ports: " + ", ".join(values)
    else:
        port_text = "Ports not recognized; see technical details"
    return f"{destinations}. {transport}. {port_text}."


def rule_table(
    rules: list[ObservedResource],
    names: dict[tuple[str, str], str],
) -> SummaryTable:
    rows = []
    for rule in rules:
        priority = rule.spec.get("priority")
        order = (
            f"Reported priority {priority}"
            if isinstance(priority, int) and not isinstance(priority, bool)
            else "Evaluation priority not captured or not recognized"
        )
        rows.append(
            (
                names[(rule.kind, rule.id)],
                action(rule),
                matching(rule),
                f"{switch(rule.spec)}. {order}.",
            )
        )
    return SummaryTable(
        "What the saved rules say",
        ("Rule", "Configured action", "What it matches", "Switch and order"),
        tuple(rows),
        expandable=True,
    )


def _ownership(item: ObservedResource) -> str:
    if item.management == "microsoft":
        return "The importer marks this as Microsoft-managed; this is not an authorship audit."
    if item.management == "repo":
        return "Marked repository-managed; this snapshot does not prove deployment or authorship."
    return "The importer's manual label does not establish who created or owns this configuration."


def _platforms(item: ObservedResource) -> str:
    platforms = item.spec.get("platforms")
    if "platforms" not in item.spec:
        return "Device platform restrictions were not captured."
    if platforms is None:
        return "The device platform setting was returned without a value."
    if platforms == []:
        return "No platform entries were returned; this does not establish that all devices apply."
    known = {"windows": "Windows", "macOS": "macOS", "ios": "iOS", "android": "Android"}
    if isinstance(platforms, list):
        shown = [
            known.get(value, "Unrecognized platform (see technical details)")
            if isinstance(value, str)
            else "Unrecognized platform (see technical details)"
            for value in platforms
        ]
        return "Listed device platforms: " + ", ".join(shown) + "."
    return "The device platform setting could not be translated; see technical details."


def _app_access_cards(
    observed: Observation,
    profiles: list[ObservedResource],
    names: dict[tuple[str, str], str],
) -> tuple[tuple[SummaryCard, ...], set[tuple[str, str]]]:
    if not app_access_requested(observed):
        return (), set()
    linked: dict[str, list[str]] = {}
    for profile in profiles:
        identifier = linked_service_principal(profile)
        if identifier is not None:
            linked.setdefault(identifier, []).append(names[(profile.kind, profile.id)])
    cards = []
    consumed: set[tuple[str, str]] = set()
    records = {record.scope: record for record in observed.coverage}
    for number, (identifier, profile_names) in enumerate(sorted(linked.items()), 1):
        item_scope = f"servicePrincipals/{identifier}"
        assignment_scope = f"{item_scope}/appRoleAssignedTo"
        apps = [
            item
            for item in observed.resources
            if item.kind == "servicePrincipal"
            and directory_id(item.id) == identifier
            and item.scope == item_scope
        ]
        app = apps[0] if len(apps) == 1 else None
        assignments = sorted(
            (
                item
                for item in observed.resources
                if item.kind == "appRoleAssignment" and item.scope == assignment_scope
            ),
            key=lambda item: item.id,
        )
        title = (
            _display_name(app.spec.get("displayName"), app.id) if app is not None else None
        ) or f"Linked enterprise app {number}"
        required = app.spec.get("appRoleAssignmentRequired") if app is not None else None
        if required is True:
            requirement = (
                "This enterprise app requires an app assignment for access. "
                "Other access conditions may still apply."
            )
        elif required is False:
            requirement = (
                "This enterprise app does not require an app assignment for access. "
                "Listed assignments are not an exhaustive audience."
            )
        elif app is not None and "appRoleAssignmentRequired" in app.spec and required is None:
            requirement = "Whether the app requires an assignment was returned without a value."
        else:
            requirement = "Whether the app requires an assignment was not captured or recognized."
        record = records.get(assignment_scope)
        if record is None:
            result = "App access was not captured; a missing list is not an empty list."
        elif record.complete and record.pages > 0 and record.objects == len(assignments):
            result = (
                f"The app-access list was read: {len(assignments)} entries returned."
                if assignments
                else "The app-access list was read and returned empty. "
                "This does not mean nobody receives GSA traffic."
            )
        else:
            problem = (
                "access was refused"
                if record.status.value == "permission_denied"
                else "the read was incomplete or could not be confirmed"
            )
            result = f"App access is incomplete: {problem}. This is not an empty-list result."
        rows = []
        for assignment in assignments:
            if directory_id(assignment.spec.get("resourceId")) != identifier:
                rows.append(("Unverified app-access entry", "App link not established"))
                continue
            principal_name = _display_name(
                assignment.spec.get("principalDisplayName"), assignment.spec.get("principalId")
            )
            principal_type = assignment.spec.get("principalType")
            kind = (
                {"User": "User", "Group": "Group", "ServicePrincipal": "Application"}.get(
                    principal_type, "Recipient type not recognized"
                )
                if isinstance(principal_type, str)
                else "Recipient type not captured"
            )
            rows.append((principal_name or "Recipient name not captured", kind))
        resources = (*apps, *assignments)
        consumed.update((item.kind, item.id) for item in resources)
        cards.append(
            SummaryCard(
                title,
                (
                    "App connected in the saved references to: " + "; ".join(profile_names) + ".",
                    requirement,
                    result,
                    "These are enterprise-app access entries, not effective GSA traffic "
                    "assignments. They do not establish which users, devices or platforms "
                    "receive a forwarding profile. Group membership was not expanded, and "
                    "recent assignment changes may not yet be reflected.",
                ),
                resources,
                (
                    SummaryTable(
                        "Recorded app recipients (not traffic targeting)",
                        ("Recipient", "Kind of recipient"),
                        tuple(rows),
                    ),
                )
                if rows
                else (),
            )
        )
    return tuple(cards), consumed


def configuration_sections(observed: Observation) -> list[SummarySection]:
    names = labels(observed)
    profiles = _ordered(observed, "forwardingProfile")
    policies = _ordered(observed, "forwardingPolicy")
    rules = _ordered(observed, "forwardingRule")
    valid_policies = {item.id: item for item in policies if item.scope == "forwardingPolicies"}
    links: dict[str, list[tuple[ObservedResource, dict[str, JsonValue]]]] = {}
    app_cards, consumed_apps = _app_access_cards(observed, profiles, names)
    profile_cards = []
    for profile in profiles:
        connections = []
        returned = profile.spec.get("policies")
        if isinstance(returned, list):
            for link in returned:
                target = link.get("policy") if isinstance(link, dict) else None
                identifier = target.get("id") if isinstance(target, dict) else None
                policy = valid_policies.get(identifier) if isinstance(identifier, str) else None
                if policy is not None and isinstance(link, dict):
                    connections.append((names[(policy.kind, policy.id)], switch(link)))
                    links.setdefault(policy.id, []).append((profile, link))
                else:
                    connections.append(
                        (
                            "A linked policy could not be matched to the saved policy list",
                            switch(link) if isinstance(link, dict) else "Connection not recognized",
                        )
                    )
            link_note = (
                "The saved list contains no policy connections; this does not establish "
                "default traffic handling."
                if not returned
                else "Policy connections below have their own on/off settings."
            )
        elif returned is None and "policies" in profile.spec:
            link_note = "The policy connection list was returned without a value."
        else:
            link_note = "The policy connection list was not captured or could not be translated."
        profile_cards.append(
            SummaryCard(
                names[(profile.kind, profile.id)],
                (
                    f"Purpose: {purpose(profile)}. Profile switch: {switch(profile.spec)}.",
                    _platforms(profile),
                    link_note,
                    AUDIENCE,
                    "Empty association lists, assignment settings or application identifiers "
                    "do not "
                    "establish that nobody or everybody is assigned.",
                    (
                        "Recorded enterprise-app access is shown separately below; "
                        "it does not establish traffic targeting."
                        if app_access_requested(observed)
                        and linked_service_principal(profile) is not None
                        else "Enterprise-app recipients were not captured for this profile."
                    ),
                    _ownership(profile),
                ),
                (profile,),
                (
                    SummaryTable(
                        "Connected policies", ("Policy", "Connection switch"), tuple(connections)
                    ),
                )
                if connections
                else (),
            )
        )
    policy_cards = []
    assigned: set[str] = set()
    for policy in policies:
        matched = [
            rule
            for rule in rules
            if policy.scope == "forwardingPolicies"
            and rule.scope == f"forwardingPolicies/{policy.id}/policyRules"
        ]
        assigned.update(rule.id for rule in matched)
        actions: Counter[str] = Counter()
        for rule in matched:
            value = rule.spec.get("action")
            actions[value if isinstance(value, str) else "not_captured"] += 1
        if matched:
            parts = [
                f"{actions['forward']} "
                f"{'rule sends' if actions['forward'] == 1 else 'rules send'} "
                "matching traffic through Global Secure Access",
                f"{actions['bypass']} "
                f"{'rule leaves' if actions['bypass'] == 1 else 'rules leave'} "
                "matching traffic unforwarded by that rule "
                "(bypass, not a block)",
            ]
            unknown = len(matched) - actions["forward"] - actions["bypass"]
            if unknown:
                parts.append(
                    f"{unknown} {'rule has an action' if unknown == 1 else 'rules have actions'} "
                    "that could not be translated"
                )
            behavior = f"Of {len(matched)} saved rules: " + "; ".join(parts) + "."
        else:
            record = next(
                (
                    record
                    for record in observed.coverage
                    if record.scope == f"forwardingPolicies/{policy.id}/policyRules"
                ),
                None,
            )
            empty = (
                policy.scope == "forwardingPolicies"
                and record is not None
                and record.complete
                and record.pages > 0
                and record.objects == 0
            )
            behavior = (
                "The rule list was read and returned empty; "
                "this does not establish default handling."
                if empty
                else "No rules were returned for this policy; "
                "an empty rule list has not been established."
            )
        policy_connections = tuple(
            (
                names[(profile.kind, profile.id)],
                f"Profile: {switch(profile.spec)}. Connection: {switch(link)}.",
            )
            for profile, link in links.get(policy.id, [])
        )
        paragraphs: tuple[str, ...] = (
            f"Purpose: {purpose(policy)}. Policy switch: {switch(policy.spec)}.",
            behavior,
            "Potential audience comes through connected profiles, not direct group assignment "
            "on this policy. " + AUDIENCE,
            "Connections do not prove that these rules are applied to a person, "
            "device or live flow.",
        )
        if not policy_connections:
            paragraphs += (
                "No connected profile was returned for this policy; whether it is used is unknown.",
            )
        policy_cards.append(
            SummaryCard(
                names[(policy.kind, policy.id)],
                paragraphs,
                (policy, *matched),
                (
                    (
                        SummaryTable(
                            "Connected profiles", ("Profile", "Saved switches"), policy_connections
                        ),
                    )
                    if policy_connections
                    else ()
                )
                + ((rule_table(matched, names),) if matched else ()),
            )
        )
    orphan_cards = tuple(
        SummaryCard(
            names[(rule.kind, rule.id)],
            ("This rule could not be connected to a saved policy. Its use is unknown.",),
            (rule,),
            (rule_table([rule], names),),
        )
        for rule in rules
        if rule.id not in assigned
    )
    others = tuple(
        SummaryCard(
            names[(item.kind, item.id)],
            ("This saved item has no supported plain-language translation yet.",),
            (item,),
        )
        for item in sorted(observed.resources, key=lambda item: (item.kind, item.scope, item.id))
        if item.kind not in _KINDS and (item.kind, item.id) not in consumed_apps
    )
    return [
        SummarySection("Traffic profiles", tuple(profile_cards)),
        SummarySection("Traffic policies", tuple(policy_cards)),
        *(
            [SummarySection("Enterprise-app access (not traffic targeting)", app_cards)]
            if app_cards
            else []
        ),
        *(
            [SummarySection("Rules without a matching policy", orphan_cards)]
            if orphan_cards
            else []
        ),
        *([SummarySection("Other saved information", others)] if others else []),
    ]


def overview_tables(
    observed: Observation,
    statistics: dict[str, JsonValue],
) -> tuple[SummaryTable, ...]:
    names = labels(observed)
    return (
        SummaryTable(
            "Traffic profiles at a glance",
            ("Profile", "Purpose", "Profile switch"),
            tuple(
                (names[(item.kind, item.id)], purpose(item), switch(item.spec))
                for item in _ordered(observed, "forwardingProfile")
            ),
        ),
        SummaryTable(
            "Rules and domain patterns",
            ("What was saved", "Count"),
            tuple(
                (label, str(statistics[key]))
                for key, label in (
                    ("rule_objects", "Traffic rules"),
                    ("fqdn_rule_objects", "Rules for domain name patterns"),
                    ("ip_rule_objects", "Rules for IP addresses or networks"),
                    ("other_or_unknown_rule_objects", "Rules with other or unknown matching types"),
                    ("distinct_returned_fqdn_patterns", "Distinct domain-pattern strings"),
                )
            ),
        ),
    )


def limitations(observed: Observation, missing: int) -> list[str]:
    counts: Counter[str] = Counter()
    for record in observed.coverage:
        if record.reason == "opt_in_not_requested":
            counts["opted_out"] += 1
        elif record.reason in {"adapter_not_implemented", "no_verified_adapter_contract"}:
            counts["not_collected"] += 1
        elif not record.complete:
            counts[record.status.value] += 1
    explanations = {
        "opted_out": (
            "optional app-access reads were not requested; "
            "ask the inventory administrator about the separate read-only opt-in."
        ),
        "not_collected": "areas are not collected by this version; review them separately.",
        "partial": "reads returned only part of their data; collect again before relying on them.",
        "failed": "reads failed; resolve the collection problem and collect again.",
        "permission_denied": (
            "reads were refused; ask the inventory administrator to review access."
        ),
        "unsupported_auth": "reads cannot use this sign-in method; use approved manual evidence.",
        "not_licensed": (
            "areas could not be checked for licensing reasons; do not assume they are empty."
        ),
        "not_exposed": "areas cannot be read through this interface; review them separately.",
        "unknown": "areas have no confirmed collection result; do not assume they are empty.",
    }
    result = [f"{count} {explanations[key]}" for key, count in sorted(counts.items())]
    if missing:
        result.append(f"Read results are missing for {missing} expected areas or linked lists.")
    if not observed.coverage:
        result.append(
            "We cannot tell which settings were fully read; collection results are missing."
        )
    return result or [
        "The recorded reads finished, but not every tenant feature is included in this review.",
    ]
