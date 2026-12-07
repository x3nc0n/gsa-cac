from __future__ import annotations

import re
from datetime import UTC, datetime

from pydantic import JsonValue

from gsa_state.models import (
    Binding,
    Bindings,
    DesiredResource,
    DesiredState,
    Finding,
    Observation,
    Plan,
)
from gsa_state.safety import SafetyError, digest, reject_secrets

_FIELD = re.compile(r"^(?:[A-Za-z][A-Za-z0-9]*|@odata\.type|\$ref)$")
_HIGH_RISK = {
    "associations",
    "assignments",
    "conditions",
    "sessionControls",
    "state",
    "defaultAction",
    "action",
    "bypass",
    "baseline",
    "trafficForwardingProfilesVersion",
    "webFilteringVersion",
}


def _references(value: JsonValue) -> set[str]:
    if isinstance(value, dict):
        if "$ref" in value:
            if set(value) != {"$ref"} or not isinstance(value["$ref"], str):
                raise SafetyError("references must contain exactly one string $ref")
            return {value["$ref"]}
        return set().union(*(_references(child) for child in value.values()))
    if isinstance(value, list):
        return set().union(*(_references(child) for child in value))
    return set()


def _validate_fields(value: JsonValue) -> None:
    if isinstance(value, dict):
        for field, child in value.items():
            if not _FIELD.fullmatch(field):
                raise SafetyError("desired property names must be Graph-style identifiers")
            _validate_fields(child)
    elif isinstance(value, list):
        for child in value:
            _validate_fields(child)


def validate_desired(desired: DesiredState, bindings: Bindings) -> None:
    if desired.tenant != bindings.tenant:
        raise SafetyError("desired state and bindings have different tenant aliases")
    reject_secrets(desired.model_dump(mode="json"))
    reject_secrets(bindings.model_dump(mode="json"))
    resources = {resource.key: resource for resource in desired.resources}
    for resource in desired.resources:
        _validate_fields(resource.spec)
        if _references(resource.spec) - bindings.resources.keys():
            raise SafetyError("unresolved logical reference")
        binding = bindings.resources.get(resource.key)
        if binding is not None and binding.kind != resource.kind:
            raise SafetyError("binding kind does not match desired resource")
        if resource.management == "repo" and binding is None:
            raise SafetyError("adoption requires an explicit identity binding")
        if resource.kind == "forwardingProfile":
            priority = resource.spec.get("priority")
            if priority is not None and (type(priority) is not int or priority < 0):
                raise SafetyError("forwarding priority must be a non-negative integer")
            if "state" in resource.spec and resource.spec["state"] not in ("enabled", "disabled"):
                raise SafetyError("forwarding state must be enabled or disabled")
            for field in ("associations", "policies", "platforms"):
                if field in resource.spec and not isinstance(resource.spec[field], list):
                    raise SafetyError("forwarding relationships and platforms must be lists")
        if resource.kind == "webFilteringV2":
            if resource.spec.get("defaultAction") not in ("allow", "block", "continue"):
                raise SafetyError("V2 policy requires allow, block or continue defaultAction")
            rules = resource.spec.get("rules", [])
            if not isinstance(rules, list):
                raise SafetyError("V2 rules must be an ordered list")
            priorities: set[int] = set()
            for rule in rules:
                if not isinstance(rule, dict) or rule.get("action") not in ("allow", "block"):
                    raise SafetyError("V2 rule actions must be allow or block, not continue")
                priority = rule.get("priority")
                if type(priority) is not int or priority < 1 or priority in priorities:
                    raise SafetyError("V2 rule priorities must be positive and unique")
                priorities.add(priority)
        if resource.kind == "securityProfile":
            linked = [
                resources[key]
                for key in _references(resource.spec.get("policies", []))
                if key in resources
            ]
            models = {item.kind for item in linked}
            if {"webContentFilteringV1", "webFilteringV2"} <= models:
                raise SafetyError("a profile cannot mix V1 and V2 web policies")
            if resource.spec.get("baseline") is True and any(
                item.spec.get("defaultAction") == "continue" for item in linked
            ):
                raise SafetyError("Baseline cannot use the Continue default action")
    if any(item.kind == "webFilteringV2" for item in desired.resources) and any(
        item.kind == "webContentFilteringV1"
        and item.ensure == "present"
        and item.key not in bindings.resources
        for item in desired.resources
    ):
        raise SafetyError("new V1 policies cannot be planned when V2 policies exist")


def _resolve(value: JsonValue, bindings: dict[str, Binding]) -> JsonValue:
    if isinstance(value, dict):
        if "$ref" in value:
            reference = value["$ref"]
            if not isinstance(reference, str):
                raise SafetyError("invalid reference")
            return bindings[reference].id
        return {key: _resolve(child, bindings) for key, child in value.items()}
    if isinstance(value, list):
        return [_resolve(child, bindings) for child in value]
    return value


def _finding(
    resource: DesiredResource,
    reason: str,
    *,
    blocked: bool = True,
    fields: list[str] | None = None,
) -> Finding:
    fields = fields or []
    return Finding(
        key=resource.key,
        action="blocked" if blocked else "manual_required",
        reason=reason,
        fields=fields,
        high_risk=(
            resource.ensure == "absent"
            or resource.kind in {"conditionalAccessPolicy", "appRoleAssignment"}
            or bool(set(fields) & _HIGH_RISK)
        ),
    )


def plan(desired: DesiredState, bindings: Bindings, observed: Observation) -> Plan:
    validate_desired(desired, bindings)
    if desired.tenant != observed.tenant:
        raise SafetyError("observation belongs to another tenant alias")
    coverage = {item.scope: item for item in observed.coverage}
    indexed = {(item.kind, item.id): item for item in observed.resources}
    findings: list[Finding] = []
    incomplete = any(not item.complete for item in observed.coverage) or not observed.coverage
    for resource in desired.resources:
        binding = bindings.resources.get(resource.key)
        if binding is None:
            findings.append(_finding(resource, "unbound_resource_requires_review"))
            incomplete = True
            continue
        record = coverage.get(binding.scope)
        current = indexed.get((resource.kind, binding.id))
        if (
            record is None
            or not record.complete
            or (current is not None and current.scope != binding.scope)
        ):
            findings.append(_finding(resource, "incomplete_resource_coverage"))
            incomplete = True
            continue
        if current is None:
            if resource.ensure == "present":
                findings.append(_finding(resource, "bound_resource_missing_manual_recovery"))
            continue
        if current.management == "microsoft" and resource.management == "repo":
            findings.append(_finding(resource, "microsoft_managed_adoption_denied"))
            continue
        if resource.ensure == "absent":
            findings.append(
                _finding(
                    resource,
                    "microsoft_managed_delete_denied"
                    if current.management == "microsoft"
                    else "explicit_delete_requires_separate_review",
                )
            )
            continue
        resolved = _resolve(resource.spec, bindings.resources)
        if not isinstance(resolved, dict):
            raise SafetyError("resolved spec is not a mapping")
        if resource.kind == "forwardingProfile":
            incomplete_relationships = [
                field
                for field in ("policies", "associations")
                if field in resolved
                and (
                    f"{binding.scope}/{binding.id}/{field}" not in coverage
                    or not coverage[f"{binding.scope}/{binding.id}/{field}"].complete
                )
            ]
            if incomplete_relationships:
                findings.append(
                    _finding(
                        resource,
                        "incomplete_relationship_coverage",
                        fields=incomplete_relationships,
                    )
                )
                incomplete = True
                continue
        missing_fields = sorted(resolved.keys() - current.spec.keys())
        if missing_fields:
            findings.append(
                _finding(resource, "desired_fields_not_observed", fields=missing_fields)
            )
            incomplete = True
            continue
        changed = sorted(key for key, value in resolved.items() if current.spec[key] != value)
        if not changed:
            continue
        migration = any(
            field in {"trafficForwardingProfilesVersion", "webFilteringVersion"}
            for field in changed
        )
        if migration:
            reason = "migration_is_not_reconciliation"
        elif current.management == "microsoft" or resource.management == "microsoft":
            reason = "microsoft_managed_change_requires_manual_review"
        elif resource.kind == "webFilteringV2" and resource.spec.get("defaultAction") == "continue":
            reason = "continue_api_write_unverified"
        else:
            reason = "manual_change_required_no_writer_implemented"
        findings.append(
            _finding(
                resource,
                reason,
                blocked=migration or reason == "continue_api_write_unverified",
                fields=changed,
            )
        )
    return Plan(
        tenant=desired.tenant,
        generated_at=datetime.now(UTC),
        desired_digest=digest(
            {
                "desired": desired.model_dump(mode="json"),
                "bindings": bindings.model_dump(mode="json"),
            }
        ),
        observed_digest=digest(observed.model_dump(mode="json")),
        catalog_revision=observed.catalog_revision,
        result="incomplete" if incomplete else ("changes_required" if findings else "no_drift"),
        findings=findings,
    )
