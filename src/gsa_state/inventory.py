from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import JsonValue

from gsa_state.catalog import Catalog
from gsa_state.graph import CollectionSource, ReadFailure
from gsa_state.models import (
    IDENTIFIER,
    Coverage,
    CoverageStatus,
    Observation,
    ObservedResource,
    ResourceKind,
)
from gsa_state.safety import sanitize

_FIELDS: dict[ResourceKind, set[str]] = {
    "forwardingProfile": {
        "name",
        "description",
        "state",
        "priority",
        "trafficForwardingType",
        "associations",
        "platforms",
        "policies",
    },
    "forwardingPolicy": {"name", "description", "trafficForwardingType", "state"},
    "forwardingRule": {
        "name",
        "description",
        "action",
        "priority",
        "ruleType",
        "destinations",
        "protocol",
        "ports",
        "state",
    },
}
_REQUIRED: dict[ResourceKind, set[str]] = {
    "forwardingProfile": {
        "state",
        "priority",
        "trafficForwardingType",
        "associations",
        "policies",
    },
    "forwardingPolicy": {"name"},
    "forwardingRule": {"action"},
}
_READ_ONLY = {
    "id",
    "version",
    "createdDateTime",
    "lastModifiedDateTime",
    "lastModifiedDate",
    "@odata.etag",
}


def _has_next_link(value: JsonValue) -> bool:
    if isinstance(value, dict):
        return any(
            key.endswith("@odata.nextLink") or _has_next_link(child) for key, child in value.items()
        )
    if isinstance(value, list):
        return any(_has_next_link(child) for child in value)
    return False


def _complete_policy_link(value: JsonValue) -> bool:
    if not isinstance(value, dict):
        return False
    policy = value.get("policy")
    return (
        isinstance(value.get("id"), str)
        and isinstance(policy, dict)
        and isinstance(policy.get("id"), str)
    )


def normalize(raw: dict[str, JsonValue], kind: ResourceKind, scope: str) -> ObservedResource:
    identifier = raw.get("id")
    if not isinstance(identifier, str) or not IDENTIFIER.fullmatch(identifier):
        raise ReadFailure(CoverageStatus.PARTIAL, "missing_or_invalid_resource_id")
    clean = sanitize(raw)
    if not isinstance(clean, dict):
        raise ReadFailure(CoverageStatus.PARTIAL, "invalid_resource")
    known = _FIELDS[kind]
    return ObservedResource(
        kind=kind,
        id=identifier,
        scope=scope,
        management=(
            "microsoft"
            if raw.get("trafficForwardingType") in ("m365", "internet", "entra")
            else "manual"
        ),
        spec={key: value for key, value in clean.items() if key in known},
        metadata={key: value for key, value in clean.items() if key in _READ_ONLY - {"id"}},
        extensions={key: value for key, value in clean.items() if key not in known | _READ_ONLY},
        unavailable_fields=sorted(_REQUIRED[kind] - clean.keys()),
    )


def inventory(
    source: CollectionSource, catalog: Catalog, tenant: str, origin: Literal["fixture", "graph"]
) -> Observation:
    resources: list[ObservedResource] = []
    coverage: list[Coverage] = []
    identities: set[tuple[str, str]] = set()

    def collect(
        operation_id: str, kind: ResourceKind, scope: str, **identifiers: str
    ) -> list[ObservedResource]:
        record = Coverage(scope=scope, operation=operation_id, status=CoverageStatus.UNKNOWN)
        found: list[ObservedResource] = []
        try:
            for page in source.pages(catalog.operation(operation_id), **identifiers):
                record.pages += 1
                for raw in page.items:
                    resource = normalize(raw, kind, scope)
                    identity = (kind, resource.id)
                    if identity in identities:
                        raise ReadFailure(CoverageStatus.PARTIAL, "duplicate_resource_identity")
                    identities.add(identity)
                    found.append(resource)
                    resources.append(resource)
                    record.objects += 1
                    if kind == "forwardingProfile":
                        for field in ("policies", "associations"):
                            value = raw.get(field)
                            relation_complete = (
                                isinstance(value, list)
                                and f"{field}@odata.nextLink" not in raw
                                and not _has_next_link(value)
                            )
                            if field == "policies" and isinstance(value, list):
                                relation_complete = relation_complete and all(
                                    _complete_policy_link(link) for link in value
                                )
                            coverage.append(
                                Coverage(
                                    scope=f"{scope}/{resource.id}/{field}",
                                    status=(
                                        CoverageStatus.COMPLETE
                                        if relation_complete
                                        else CoverageStatus.PARTIAL
                                    ),
                                    reason=None
                                    if relation_complete
                                    else "relationship_not_complete",
                                )
                            )
            record.status = CoverageStatus.COMPLETE if found else CoverageStatus.NOT_CONFIGURED
        except ReadFailure as error:
            record.status = CoverageStatus.PARTIAL if record.pages else error.status
            record.reason = error.reason
        coverage.append(record)
        return found

    collect("forwarding-profiles.list", "forwardingProfile", "forwardingProfiles")
    policies = collect("forwarding-policies.list", "forwardingPolicy", "forwardingPolicies")
    for policy in policies:
        collect(
            "forwarding-rules.list",
            "forwardingRule",
            f"forwardingPolicies/{policy.id}/policyRules",
            policyId=policy.id,
        )
    for operation in catalog.operations:
        if operation.method == "GET" and not operation.inventory_enabled:
            coverage.append(
                Coverage(
                    scope=f"catalog/{operation.id}",
                    operation=operation.id,
                    status=(
                        CoverageStatus.UNKNOWN
                        if operation.application_permission
                        else CoverageStatus.UNSUPPORTED_AUTH
                    ),
                    reason=(
                        "adapter_not_implemented"
                        if operation.application_permission
                        else "application_support_not_established"
                    ),
                )
            )
    for scope in ("privateDns", "customProfilePlatforms", "forwardingModelVersion"):
        coverage.append(
            Coverage(
                scope=scope,
                status=CoverageStatus.UNKNOWN,
                reason="no_verified_adapter_contract",
            )
        )
    return Observation(
        tenant=tenant,
        collected_at=datetime.now(UTC),
        source=origin,
        catalog_revision=catalog.revision,
        resources=resources,
        coverage=coverage,
    )


def summary(observation: Observation) -> dict[str, JsonValue]:
    statuses: dict[str, JsonValue] = {}
    kinds: dict[str, JsonValue] = {}
    for record in observation.coverage:
        count = statuses.get(record.status, 0)
        statuses[record.status] = (count if isinstance(count, int) else 0) + 1
    for resource in observation.resources:
        count = kinds.get(resource.kind, 0)
        kinds[resource.kind] = (count if isinstance(count, int) else 0) + 1
    return {
        "result": (
            "complete" if all(item.complete for item in observation.coverage) else "incomplete"
        ),
        "source": observation.source,
        "resources": kinds,
        "coverage": statuses,
    }
