from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    RootModel,
    StringConstraints,
    model_validator,
)

LogicalKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9._/-]{0,119}$")]
TenantAlias = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,49}$")]
ResourceKind = Literal[
    "forwardingProfile",
    "forwardingPolicy",
    "forwardingRule",
    "application",
    "servicePrincipal",
    "appRoleAssignment",
    "securityProfile",
    "webContentFilteringV1",
    "webFilteringV2",
    "privateAppSegment",
    "privateDns",
    "connector",
    "connectorGroup",
    "remoteNetwork",
    "deviceLink",
    "tlsInspectionPolicy",
    "threatIntelligencePolicy",
    "cloudFirewallPolicy",
    "conditionalAccessPolicy",
    "settings",
]
Ownership = Literal["microsoft", "manual", "repo"]
IDENTIFIER = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


class JsonDocument(RootModel[JsonValue]):
    pass


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class CoverageStatus(StrEnum):
    COMPLETE = "complete"
    NOT_CONFIGURED = "not_configured"
    NOT_LICENSED = "not_licensed"
    PERMISSION_DENIED = "permission_denied"
    NOT_EXPOSED = "not_exposed"
    UNSUPPORTED_AUTH = "unsupported_auth"
    PARTIAL = "partial"
    FAILED = "failed"
    UNKNOWN = "unknown"


class Coverage(Model):
    scope: str
    status: CoverageStatus
    operation: str | None = None
    pages: int = Field(default=0, ge=0)
    objects: int = Field(default=0, ge=0)
    reason: str | None = None

    @property
    def complete(self) -> bool:
        return self.status in {CoverageStatus.COMPLETE, CoverageStatus.NOT_CONFIGURED}


class ObservedResource(Model):
    kind: ResourceKind
    id: str
    scope: str
    management: Ownership
    spec: dict[str, JsonValue]
    metadata: dict[str, JsonValue] = Field(default_factory=dict)
    extensions: dict[str, JsonValue] = Field(default_factory=dict)
    unavailable_fields: list[str] = Field(default_factory=list)


class Observation(Model):
    schema_version: Literal[1] = 1
    tenant: TenantAlias
    collected_at: datetime
    source: Literal["fixture", "graph"]
    catalog_revision: str
    resources: list[ObservedResource]
    coverage: list[Coverage]

    @model_validator(mode="after")
    def unique_resources(self) -> Self:
        identities = [(resource.kind, resource.id) for resource in self.resources]
        if len(identities) != len(set(identities)):
            raise ValueError("duplicate observed identity")
        scopes = [item.scope for item in self.coverage]
        if len(scopes) != len(set(scopes)):
            raise ValueError("duplicate coverage scope")
        return self


class DesiredResource(Model):
    key: LogicalKey
    kind: ResourceKind
    management: Ownership = "manual"
    adopted: bool = False
    ensure: Literal["present", "absent"] = "present"
    spec: dict[str, JsonValue]

    @model_validator(mode="after")
    def explicit_adoption(self) -> Self:
        if self.management == "repo" and not self.adopted:
            raise ValueError("repo management requires explicit adoption")
        if self.management == "microsoft" and self.ensure == "absent":
            raise ValueError("Microsoft-managed resources cannot be deleted")
        return self


class DesiredState(Model):
    schema_version: Literal[1] = 1
    tenant: TenantAlias
    resources: list[DesiredResource]

    @model_validator(mode="after")
    def unique_keys(self) -> Self:
        keys = [resource.key for resource in self.resources]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate logical key")
        return self


class Binding(Model):
    kind: str
    id: str
    scope: str


class Bindings(Model):
    schema_version: Literal[1] = 1
    tenant: TenantAlias
    resources: dict[LogicalKey, Binding]

    @model_validator(mode="after")
    def unique_identities(self) -> Self:
        identities = [(binding.kind, binding.id) for binding in self.resources.values()]
        if len(identities) != len(set(identities)):
            raise ValueError("one identity cannot have multiple logical keys")
        return self


class Finding(Model):
    key: LogicalKey
    action: Literal["manual_required", "blocked", "observe"]
    reason: str
    fields: list[str] = Field(default_factory=list)
    high_risk: bool = False


class Plan(Model):
    schema_version: Literal[1] = 1
    tenant: TenantAlias
    generated_at: datetime
    desired_digest: str
    observed_digest: str
    catalog_revision: str
    result: Literal["no_drift", "changes_required", "incomplete"]
    executable_operations: Literal[0] = 0
    findings: list[Finding]
