from __future__ import annotations

import pytest
from pydantic import ValidationError

from gsa_state.models import Bindings, CoverageStatus, DesiredState, Observation
from gsa_state.planner import plan, validate_desired
from gsa_state.safety import SafetyError


def scoped(observed: Observation) -> Observation:
    result = observed.model_copy(deep=True)
    result.coverage = [
        item
        for item in result.coverage
        if item.scope == "forwardingProfiles" or item.scope.startswith("forwardingProfiles/")
    ]
    return result


def test_only_complete_scoped_evidence_can_produce_no_drift(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    assert plan(desired, bindings, observed).result == "incomplete"
    result = plan(desired, bindings, scoped(observed))
    assert result.result == "no_drift"
    assert result.executable_operations == 0


def test_changed_microsoft_field_requires_manual_review_without_exposing_values(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    desired.resources[0].spec["state"] = "disabled"
    result = plan(desired, bindings, scoped(observed))
    assert result.result == "changes_required"
    assert result.findings[0].reason == "microsoft_managed_change_requires_manual_review"
    assert result.findings[0].fields == ["state"]
    serialized = result.model_dump_json()
    assert "profile-microsoft-synthetic" not in serialized
    assert "disabled" not in serialized


def test_incomplete_read_never_produces_a_delete(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    desired.resources[0].management = "manual"
    desired.resources[0].ensure = "absent"
    observed.resources = []
    next(
        item for item in observed.coverage if item.scope == "forwardingProfiles"
    ).status = CoverageStatus.PARTIAL
    result = plan(desired, bindings, observed)
    assert result.result == "incomplete"
    assert result.findings[0].reason == "incomplete_resource_coverage"


def test_missing_property_is_unknown_not_a_clear_operation(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    desired.resources[0].spec["platforms"] = ["windows"]
    result = plan(desired, bindings, scoped(observed))
    assert result.result == "incomplete"
    assert result.findings[0].reason == "desired_fields_not_observed"


def test_relationship_truncation_blocks_comparison(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    next(
        item
        for item in observed.coverage
        if item.scope == "forwardingProfiles/profile-microsoft-synthetic/policies"
    ).status = CoverageStatus.PARTIAL
    result = plan(desired, bindings, observed)
    assert result.findings[0].reason == "incomplete_relationship_coverage"


def test_omitted_resources_are_not_deletions(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    desired.resources = []
    result = plan(desired, bindings, scoped(observed))
    assert result.findings == []


def test_order_is_preserved_instead_of_sorting_arrays(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    desired.resources[0].spec["platforms"] = ["windows", "macOS"]
    observed.resources[0].spec["platforms"] = ["macOS", "windows"]
    result = plan(desired, bindings, scoped(observed))
    assert result.findings[0].fields == ["platforms"]


def test_binding_and_tenant_ambiguity_is_rejected(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    bindings.tenant = "another"
    with pytest.raises(SafetyError, match="different tenant"):
        plan(desired, bindings, observed)
    with pytest.raises(ValidationError, match="duplicate logical key"):
        DesiredState(tenant="example", resources=[desired.resources[0], desired.resources[0]])


def test_explicit_adoption_and_bindings_are_both_required(
    desired: DesiredState,
    bindings: Bindings,
) -> None:
    with pytest.raises(ValidationError, match="explicit adoption"):
        desired.resources[0].model_validate(
            {
                "key": "test/resource",
                "kind": "forwardingProfile",
                "management": "repo",
                "spec": {},
            }
        )
    desired.resources[0].management = "repo"
    desired.resources[0].adopted = True
    bindings.resources = {}
    with pytest.raises(SafetyError, match="explicit identity binding"):
        validate_desired(desired, bindings)


def test_logical_references_resolve_and_unknown_references_fail(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    desired.resources[0].spec["associations"] = [{"$ref": "group/pilot"}]
    with pytest.raises(SafetyError, match="unresolved"):
        validate_desired(desired, bindings)


def test_cannot_adopt_microsoft_objects_even_when_no_fields_differ(
    desired: DesiredState,
    bindings: Bindings,
    observed: Observation,
) -> None:
    desired.resources[0].management = "repo"
    desired.resources[0].adopted = True
    result = plan(desired, bindings, scoped(observed))
    assert result.findings[0].reason == "microsoft_managed_adoption_denied"
    assert result.result == "changes_required"


@pytest.mark.parametrize("invalid", [{}, [], True, 1, None])
def test_invalid_v2_actions_are_validation_errors_not_type_errors(invalid: object) -> None:
    desired = DesiredState.model_validate(
        {
            "tenant": "example",
            "resources": [
                {"key": "web/pilot", "kind": "webFilteringV2", "spec": {"defaultAction": invalid}},
            ],
        }
    )
    with pytest.raises(SafetyError, match="defaultAction"):
        validate_desired(desired, Bindings(tenant="example", resources={}))


def test_migration_is_always_blocked_and_high_risk(observed: Observation) -> None:
    from gsa_state.models import Coverage, ObservedResource

    desired = DesiredState.model_validate(
        {
            "tenant": "example",
            "resources": [
                {
                    "key": "settings/forwarding",
                    "kind": "settings",
                    "spec": {"trafficForwardingProfilesVersion": 2},
                }
            ],
        }
    )
    bindings = Bindings.model_validate(
        {
            "tenant": "example",
            "resources": {
                "settings/forwarding": {
                    "kind": "settings",
                    "id": "synthetic-settings",
                    "scope": "settings",
                }
            },
        }
    )
    observed.resources = [
        ObservedResource(
            kind="settings",
            id="synthetic-settings",
            scope="settings",
            management="manual",
            spec={"trafficForwardingProfilesVersion": 1},
        )
    ]
    observed.coverage = [Coverage(scope="settings", status=CoverageStatus.COMPLETE)]
    result = plan(desired, bindings, observed)
    assert result.findings[0].action == "blocked"
    assert result.findings[0].reason == "migration_is_not_reconciliation"
    assert result.findings[0].high_risk
