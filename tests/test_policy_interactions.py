from __future__ import annotations

import json
from pathlib import Path

import pytest

from gsa_state.models import Bindings, DesiredState
from gsa_state.planner import validate_desired
from gsa_state.policy_review import (
    PrivateProfile,
    Rule,
    WebProfile,
    acquired_private_destinations,
    acquisition_class,
    evaluate_web,
    migration_findings,
    private_app_access,
)
from gsa_state.safety import SafetyError

SCENARIOS = json.loads((Path(__file__).parent / "fixtures/web-evaluation.json").read_text())


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[item["name"] for item in SCENARIOS])
def test_documented_web_module_interactions(scenario: dict) -> None:
    profiles = [
        WebProfile(
            priority=profile["priority"],
            model=profile["model"],
            default=profile.get("default"),
            rules=tuple(Rule(**rule) for rule in profile["rules"]),
        )
        for profile in scenario["profiles"]
    ]
    assert evaluate_web(profiles) == scenario["expected"]


def test_baseline_does_not_accept_continue() -> None:
    with pytest.raises(ValueError, match="Baseline cannot Continue"):
        evaluate_web([WebProfile(65000, "v2", (), "continue", baseline=True)])


def test_continue_is_not_a_writable_rule_action() -> None:
    desired = DesiredState.model_validate(
        {
            "tenant": "example",
            "resources": [
                {
                    "key": "web/pilot",
                    "kind": "webFilteringV2",
                    "spec": {
                        "defaultAction": "allow",
                        "rules": [
                            {
                                "priority": 100,
                                "action": "continue",
                            }
                        ],
                    },
                }
            ],
        }
    )
    with pytest.raises(SafetyError, match="not continue"):
        validate_desired(desired, Bindings(tenant="example", resources={}))


def test_baseline_semantic_validation_follows_logical_policy_reference() -> None:
    desired = DesiredState.model_validate(
        {
            "tenant": "example",
            "resources": [
                {
                    "key": "web/pilot",
                    "kind": "webFilteringV2",
                    "spec": {
                        "defaultAction": "continue",
                    },
                },
                {
                    "key": "security/baseline",
                    "kind": "securityProfile",
                    "spec": {
                        "baseline": True,
                        "policies": [{"$ref": "web/pilot"}],
                    },
                },
            ],
        }
    )
    bindings = Bindings.model_validate(
        {
            "tenant": "example",
            "resources": {
                "web/pilot": {
                    "kind": "webFilteringV2",
                    "id": "synthetic-web",
                    "scope": "webPolicies",
                }
            },
        }
    )
    with pytest.raises(SafetyError, match="Baseline cannot"):
        validate_desired(desired, bindings)


def test_new_v1_after_v2_is_rejected() -> None:
    desired = DesiredState.model_validate(
        {
            "tenant": "example",
            "resources": [
                {"key": "web/v2", "kind": "webFilteringV2", "spec": {"defaultAction": "allow"}},
                {"key": "web/new-v1", "kind": "webContentFilteringV1", "spec": {}},
            ],
        }
    )
    with pytest.raises(SafetyError, match="new V1"):
        validate_desired(desired, Bindings(tenant="example", resources={}))


@pytest.mark.parametrize("microsoft_acquired", [False, True])
def test_microsoft_destinations_never_fall_back_to_internet(microsoft_acquired: bool) -> None:
    assert acquisition_class(
        microsoft_destination=True,
        microsoft_acquired=microsoft_acquired,
        internet_acquired=True,
    ) == ("microsoft" if microsoft_acquired else "direct")


def test_private_forwarding_profiles_do_not_merge() -> None:
    result = acquired_private_destinations(
        [
            PrivateProfile(101, True, frozenset({"app-a.example.test"})),
            PrivateProfile(102, True, frozenset({"app-b.example.test"})),
        ]
    )
    assert result == frozenset({"app-a.example.test"})


@pytest.mark.parametrize(
    ("forwarded", "entitled", "expected"),
    [
        (True, False, False),
        (False, True, False),
        (True, True, True),
    ],
)
def test_private_entitlement_is_separate_from_forwarding(
    forwarded: bool,
    entitled: bool,
    expected: bool,
) -> None:
    assert (
        private_app_access(forwarded=forwarded, entitled=entitled, conditional_access=True)
        is expected
    )


def test_migrations_cannot_be_treated_as_configuration_restoration() -> None:
    assert migration_findings(
        forwarding_model_switch=True,
        web_model_switch=True,
        v1_fqdn_destinations=True,
        stacked_v1_profiles=True,
    ) == [
        "irreversible_forwarding_switch_manual_only",
        "web_migration_requires_separate_review",
        "fqdn_to_url_and_subpath_matching_requires_traffic_tests",
        "terminal_v2_defaults_can_lose_stacked_v1_blocks",
    ]
