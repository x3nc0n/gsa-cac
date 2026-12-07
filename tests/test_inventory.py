from __future__ import annotations

from gsa_state.catalog import Catalog
from gsa_state.graph import FixtureSource
from gsa_state.inventory import inventory, summary
from gsa_state.models import CoverageStatus, Observation
from gsa_state.safety import canonical

PROFILES = "/beta/networkAccess/forwardingProfiles"
POLICIES = "/beta/networkAccess/forwardingPolicies"


def test_unknown_beta_fields_and_system_entra_are_preserved(observed: Observation) -> None:
    microsoft = next(
        item for item in observed.resources if item.id == "profile-microsoft-synthetic"
    )
    entra = next(item for item in observed.resources if item.id == "profile-entra-synthetic")
    assert microsoft.extensions["futureBetaSetting"] == {"enabled": True}
    assert microsoft.extensions["@odata.type"].endswith("forwardingProfile")
    assert entra.management == "microsoft"
    assert summary(observed)["result"] == "incomplete"
    assert any(item.reason == "adapter_not_implemented" for item in observed.coverage)


def test_partial_second_page_is_not_an_empty_collection(catalog: Catalog) -> None:
    fixture = {
        PROFILES: [
            {"value": [{"id": "first"}]},
            {"fixtureError": "permission_denied"},
        ],
        POLICIES: [{"value": []}],
    }
    observed = inventory(FixtureSource(fixture), catalog, "example", "fixture")
    coverage = {item.scope: item for item in observed.coverage}
    assert coverage["forwardingProfiles"].status == CoverageStatus.PARTIAL
    assert coverage["forwardingProfiles"].objects == 1
    assert coverage["forwardingPolicies"].status == CoverageStatus.NOT_CONFIGURED
    assert observed.resources[0].id == "first"


def test_nested_truncated_links_are_explicit(catalog: Catalog) -> None:
    observed = inventory(
        FixtureSource(
            {
                PROFILES: [
                    {
                        "value": [
                            {
                                "id": "one",
                                "policies": [
                                    {
                                        "policy": {
                                            "policyRules@odata.nextLink": "https://example.test/next"
                                        }
                                    }
                                ],
                                "associations": [],
                            }
                        ]
                    }
                ],
                POLICIES: [{"value": []}],
            }
        ),
        catalog,
        "example",
        "fixture",
    )
    coverage = {item.scope: item for item in observed.coverage}
    assert coverage["forwardingProfiles/one/policies"].status == CoverageStatus.PARTIAL
    assert coverage["forwardingProfiles/one/associations"].complete
    assert b"example.test/next" not in canonical(observed.model_dump(mode="json"))


def test_secrets_are_removed_before_preserving_unknown_fields(catalog: Catalog) -> None:
    observed = inventory(
        FixtureSource(
            {
                PROFILES: [
                    {
                        "value": [
                            {
                                "id": "one",
                                "futureField": {
                                    "preSharedKey": "synthetic-must-not-survive",
                                    "access_token": "synthetic-must-not-survive",
                                    "privateKey": "synthetic-must-not-survive",
                                    "safeSetting": True,
                                },
                            }
                        ]
                    }
                ],
                POLICIES: [{"value": []}],
            }
        ),
        catalog,
        "example",
        "fixture",
    )
    assert b"synthetic-must-not-survive" not in canonical(observed.model_dump(mode="json"))
    assert observed.resources[0].extensions["futureField"] == {"safeSetting": True}


def test_missing_scope_is_unknown_not_not_configured(catalog: Catalog) -> None:
    observed = inventory(FixtureSource({PROFILES: [{"value": []}]}), catalog, "example", "fixture")
    policies = next(item for item in observed.coverage if item.scope == "forwardingPolicies")
    assert policies.status == CoverageStatus.UNKNOWN


def test_duplicate_ids_stop_collection_without_silent_overwrite(catalog: Catalog) -> None:
    observed = inventory(
        FixtureSource(
            {
                PROFILES: [{"value": [{"id": "same"}, {"id": "same"}]}],
                POLICIES: [{"value": []}],
            }
        ),
        catalog,
        "example",
        "fixture",
    )
    coverage = next(item for item in observed.coverage if item.scope == "forwardingProfiles")
    assert coverage.status == CoverageStatus.PARTIAL
    assert coverage.reason == "duplicate_resource_identity"
    assert len(observed.resources) == 1
