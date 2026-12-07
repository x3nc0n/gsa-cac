from __future__ import annotations

from html import unescape

import pytest
from pydantic import JsonValue

from gsa_state.models import Observation, ObservedResource
from gsa_state.reports import render_reports
from gsa_state.summaries import (
    AUDIENCE,
    action,
    configuration_sections,
    labels,
    matching,
    purpose,
    switch,
)


def _rule(spec: dict[str, JsonValue]) -> ObservedResource:
    return ObservedResource(
        kind="forwardingRule",
        id="synthetic-rule",
        scope="forwardingPolicies/synthetic-policy/policyRules",
        management="manual",
        spec=spec,
    )


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ({}, "On/off setting not captured"),
        ({"state": None}, "On/off setting returned without a value"),
        ({"state": "enabled"}, "On in this snapshot"),
        ({"state": "disabled"}, "Off in this snapshot"),
        ({"state": "unknownFutureValue"}, "On/off setting not recognized"),
        ({"state": []}, "On/off setting not recognized"),
        ({"state": {}}, "On/off setting not recognized"),
    ],
)
def test_switches_do_not_default_missing_or_unknown_settings(
    spec: dict[str, JsonValue],
    expected: str,
) -> None:
    assert switch(spec).startswith(expected)


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ({}, "Traffic action not captured"),
        ({"action": None}, "Traffic action returned without a value"),
        ({"action": "forward"}, "Send matching traffic through Global Secure Access"),
        (
            {"action": "bypass"},
            "Leave matching traffic unforwarded by this rule (bypass, not a block)",
        ),
        ({"action": "block"}, "Traffic action not recognized"),
        ({"action": {"unknown": True}}, "Traffic action not recognized"),
    ],
)
def test_actions_describe_configuration_not_effective_flows(
    spec: dict[str, JsonValue],
    expected: str,
) -> None:
    assert action(_rule(spec)).startswith(expected)


@pytest.mark.parametrize(
    ("kind", "destination", "expected"),
    [
        ("fqdn", {"value": "*.example.test"}, "Domain pattern: *.example.test"),
        ("ipAddress", {"value": "192.0.2.1"}, "IP address: 192.0.2.1"),
        ("ipSubnet", {"value": "192.0.2.0/24"}, "IP network: 192.0.2.0/24"),
        (
            "ipRange",
            {"beginAddress": "192.0.2.1", "endAddress": "192.0.2.9"},
            "IP range: 192.0.2.1 to 192.0.2.9",
        ),
        (
            "url",
            {"value": "https://example.test/path/*"},
            "Web address pattern: https://example.test/path/*",
        ),
        (
            "unknownFutureValue",
            {"value": "synthetic"},
            "Destination type not captured or not recognized",
        ),
        ("fqdn", {"value": None}, "Domain pattern returned without a value"),
        ("fqdn", {}, "Domain pattern value not captured"),
        ("fqdn", {"@odata.type": None, "value": "synthetic"}, "Unrecognized destination type"),
        (
            "fqdn",
            {"@odata.type": "#other.fqdn", "value": "synthetic"},
            "Unrecognized destination type",
        ),
        (
            "fqdn",
            {"@odata.type": "#microsoft.graph.networkaccess.ipSubnet", "value": "192.0.2.0/24"},
            "IP network: 192.0.2.0/24",
        ),
    ],
)
def test_human_matching_uses_saved_types_protocols_and_ports(
    kind: str,
    destination: JsonValue,
    expected: str,
) -> None:
    result = matching(
        _rule(
            {
                "ruleType": kind,
                "destinations": [destination],
                "protocol": "tcp",
                "ports": [443, "8000-8100"],
            }
        )
    )
    assert expected in result
    assert "TCP" in result
    assert "Ports: 443, 8000-8100" in result
    assert "all ports" not in result


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ({}, "Destinations not captured"),
        ({"destinations": None}, "Destinations returned without a value"),
        ({"destinations": []}, "No destination entries returned; this does not mean match all"),
        ({"destinations": {}}, "Destinations not recognized"),
        ({"destinations": ["opaque"]}, "Unrecognized destination"),
    ],
)
def test_missing_null_empty_and_unrecognized_matches_are_distinct(
    spec: dict[str, JsonValue],
    expected: str,
) -> None:
    result = matching(_rule(spec))
    assert expected in result
    assert "Protocol not captured" in result
    assert "Ports not captured" in result


def test_null_empty_and_unknown_transport_do_not_mean_any_or_all() -> None:
    assert "Protocol returned without a value" in matching(_rule({"protocol": None}))
    assert "Protocol not recognized" in matching(_rule({"protocol": "all"}))
    assert "Ports returned without a value" in matching(_rule({"ports": None}))
    assert "No port entries returned; this does not mean all ports" in matching(
        _rule({"ports": []})
    )
    assert "Unrecognized port entry" in matching(_rule({"ports": [True, {"future": "value"}]}))


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("m365", "Microsoft 365 traffic"),
        ("internet", "Internet traffic"),
        ("private", "Private application traffic"),
        ("entra", "Microsoft Entra service traffic"),
        (None, "Traffic purpose returned without a value"),
        ("future", "Traffic purpose not recognized"),
        ([], "Traffic purpose not recognized"),
    ],
)
def test_profile_traffic_purposes_use_only_known_meanings(value: JsonValue, expected: str) -> None:
    assert purpose(_rule({"trafficForwardingType": value})).startswith(expected)


def test_profiles_and_policies_share_plain_summary_without_claiming_assignments(
    observed: Observation,
) -> None:
    profile = next(item for item in observed.resources if item.kind == "forwardingProfile")
    policy = next(item for item in observed.resources if item.kind == "forwardingPolicy")
    rule = next(item for item in observed.resources if item.kind == "forwardingRule")
    profile.spec.update(
        {
            "name": "Work profile",
            "state": "disabled",
            "associations": [],
            "policies": [{"id": "link", "state": "disabled", "policy": {"id": policy.id}}],
        }
    )
    profile.extensions.update(
        {
            "assignmentRules": None,
            "servicePrincipal": {"id": "synthetic-principal", "appId": "synthetic-app"},
            "clientFallbackAction": "bypass",
            "forwardingSourceMatching": {"sessionType": "synthetic"},
        }
    )
    policy.spec["name"] = "Work traffic policy"
    observed.resources.append(
        rule.model_copy(
            update={
                "id": "bypass-rule",
                "spec": {
                    "action": "bypass",
                    "ruleType": "fqdn",
                    "destinations": [{"value": "skip.example.test"}],
                },
            }
        )
    )
    observed.resources.append(
        rule.model_copy(
            update={
                "id": "unknown-rule",
                "spec": {"action": "unknownFutureValue"},
            }
        )
    )
    sections = configuration_sections(observed)
    profile_card = next(card for card in sections[0].cards if card.title == "Work profile")
    policy_card = next(card for card in sections[1].cards if card.title == "Work traffic policy")
    assert any("Profile switch: Off in this snapshot" in text for text in profile_card.paragraphs)
    assert profile_card.tables[0].rows == (("Work traffic policy", "Off in this snapshot"),)
    assert any("Microsoft-managed" in text for text in profile_card.paragraphs)
    assert AUDIENCE in profile_card.paragraphs
    assert any("1 rule sends matching traffic" in text for text in policy_card.paragraphs)
    assert any("1 rule leaves matching traffic" in text for text in policy_card.paragraphs)
    assert any(
        "1 rule has an action that could not be translated" in text
        for text in policy_card.paragraphs
    )
    assert any("not direct group assignment" in text for text in policy_card.paragraphs)
    assert any(AUDIENCE in text for text in policy_card.paragraphs)
    assert policy_card.tables[0].rows == (
        ("Work profile", "Profile: Off in this snapshot. Connection: Off in this snapshot."),
    )
    rows = policy_card.tables[1].rows
    assert any("skip.example.test" in row[2] and "not a block" in row[1] for row in rows)
    assert "fallback" not in " ".join(profile_card.paragraphs)
    assert "sessionType" not in " ".join(profile_card.paragraphs)
    markdown, _ = render_reports(observed)
    readable = unescape(markdown["forwarding.md"])
    assert "Work traffic policy" in readable
    assert "not direct group assignment" in readable
    assert "skip.example.test" in readable


@pytest.mark.parametrize("associations", [None, [], [{"group": {"id": "opaque-group"}}]])
def test_opaque_or_empty_audience_and_application_ids_never_establish_targeting(
    observed: Observation,
    associations: JsonValue,
) -> None:
    profile = next(item for item in observed.resources if item.kind == "forwardingProfile")
    profile.spec["associations"] = associations
    profile.extensions.update(
        {
            "assignmentRules": None,
            "servicePrincipal": {"id": "opaque-principal", "appId": "opaque-app"},
        }
    )
    card = next(
        card for card in configuration_sections(observed)[0].cards if profile in card.resources
    )
    assert AUDIENCE in card.paragraphs
    assert not any("opaque-" in text for text in card.paragraphs)
    assert not any(
        "assigned to everyone" in text or "no assigned groups" in text for text in card.paragraphs
    )


def test_ids_and_unknown_property_names_are_not_primary_labels(observed: Observation) -> None:
    profile = next(item for item in observed.resources if item.kind == "forwardingProfile")
    profile.id = "00000000-0000-4000-8000-000000000001"
    profile.spec["name"] = profile.id
    result = labels(observed)
    assert result[(profile.kind, profile.id)].startswith("Unnamed profile")
    assert profile.id not in result[(profile.kind, profile.id)]
