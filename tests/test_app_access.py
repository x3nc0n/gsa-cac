from __future__ import annotations

import json
import socket
from html import unescape
from pathlib import Path

import httpx
import pytest
from cryptography.fernet import Fernet
from pydantic import JsonValue
from test_reports import _json_blocks
from test_site import TENANT, Page

from gsa_state.catalog import Catalog, Operation
from gsa_state.cli import main
from gsa_state.graph import FixtureSource, GraphSource, ReadFailure
from gsa_state.inventory import APP_ACCESS_SCOPE, inventory
from gsa_state.models import CoverageStatus, Observation
from gsa_state.reports import expected_scopes, render_reports, review_complete
from gsa_state.safety import canonical
from gsa_state.site import render_site
from gsa_state.storage import read_encrypted
from gsa_state.summaries import AUDIENCE

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/app-access.json"
SP = "00000000-0000-4000-8000-000000000101"
OTHER_SP = "00000000-0000-4000-8000-000000000102"
ITEM = f"/v1.0/servicePrincipals/{SP}"
ASSIGNMENTS = f"{ITEM}/appRoleAssignedTo"
PROFILES = "/beta/networkAccess/forwardingProfiles"


@pytest.fixture
def fixture() -> dict:
    return json.loads(FIXTURE.read_text())


def collect(fixture: dict, catalog: Catalog, *, enabled: bool = True) -> Observation:
    return inventory(
        FixtureSource(fixture, include_app_assignments=enabled),
        catalog,
        "synthetic",
        "fixture",
        include_app_assignments=enabled,
    )


def test_default_does_not_read_or_expand_app_access(fixture: dict, catalog: Catalog) -> None:
    class Tracked(FixtureSource):
        def pages(self, operation: Operation, **identifiers: str):
            assert operation.inventory_opt_in is None
            yield from super().pages(operation, **identifiers)

    observation = inventory(Tracked(fixture), catalog, "synthetic", "fixture")
    assert not any(
        item.kind in {"servicePrincipal", "appRoleAssignment"} for item in observation.resources
    )
    for operation in ("service-principals.get", "app-assignments.list"):
        record = next(item for item in observation.coverage if item.scope == f"catalog/{operation}")
        assert record.status == CoverageStatus.UNKNOWN
        assert record.reason == "opt_in_not_requested"
    assert APP_ACCESS_SCOPE not in {record.scope for record in observation.coverage}


def test_only_linked_object_ids_are_read_once_and_all_pages_retained(
    fixture: dict, catalog: Catalog
) -> None:
    calls = []

    class Tracked(FixtureSource):
        def pages(self, operation: Operation, **identifiers: str):
            calls.append((operation.id, identifiers))
            yield from super().pages(operation, **identifiers)

    fixture[PROFILES][0]["value"][1]["servicePrincipal"]["id"] = SP.upper()
    observation = inventory(
        Tracked(fixture, include_app_assignments=True),
        catalog,
        "synthetic",
        "fixture",
        include_app_assignments=True,
    )
    assert [
        identifiers["servicePrincipalId"]
        for operation, identifiers in calls
        if operation == "service-principals.get"
    ] == [SP, OTHER_SP]
    assert all(
        operation not in {"applications.list", "service-principals.list"} for operation, _ in calls
    )
    assignments = [item for item in observation.resources if item.kind == "appRoleAssignment"]
    assert len(assignments) == 3
    assert assignments[0].spec["principalDisplayName"] == "Synthetic project group"
    assert assignments[0].metadata["createdDateTime"] == "2026-01-01T00:00:00Z"
    assert assignments[0].extensions == {"futureAssignmentSetting": {"retained": True}}
    records = {record.scope: record for record in observation.coverage}
    assert records[ASSIGNMENTS.removeprefix("/v1.0/")].pages == 2
    assert records[ASSIGNMENTS.removeprefix("/v1.0/")].objects == 3
    assert records[f"servicePrincipals/{OTHER_SP}/appRoleAssignedTo"].status == (
        CoverageStatus.NOT_CONFIGURED
    )
    assert records[APP_ACCESS_SCOPE].objects == 2
    assert records[APP_ACCESS_SCOPE].complete
    assert records["forwardingProfiles/profile-no-link/servicePrincipal"].status == (
        CoverageStatus.NOT_CONFIGURED
    )


@pytest.mark.parametrize(
    "value",
    [
        {},
        {"appId": SP},
        {"id": "../users"},
        {"id": "not-an-object-uuid"},
        {"id": {"unexpected": True}},
        {"id": f"{{{SP}}}"},
        [],
    ],
)
def test_missing_or_invalid_link_does_not_fall_back_to_app_id_or_directory_search(
    fixture: dict, catalog: Catalog, value: JsonValue
) -> None:
    fixture[PROFILES][0]["value"] = [
        {"id": "profile", "servicePrincipal": value, "associations": [], "policies": []}
    ]
    observation = collect(fixture, catalog)
    assert not any(
        item.kind in {"servicePrincipal", "appRoleAssignment"} for item in observation.resources
    )
    records = {record.scope: record for record in observation.coverage}
    assert records["forwardingProfiles/profile/servicePrincipal"].status == CoverageStatus.UNKNOWN
    assert records[APP_ACCESS_SCOPE].status == CoverageStatus.PARTIAL
    assert not review_complete(observation)


@pytest.mark.parametrize(
    ("pages", "status", "count", "page_count"),
    [
        (None, CoverageStatus.UNKNOWN, 0, 0),
        ([{"value": []}], CoverageStatus.NOT_CONFIGURED, 0, 1),
        ([{"fixtureError": "permission_denied"}], CoverageStatus.PERMISSION_DENIED, 0, 0),
        ([{"fixtureError": "failed"}], CoverageStatus.FAILED, 0, 0),
        ([{"value": []}, {"fixtureError": "permission_denied"}], CoverageStatus.PARTIAL, 0, 1),
        ("partial", CoverageStatus.PARTIAL, 2, 1),
    ],
)
def test_absent_empty_denied_failed_and_partial_are_distinct(
    fixture: dict,
    catalog: Catalog,
    pages: object,
    status: CoverageStatus,
    count: int,
    page_count: int,
) -> None:
    if pages is None:
        del fixture[ASSIGNMENTS]
    elif pages == "partial":
        fixture[ASSIGNMENTS][1] = {"fixtureError": "permission_denied"}
    else:
        fixture[ASSIGNMENTS] = pages
    observation = collect(fixture, catalog)
    record = next(
        item for item in observation.coverage if item.scope == ASSIGNMENTS.removeprefix("/v1.0/")
    )
    assert (record.status, record.objects, record.pages) == (status, count, page_count)
    text = unescape(render_reports(observation)[0]["forwarding.md"])
    app_text = text.split("### Synthetic profile-linked app", 1)[1]
    first_app = app_text.split("### Synthetic optional-assignment app", 1)[0]
    assert ("read and returned empty" in first_app) == (status == CoverageStatus.NOT_CONFIGURED)
    if status == CoverageStatus.PERMISSION_DENIED:
        assert "access was refused" in first_app
    if count:
        assert "Synthetic project group" in first_app


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("resourceId", OTHER_SP),
        ("resourceId", None),
        ("principalId", None),
        ("appRoleId", []),
        ("principalType", None),
    ],
)
def test_incomplete_or_mismatched_assignment_fields_are_retained_but_not_complete(
    fixture: dict, catalog: Catalog, field: str, value: JsonValue
) -> None:
    fixture[ASSIGNMENTS][0]["value"][0][field] = value
    observation = collect(fixture, catalog)
    record = next(
        item for item in observation.coverage if item.scope == ASSIGNMENTS.removeprefix("/v1.0/")
    )
    assert record.status == CoverageStatus.PARTIAL
    assert record.reason == "app_access_fields_incomplete"
    assignment = next(item for item in observation.resources if item.id == "assignment-group")
    assert assignment.spec[field] == value
    if field == "resourceId":
        text = unescape(render_reports(observation)[0]["forwarding.md"])
        assert "Unverified app-access entry" in text


@pytest.mark.parametrize("required", [None, "true", 1, []])
def test_missing_null_or_unknown_app_requirement_is_not_a_boolean_default(
    fixture: dict, catalog: Catalog, required: JsonValue
) -> None:
    fixture[ITEM][0]["appRoleAssignmentRequired"] = required
    observation = collect(fixture, catalog)
    record = next(item for item in observation.coverage if item.scope == f"servicePrincipals/{SP}")
    assert record.status == CoverageStatus.PARTIAL
    text = unescape(render_reports(observation)[0]["forwarding.md"])
    app_text = text.split("### Synthetic profile-linked app", 1)[1]
    first_app = app_text.split("### Synthetic optional-assignment app", 1)[0]
    assert "requires an app assignment for access" not in first_app
    assert (
        "returned without a value" in first_app
        if required is None
        else ("not captured or recognized" in first_app)
    )


def test_item_denial_does_not_silently_discard_assignment_evidence(
    fixture: dict, catalog: Catalog
) -> None:
    fixture[ITEM] = [{"fixtureError": "permission_denied"}]
    observation = collect(fixture, catalog)
    assert len([item for item in observation.resources if item.kind == "appRoleAssignment"]) == 3
    assert "Synthetic project group" in unescape(render_reports(observation)[0]["forwarding.md"])
    fixture[ITEM] = [{"id": OTHER_SP, "appRoleAssignmentRequired": True}]
    observation = collect(fixture, catalog)
    assert not any(
        item.kind == "servicePrincipal" and item.id == SP for item in observation.resources
    )
    assert any(item.reason == "mismatched_resource_identity" for item in observation.coverage)


def test_complete_scopes_include_optional_discovery_links_items_and_lists(
    fixture: dict, catalog: Catalog
) -> None:
    observation = collect(fixture, catalog)
    observation.coverage = [item for item in observation.coverage if item.complete]
    assert review_complete(observation)
    scopes = expected_scopes(observation)
    for missing in (
        APP_ACCESS_SCOPE,
        "forwardingProfiles/profile-internet/servicePrincipal",
        f"servicePrincipals/{SP}",
        f"servicePrincipals/{SP}/appRoleAssignedTo",
    ):
        assert missing in scopes
        modified = observation.model_copy(deep=True)
        modified.coverage = [item for item in modified.coverage if item.scope != missing]
        assert not review_complete(modified)


def test_human_app_recipients_are_separate_from_unknown_traffic_targeting_and_all_detail_survives(
    fixture: dict, catalog: Catalog
) -> None:
    observation = collect(fixture, catalog)
    reports, _ = render_reports(observation)
    files, _ = render_site(observation, TENANT)
    page = Page(files["forwarding.html"])
    visible = "".join(page.visible)
    assert "Enterprise-app access (not traffic targeting)" in visible
    assert "Synthetic work internet; Synthetic private applications" in visible
    assert "Synthetic project group" in visible
    assert "Synthetic test user" in visible
    assert "Synthetic client application" in visible
    assert "not an exhaustive audience" in visible
    assert "not effective GSA traffic assignments" in visible
    assert "Group membership was not expanded" in visible
    assert AUDIENCE in visible
    assert SP not in visible
    assert "principalDisplayName" not in visible
    assert not any(tag in {"pre", "code", "script"} for tag, _ in page.visible_tags)
    for item in observation.resources:
        assert item.model_dump(mode="json") in page.blocks
        assert item.model_dump(mode="json") in _json_blocks(reports["forwarding.md"])
    assert render_site(observation, TENANT)[0] == files
    assert render_reports(observation)[0] == reports


def test_recipient_injection_and_unrecognized_types_are_not_interpreted(
    fixture: dict, catalog: Catalog
) -> None:
    hostile = '"><script>alert(1)</script>|[x](javascript:x)\n``````\n'
    fixture[ASSIGNMENTS][0]["value"][0]["principalDisplayName"] = hostile
    fixture[ASSIGNMENTS][0]["value"][0]["principalType"] = "Device"
    observation = collect(fixture, catalog)
    files, _ = render_site(observation, TENANT)
    page = Page(files["forwarding.html"])
    assert not any(tag in {"script", "img", "iframe"} for tag, _ in page.tags)
    assert hostile in "".join(page.text)
    assert "Recipient type not recognized" in "".join(page.visible)
    reports, _ = render_reports(observation)
    assert "<script>" not in reports["forwarding.md"].split("```", 1)[0]
    assert any(
        isinstance(block, dict) and block.get("spec", {}).get("principalDisplayName") == hostile
        for block in _json_blocks(reports["forwarding.md"])
    )


def test_more_than_one_hundred_assignments_are_fully_paged_and_rendered(
    fixture: dict, catalog: Catalog
) -> None:
    template = fixture[ASSIGNMENTS][0]["value"][0]
    fixture[ASSIGNMENTS] = [
        {
            "value": [
                {
                    **template,
                    "id": f"entry-{offset + index}",
                    "principalDisplayName": f"Person {offset + index}",
                }
                for index in range(size)
            ]
        }
        for offset, size in ((0, 100), (100, 31))
    ]
    observation = collect(fixture, catalog)
    assert len([item for item in observation.resources if item.kind == "appRoleAssignment"]) == 131
    page = Page(render_site(observation, TENANT)[0]["forwarding.html"])
    assert "131 entries returned" in "".join(page.visible)
    assert "Person 130" in "".join(page.visible)
    for assignment in (item for item in observation.resources if item.kind == "appRoleAssignment"):
        assert assignment.model_dump(mode="json") in page.blocks


def test_fixture_cli_encrypts_optional_data_and_builds_both_outputs_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("fixture collection and builds must be offline")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    encrypted = tmp_path / "app-access.enc"
    assert (
        main(
            [
                "inventory",
                "--fixture",
                str(FIXTURE),
                "--tenant",
                "synthetic",
                "--include-app-assignments",
                "--output",
                str(encrypted),
            ]
        )
        == 2
    )
    output = capsys.readouterr()
    assert not output.err
    assert "Synthetic project group" not in output.out
    assert SP not in output.out
    assert str(tmp_path) not in output.out
    assert b"Synthetic project group" not in encrypted.read_bytes()
    observation = Observation.model_validate_json(canonical(read_encrypted(encrypted)))
    assert any(item.kind == "appRoleAssignment" for item in observation.resources)
    assert (
        main(
            [
                "report",
                "--observed",
                str(encrypted),
                "--output-directory",
                str(tmp_path / "reports"),
                "--allow-plaintext",
            ]
        )
        == 2
    )
    assert (
        main(
            [
                "site",
                "--observed",
                str(encrypted),
                "--output-directory",
                str(tmp_path / "site"),
                "--tenant-id",
                TENANT,
                "--allow-plaintext",
            ]
        )
        == 2
    )
    assert "Synthetic project group" in (tmp_path / "site/forwarding.html").read_text()


def test_optional_secret_shaped_fields_are_sanitized_before_encryption(
    fixture: dict, catalog: Catalog
) -> None:
    fixture[ITEM][0]["passwordCredentials"] = [{"secretText": "synthetic-secret"}]
    fixture[ASSIGNMENTS][0]["value"][0]["future"] = {
        "access_token": "synthetic-secret",
        "safe": True,
    }
    observation = collect(fixture, catalog)
    encoded = canonical(observation.model_dump(mode="json"))
    assert b"synthetic-secret" not in encoded
    assert b"passwordCredentials" not in encoded
    render_reports(observation)


@pytest.mark.parametrize("enabled", [False, True])
def test_graph_opt_in_controls_profile_expansion_and_app_reads(
    catalog: Catalog, enabled: bool
) -> None:
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == ITEM:
            assert request.url.params["$select"] == (
                "id,appId,displayName,appRoleAssignmentRequired"
            )
            return httpx.Response(200, json={"id": SP, "appRoleAssignmentRequired": True})
        if request.url.path == PROFILES:
            expand = request.url.params["$expand"]
            assert expand == (
                "policies($expand=policy),servicePrincipal($select=id,appId)"
                if enabled
                else "policies($expand=policy)"
            )
        return httpx.Response(200, json={"value": []})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        reader = GraphSource(
            client, lambda: "synthetic", allow_preview=True, include_app_assignments=enabled
        )
        list(reader.pages(catalog.operation("forwarding-profiles.list")))
        for operation in ("service-principals.get", "app-assignments.list"):
            if enabled:
                list(reader.pages(catalog.operation(operation), servicePrincipalId=SP))
            else:
                with pytest.raises(ReadFailure, match="app_assignment_opt_in_required"):
                    list(reader.pages(catalog.operation(operation), servicePrincipalId=SP))
    assert len(requests) == (3 if enabled else 1)


def test_graph_assignment_pagination_cannot_leave_linked_app_scope(catalog: Catalog) -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            200,
            json={
                "value": [],
                "@odata.nextLink": f"https://graph.microsoft.com/v1.0/servicePrincipals/{OTHER_SP}/appRoleAssignedTo",
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        reader = GraphSource(client, lambda: "synthetic", include_app_assignments=True)
        with pytest.raises(ReadFailure, match="unsafe_or_repeated_next_link"):
            list(reader.pages(catalog.operation("app-assignments.list"), servicePrincipalId=SP))
    assert len(calls) == 1


@pytest.mark.parametrize("denied_second_page", [False, True])
def test_full_graph_inventory_follows_scoped_pagination_without_directory_enumeration(
    fixture: dict, catalog: Catalog, denied_second_page: bool
) -> None:
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        path = request.url.path
        assert path in fixture
        page = 1 if "$skiptoken" in request.url.params else 0
        if path == ASSIGNMENTS and page == 1 and denied_second_page:
            return httpx.Response(403, json={"error": {"message": "synthetic withheld data"}})
        payload = dict(fixture[path][page])
        if len(fixture[path]) > page + 1:
            payload["@odata.nextLink"] = (
                "https://graph.microsoft.com" + path + "?$skiptoken=opaque%2Bvalue"
            )
        return httpx.Response(200, json=payload)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        reader = GraphSource(
            client, lambda: "synthetic", allow_preview=True, include_app_assignments=True
        )
        observation = inventory(reader, catalog, "synthetic", "graph", include_app_assignments=True)
    assert len(requests) == 8
    assert all(request.method == "GET" for request in requests)
    record = next(
        record
        for record in observation.coverage
        if record.scope == ASSIGNMENTS.removeprefix("/v1.0/")
    )
    assert record.pages == (1 if denied_second_page else 2)
    assert record.objects == (2 if denied_second_page else 3)
    assert record.status == (
        CoverageStatus.PARTIAL if denied_second_page else CoverageStatus.COMPLETE
    )


@pytest.mark.parametrize("payload", [[], {"value": []}, {"id": SP, "@odata.nextLink": "bad"}])
def test_item_response_is_not_a_collection_or_paginated_result(
    catalog: Catalog, payload: JsonValue
) -> None:
    with httpx.Client(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=payload))
    ) as client:
        reader = GraphSource(client, lambda: "synthetic", include_app_assignments=True)
        with pytest.raises(ReadFailure, match="invalid_item_response"):
            list(reader.pages(catalog.operation("service-principals.get"), servicePrincipalId=SP))
