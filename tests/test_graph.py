from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest

from gsa_state.catalog import Catalog
from gsa_state.graph import GraphSource, ReadFailure
from gsa_state.models import CoverageStatus

PATH = "/beta/networkAccess/forwardingProfiles"


def source(
    handler: Callable[[httpx.Request], httpx.Response],
    delays: list[float] | None = None,
) -> GraphSource:
    return GraphSource(
        httpx.Client(transport=httpx.MockTransport(handler)),
        lambda: "synthetic-token",
        allow_preview=True,
        sleep=(delays if delays is not None else []).append,
    )


def test_paginates_without_reconstructing_skip_token(catalog: Catalog) -> None:
    requests: list[httpx.Request] = []
    next_url = "https://graph.microsoft.com" + PATH + "?$skiptoken=opaque%2Bvalue"

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(
                200,
                json={
                    "value": [{"id": "one"}],
                    "@odata.nextLink": next_url,
                },
            )
        assert str(request.url) == next_url
        assert request.headers["Prefer"] == "include-unknown-enum-members"
        return httpx.Response(200, json={"value": [{"id": "two"}]})

    pages = list(source(handler).pages(catalog.operation("forwarding-profiles.list")))
    assert [page.items[0]["id"] for page in pages] == ["one", "two"]
    assert all(request.method == "GET" for request in requests)


@pytest.mark.parametrize(
    "next_link",
    [
        "https://attacker.example.test/beta/networkAccess/forwardingProfiles",
        "https://graph.microsoft.com/v1.0/users",
        "https://graph.microsoft.com:443" + PATH,
        "http://graph.microsoft.com" + PATH,
        "https://graph.microsoft.com@attacker.example.test" + PATH,
        "https://graph.microsoft.com" + PATH + "#fragment",
    ],
)
def test_rejects_unsafe_pagination(catalog: Catalog, next_link: str) -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"value": [], "@odata.nextLink": next_link})

    with pytest.raises(ReadFailure, match="unsafe_or_repeated"):
        list(source(handler).pages(catalog.operation("forwarding-profiles.list")))
    assert len(calls) == 1


def test_repeated_next_link_and_redirect_are_not_followed(catalog: Catalog) -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(302, headers={"Location": "https://attacker.example.test"})

    with pytest.raises(ReadFailure, match="http_302"):
        list(source(handler).pages(catalog.operation("forwarding-profiles.list")))
    assert len(calls) == 1


def test_retry_after_is_honored(catalog: Catalog) -> None:
    calls = []
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return httpx.Response(200, json={"value": []})

    list(source(handler, delays).pages(catalog.operation("forwarding-profiles.list")))
    assert delays == [7]
    assert len(calls) == 2


@pytest.mark.parametrize("status", [401, 403])
def test_auth_failure_is_not_missing_license(catalog: Catalog, status: int) -> None:
    with pytest.raises(ReadFailure) as error:
        list(
            source(lambda _: httpx.Response(status)).pages(
                catalog.operation("forwarding-profiles.list")
            )
        )
    assert error.value.status == CoverageStatus.PERMISSION_DENIED


def test_transients_exhaust_budget(catalog: Catalog) -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(503)

    with pytest.raises(ReadFailure, match="transient_retries_exhausted"):
        list(source(handler).pages(catalog.operation("forwarding-profiles.list")))
    assert len(calls) == 4


def test_preview_and_write_denials_happen_before_http(catalog: Catalog) -> None:
    def unexpected(_: httpx.Request) -> httpx.Response:
        pytest.fail("no request should be sent")

    reader = source(unexpected)
    reader.allow_preview = False
    with pytest.raises(ReadFailure, match="preview_read_acknowledgement"):
        list(reader.pages(catalog.operation("forwarding-profiles.list")))
    with pytest.raises(ReadFailure, match="operation_not_enabled"):
        list(reader.pages(catalog.operation("v2-policies.create")))
    with pytest.raises(ReadFailure, match="invalid_identifier"):
        list(reader.pages(catalog.operation("forwarding-rules.list"), policyId="../users"))


def test_repeated_pagination_link_stops_before_third_request(catalog: Catalog) -> None:
    next_link = "https://graph.microsoft.com" + PATH + "?$skiptoken=repeat"
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"value": [], "@odata.nextLink": next_link})

    with pytest.raises(ReadFailure, match="unsafe_or_repeated"):
        list(source(handler).pages(catalog.operation("forwarding-profiles.list")))
    assert len(calls) == 2


@pytest.mark.parametrize(
    "payload",
    [
        {"value": "not-a-list"},
        {"value": [None]},
        {"value": [], "@odata.nextLink": 3},
    ],
)
def test_malformed_collections_fail_explicitly(catalog: Catalog, payload: dict) -> None:
    with pytest.raises(ReadFailure, match="invalid_"):
        list(
            source(lambda _: httpx.Response(200, json=payload)).pages(
                catalog.operation("forwarding-profiles.list")
            )
        )


def test_excessive_retry_after_is_not_silently_shortened(catalog: Catalog) -> None:
    delays: list[float] = []
    with pytest.raises(ReadFailure, match="retry_after_exceeds_run_budget"):
        list(
            source(lambda _: httpx.Response(429, headers={"Retry-After": "1000"}), delays).pages(
                catalog.operation("forwarding-profiles.list")
            )
        )
    assert delays == []
