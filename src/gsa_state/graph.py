from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from random import uniform
from typing import Protocol
from urllib.parse import urlsplit

import httpx
from pydantic import JsonValue, ValidationError

from gsa_state.catalog import Operation
from gsa_state.models import IDENTIFIER, CoverageStatus, JsonDocument
from gsa_state.safety import MAX_DOCUMENT_BYTES

GRAPH_ORIGIN = "https://graph.microsoft.com"


class ReadFailure(Exception):
    def __init__(self, status: CoverageStatus, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass(frozen=True)
class Page:
    items: list[dict[str, JsonValue]]


class CollectionSource(Protocol):
    def pages(self, operation: Operation, **identifiers: str) -> Iterator[Page]: ...


def collection_path(
    operation: Operation,
    identifiers: dict[str, str],
    *,
    include_app_assignments: bool = False,
) -> str:
    if not operation.inventory_enabled or operation.method != "GET" or not operation.path:
        raise ReadFailure(CoverageStatus.NOT_EXPOSED, "operation_not_enabled")
    if operation.inventory_opt_in == "app_assignments" and not include_app_assignments:
        raise ReadFailure(CoverageStatus.UNKNOWN, "app_assignment_opt_in_required")
    if any(not IDENTIFIER.fullmatch(value) for value in identifiers.values()):
        raise ReadFailure(CoverageStatus.FAILED, "invalid_identifier")
    try:
        return f"/{operation.version}{operation.path.format(**identifiers)}"
    except KeyError as error:
        raise ReadFailure(CoverageStatus.FAILED, "missing_identifier") from error


def parse_page(payload: JsonValue) -> tuple[Page, str | None]:
    if not isinstance(payload, dict):
        raise ReadFailure(CoverageStatus.FAILED, "invalid_collection")
    values = payload.get("value")
    if not isinstance(values, list):
        raise ReadFailure(CoverageStatus.FAILED, "invalid_collection")
    items: list[dict[str, JsonValue]] = []
    for item in values:
        if not isinstance(item, dict):
            raise ReadFailure(CoverageStatus.FAILED, "invalid_collection_item")
        items.append(item)
    next_link = payload.get("@odata.nextLink")
    if next_link is not None and (not isinstance(next_link, str) or not next_link):
        raise ReadFailure(CoverageStatus.FAILED, "invalid_next_link")
    return Page(items), next_link


def parse_response(payload: JsonValue, operation: Operation) -> tuple[Page, str | None]:
    if operation.response == "collection":
        return parse_page(payload)
    if not isinstance(payload, dict) or "value" in payload or "@odata.nextLink" in payload:
        raise ReadFailure(CoverageStatus.FAILED, "invalid_item_response")
    return Page([payload]), None


class GraphSource:
    """Only allowlisted GETs, including same-origin, same-path collection pagination."""

    def __init__(
        self,
        client: httpx.Client,
        token: Callable[[], str],
        *,
        allow_preview: bool = False,
        include_app_assignments: bool = False,
        sleep: Callable[[float], None] = time.sleep,
        max_attempts: int = 4,
        max_pages: int = 10_000,
    ) -> None:
        self.client = client
        self.token = token
        self.allow_preview = allow_preview
        self.include_app_assignments = include_app_assignments
        self.sleep = sleep
        self.max_attempts = max_attempts
        self.max_pages = max_pages

    def pages(self, operation: Operation, **identifiers: str) -> Iterator[Page]:
        path = collection_path(
            operation, identifiers, include_app_assignments=self.include_app_assignments
        )
        if operation.version == "beta" and not self.allow_preview:
            raise ReadFailure(CoverageStatus.FAILED, "preview_read_acknowledgement_required")
        initial_url = GRAPH_ORIGIN + path
        if operation.id == "forwarding-profiles.list":
            initial_url += "?$expand=policies($expand=policy)"
            if self.include_app_assignments:
                initial_url += ",servicePrincipal($select=id,appId)"
        elif operation.id == "service-principals.get":
            initial_url += "?$select=id,appId,displayName,appRoleAssignmentRequired"
        url: str | None = initial_url
        seen: set[str] = set()
        while url is not None:
            parts = urlsplit(url)
            if (
                parts.scheme != "https"
                or parts.netloc != "graph.microsoft.com"
                or parts.path != path
                or parts.fragment
                or url in seen
                or len(seen) >= self.max_pages
            ):
                raise ReadFailure(CoverageStatus.PARTIAL, "unsafe_or_repeated_next_link")
            seen.add(url)
            payload = self._get(url)
            page, url = parse_response(payload, operation)
            yield page

    def _get(self, url: str) -> JsonValue:
        for attempt in range(self.max_attempts):
            try:
                token = self.token()
                with self.client.stream(
                    "GET",
                    url,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/json",
                        "Prefer": "include-unknown-enum-members",
                    },
                    follow_redirects=False,
                ) as response:
                    status = response.status_code
                    retry_after = response.headers.get("Retry-After")
                    if status == 200:
                        body = bytearray()
                        for chunk in response.iter_bytes():
                            body.extend(chunk)
                            if len(body) > MAX_DOCUMENT_BYTES:
                                raise ReadFailure(CoverageStatus.FAILED, "response_size_limit")
                        try:
                            return JsonDocument.model_validate_json(body).root
                        except ValidationError as error:
                            raise ReadFailure(
                                CoverageStatus.FAILED, "invalid_json_response"
                            ) from error
            except httpx.TransportError:
                status = 503
                retry_after = None
            if status in {401, 403}:
                # A generic 403 is not authoritative evidence of missing licensing.
                raise ReadFailure(CoverageStatus.PERMISSION_DENIED, "authorization_failed")
            if status != 429 and status not in {500, 502, 503, 504}:
                raise ReadFailure(CoverageStatus.FAILED, f"http_{status}")
            if attempt + 1 == self.max_attempts:
                raise ReadFailure(CoverageStatus.FAILED, "transient_retries_exhausted")
            self.sleep(self._retry_delay(retry_after, attempt))
        raise ReadFailure(CoverageStatus.FAILED, "invalid_retry_configuration")

    @staticmethod
    def _retry_delay(value: str | None, attempt: int) -> float:
        if value is not None:
            try:
                delay = float(value)
            except ValueError:
                try:
                    date = parsedate_to_datetime(value)
                    if date.tzinfo is None:
                        date = date.replace(tzinfo=UTC)
                    delay = (date - datetime.now(UTC)).total_seconds()
                except (ValueError, TypeError, OverflowError):
                    delay = -1
            if 0 <= delay <= 300:
                return delay
            if delay > 300:
                raise ReadFailure(CoverageStatus.FAILED, "retry_after_exceeds_run_budget")
        return float(min(2**attempt + uniform(0, 1), 30))


class FixtureSource:
    def __init__(self, fixture: JsonValue, *, include_app_assignments: bool = False) -> None:
        if not isinstance(fixture, dict):
            raise ValueError("fixture must be a mapping")
        self.fixture = fixture
        self.include_app_assignments = include_app_assignments

    def pages(self, operation: Operation, **identifiers: str) -> Iterator[Page]:
        path = collection_path(
            operation, identifiers, include_app_assignments=self.include_app_assignments
        )
        entries = self.fixture.get(path)
        if not isinstance(entries, list):
            raise ReadFailure(CoverageStatus.UNKNOWN, "fixture_scope_missing")
        if not entries:
            raise ReadFailure(CoverageStatus.FAILED, "fixture_requires_at_least_one_page")
        if operation.response == "item" and len(entries) != 1:
            raise ReadFailure(CoverageStatus.FAILED, "fixture_requires_one_item")
        for entry in entries:
            if isinstance(entry, dict) and "fixtureError" in entry:
                status = entry["fixtureError"]
                if not isinstance(status, str):
                    raise ValueError("invalid fixture error")
                raise ReadFailure(CoverageStatus(status), "synthetic_read_failure")
            page, next_link = parse_response(entry, operation)
            if next_link is not None:
                raise ValueError("fixture pages are explicit; nextLink is not accepted")
            yield page
