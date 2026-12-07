"""Build a tenant-isolated, static review site; never publish or acquire credentials."""

from __future__ import annotations

import json
import re
from collections import Counter
from html import escape
from pathlib import Path
from uuid import UUID

from pydantic import JsonValue

from gsa_state.models import Observation, ObservedResource
from gsa_state.reports import (
    COVERAGE_CAVEATS,
    PATTERN_CAVEATS,
    REVIEW_CAVEATS,
    expected_scopes,
    forwarding_statistics,
    resource_review,
    review_complete,
    validate_review,
)
from gsa_state.safety import SafetyError
from gsa_state.storage import write_new_private

_STYLE = """\
:root { color-scheme: light dark; font-family: system-ui, sans-serif; line-height: 1.5; }
body { max-width: 100rem; margin: auto; padding: 1rem; }
a { color: #1762be; text-underline-offset: .15em; }
a:focus-visible { outline: .2rem solid currentColor; outline-offset: .2rem; }
nav { display: flex; flex-wrap: wrap; gap: 1rem; margin: 1rem 0; }
.notice { border-left: .3rem solid #b75a00; padding: .5rem 1rem; }
.table-scroll { overflow-x: auto; margin: 1rem 0 2rem; }
table { border-collapse: collapse; width: 100%; }
caption { text-align: left; font-weight: bold; margin-bottom: .5rem; }
th, td { border: 1px solid #888; padding: .6rem; text-align: left; vertical-align: top; }
th { background: #e8edf4; color: #151515; }
td { overflow-wrap: anywhere; min-width: 7rem; }
pre { padding: 1rem; border: 1px solid #888; white-space: pre-wrap; overflow-wrap: anywhere; }
code { font-family: ui-monospace, monospace; white-space: pre-wrap; }
.notes { white-space: pre-wrap; overflow-wrap: anywhere; }
article { margin: 2rem 0; border-top: 1px solid #888; }
footer { margin-top: 3rem; }
@media (prefers-color-scheme: dark) {
  a { color: #9dc5ff; } th { background: #293344; color: #fff; }
}
@media (max-width: 40rem) { body { padding: .6rem; } th, td { padding: .4rem; } }
"""

_CSP = (
    "default-src 'none'; script-src 'none'; style-src 'self'; "
    "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'"
)


def _tenant_uuid(value: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value):
        raise SafetyError("site requires a canonical tenant UUID (value withheld)")
    identifier = UUID(value)
    if identifier.int in {0, (1 << 128) - 1}:
        raise SafetyError("site requires a non-placeholder tenant UUID (value withheld)")
    return str(identifier)


def _configuration(tenant_id: str) -> dict[str, JsonValue]:
    return {
        "routes": [{"route": "/*", "allowedRoles": ["authenticated"]}],
        "responseOverrides": {"401": {"statusCode": 302, "redirect": "/.auth/login/aad"}},
        "auth": {
            "identityProviders": {
                "azureActiveDirectory": {
                    "registration": {
                        "openIdIssuer": f"https://login.microsoftonline.com/{tenant_id}/v2.0",
                        "clientIdSettingName": "AZURE_CLIENT_ID",
                        "clientSecretSettingName": "OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID",
                    },
                },
            },
        },
        "globalHeaders": {
            "Cache-Control": "no-store, private, max-age=0",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Content-Security-Policy": _CSP,
        },
    }


def _json(value: JsonValue) -> str:
    content = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    return f'<pre><code class="language-json">{escape(content)}</code></pre>\n'


def _paragraphs(value: str) -> str:
    return "".join(f"<p>{escape(paragraph)}</p>\n" for paragraph in value.strip().split("\n\n"))


def _table(caption: str, headers: list[str], rows: list[list[str]]) -> str:
    heading = "".join(f'<th scope="col">{escape(header)}</th>' for header in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in row) + "</tr>" for row in rows
    )
    return (
        f'<div class="table-scroll" tabindex="0" role="region" aria-label="{escape(caption)}">'
        f"<table><caption>{escape(caption)}</caption><thead><tr>{heading}</tr></thead>"
        f"<tbody>{body}</tbody></table></div>\n"
    )


def _field(resource: ObservedResource, name: str) -> str:
    if name not in resource.spec:
        return "Not returned"
    return json.dumps(resource.spec[name], sort_keys=True, ensure_ascii=True, allow_nan=False)


def _page(title: str, body: str, complete: bool) -> str:
    status = "Complete recorded/expected read scopes" if complete else "INCOMPLETE coverage"
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="robots" content="noindex, nofollow, noarchive">'
        f"<title>{escape(title)} | GSA review</title>"
        '<link rel="stylesheet" href="site.css"></head><body id="top">'
        '<header><p>GSA configuration review</p><nav aria-label="Reports">'
        '<a href="index.html">Overview</a><a href="forwarding.html">Forwarding</a>'
        '<a href="coverage.html">Coverage</a><a href="/.auth/logout">Sign out</a>'
        f"</nav></header><main><h1>{escape(title)}</h1>"
        f'<p class="notice">{status}. This is not complete tenant coverage.</p>'
        + _paragraphs(REVIEW_CAVEATS)
        + body
        + '</main><footer><a href="#top">Back to top</a>'
        "<p>Snapshot only. Authorized viewers can still copy or save plaintext; "
        "authentication and no-store headers do not prevent exfiltration.</p>"
        "</footer></body></html>\n"
    )


def render_site(observed: Observation, tenant_id: str) -> tuple[dict[str, str], bool]:
    tenant_id = _tenant_uuid(tenant_id)
    observed = validate_review(observed)
    complete = review_complete(observed)
    counts = Counter(item.kind for item in observed.resources)
    records = {record.scope: record for record in observed.coverage}
    ordered = sorted(observed.resources, key=lambda item: (item.kind, item.scope, item.id))
    policies = [item for item in ordered if item.kind == "forwardingPolicy"]
    rules = [item for item in ordered if item.kind == "forwardingRule"]
    provenance = observed.model_dump(mode="json", exclude={"resources", "coverage"})
    overview = (
        "<h2>Snapshot provenance</h2>"
        + _paragraphs(
            "Synthetic fixture; not live evidence."
            if observed.source == "fixture"
            else "Graph-collected historical snapshot, not a current live read."
        )
        + _paragraphs(
            "Catalog revision is recorded snapshot provenance, not the installed catalog."
        )
        + _json(provenance)
        + _table(
            "Returned resource objects",
            ["Kind", "Count"],
            [[kind, str(count)] for kind, count in sorted(counts.items())],
        )
        + _table(
            "Read coverage",
            ["Measure", "Count"],
            [
                ["Recorded scopes", str(len(records))],
                [
                    "Incomplete records",
                    str(sum(not record.complete for record in records.values())),
                ],
                [
                    "Expected scopes without a record",
                    str(len(expected_scopes(observed) - records.keys())),
                ],
            ],
        )
        + "<h2>Rule objects and returned FQDN patterns</h2>"
        + _paragraphs(PATTERN_CAVEATS)
        + _table(
            "Returned rule and pattern counts",
            ["Metric", "Value"],
            [
                [key.replace("_", " "), json.dumps(value, sort_keys=True)]
                for key, value in forwarding_statistics(observed).items()
            ],
        )
        + '<p><a href="forwarding.html">All configuration and relationships</a> | '
        '<a href="coverage.html">All coverage and missing expected scopes</a></p>'
    )
    forwarding = (
        "<h2>At a glance</h2>"
        + _paragraphs(
            "Display order is scope/ID order within each kind, not evaluation precedence. "
            "Missing priority is unknown. Names never resolve relationships. Not returned, "
            "null, [] and {} remain distinct; no defaults have been filled in."
        )
        + '<p><a href="#details">Read every returned field and relationship</a></p>'
    )
    for kind, fields in (
        (
            "forwardingProfile",
            ["name", "state", "priority", "platforms", "associations", "policies"],
        ),
        ("forwardingPolicy", ["name", "state", "trafficForwardingType"]),
        (
            "forwardingRule",
            ["name", "ruleType", "action", "priority", "destinations", "protocol", "ports"],
        ),
    ):
        items = [item for item in ordered if item.kind == kind]
        forwarding += _table(
            f"{kind}: {len(items)} returned objects",
            ["ID", "Scope", "Management label", *fields],
            [
                [item.id, item.scope, item.management, *[_field(item, field) for field in fields]]
                for item in items
            ],
        )
    forwarding += '<h2 id="details">All returned resources and relationship review</h2>'
    for number, item in enumerate(ordered, 1):
        forwarding += (
            f"<article><h3>Resource {number}: {escape(item.kind)} / {escape(item.id)}</h3>"
            "<p>Complete returned resource, including spec, metadata, unknown extensions, "
            "scope and unavailable fields. Omitted keys mean not returned.</p>"
            + _json(item.model_dump(mode="json"))
            + '<div class="notes">'
            + resource_review(item, policies, rules, records, text=escape, json_block=_json)
            + "</div></article>"
        )
    coverage = (
        _paragraphs(COVERAGE_CAVEATS)
        + _table(
            "Every recorded scope",
            ["Scope", "Status", "Reason", "Operation", "Pages", "Objects"],
            [
                [
                    record.scope,
                    record.status.value,
                    json.dumps(record.reason),
                    json.dumps(record.operation),
                    str(record.pages),
                    str(record.objects),
                ]
                for record in sorted(observed.coverage, key=lambda record: record.scope)
            ],
        )
        + "<h2>Complete coverage records</h2>"
    )
    for record in sorted(observed.coverage, key=lambda record: record.scope):
        coverage += _json(record.model_dump(mode="json"))
    missing: list[JsonValue] = [
        scope for scope in sorted(expected_scopes(observed) - records.keys())
    ]
    coverage += (
        "<h2>Expected scopes without coverage: unknown</h2>"
        + _json(missing)
        + _paragraphs(
            "Additional unsupported feature scopes may not be enumerated. Unknown is not "
            "absent. Zero relationship counters do not establish empty relationships; "
            "consult the forwarding details and exact collection read scope."
        )
    )
    return {
        "index.html": _page("Overview", overview, complete),
        "forwarding.html": _page("Forwarding configuration", forwarding, complete),
        "coverage.html": _page("Coverage", coverage, complete),
        "site.css": _STYLE,
        "staticwebapp.config.json": json.dumps(_configuration(tenant_id), indent=2, sort_keys=True)
        + "\n",
    }, complete


def write_site(
    observed: Observation,
    directory: Path,
    tenant_id: str,
    *,
    allow_plaintext: bool = False,
) -> bool:
    if not allow_plaintext:
        raise SafetyError("site requires --allow-plaintext")
    files, complete = render_site(observed, tenant_id)
    directory.mkdir(mode=0o700, exist_ok=False)
    for name, content in files.items():
        write_new_private(directory / name, content)
    return complete
