"""Build a tenant-isolated, static review site; never publish or acquire credentials."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Sequence
from html import escape
from pathlib import Path
from uuid import UUID

from pydantic import JsonValue

from gsa_state.models import Observation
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
from gsa_state.summaries import (
    AUDIENCE,
    READING_GUIDE,
    SummaryTable,
    configuration_sections,
    limitations,
    overview_tables,
)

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
details { border: 1px solid #888; border-radius: .4rem; margin: 1rem 0; padding: .8rem; }
summary { cursor: pointer; font-weight: 600; }
summary:focus-visible { outline: .2rem solid currentColor; }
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


def _table(caption: str, headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    heading = "".join(f'<th scope="col">{escape(header)}</th>' for header in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in row) + "</tr>" for row in rows
    )
    return (
        f'<div class="table-scroll" tabindex="0" role="region" aria-label="{escape(caption)}">'
        f"<table><caption>{escape(caption)}</caption><thead><tr>{heading}</tr></thead>"
        f"<tbody>{body}</tbody></table></div>\n"
    )


def _disclosure(content: str, title: str = "Technical details") -> str:
    return f"<details><summary>{escape(title)}</summary>{content}</details>\n"


def _summary_table(table: SummaryTable) -> str:
    rendered = _table(table.caption, table.headers, table.rows)
    if table.expandable:
        return _disclosure(
            rendered,
            f"Read {len(table.rows)} {'rule' if len(table.rows) == 1 else 'rules'} "
            "in plain English",
        )
    return rendered


def _page(title: str, body: str, complete: bool) -> str:
    status = (
        "The recorded reads finished; this is still not an end-to-end traffic check."
        if complete
        else "Some information is missing. Read the review limits before relying on this."
    )
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="robots" content="noindex, nofollow, noarchive">'
        f"<title>{escape(title)} | GSA review</title>"
        '<link rel="stylesheet" href="site.css"></head><body id="top">'
        '<header><p>GSA configuration review</p><nav aria-label="Reports">'
        '<a href="index.html">Overview</a><a href="forwarding.html">Traffic settings</a>'
        '<a href="coverage.html">Review limits</a><a href="/.auth/logout">Sign out</a>'
        f"</nav></header><main><h1>{escape(title)}</h1>"
        f'<p class="notice">{status}</p>'
        + _paragraphs(READING_GUIDE)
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
        "<h2>What was saved</h2>"
        + _paragraphs(
            "Synthetic fixture; not live evidence."
            if observed.source == "fixture"
            else "Graph-collected historical snapshot, not a current live read."
        )
        + _paragraphs(f"Collected: {observed.collected_at.isoformat()}.")
        + _paragraphs(AUDIENCE)
        + "".join(
            _summary_table(table)
            for table in overview_tables(observed, forwarding_statistics(observed))
        )
        + _paragraphs(
            "Domain-pattern counts are exact saved strings, not actual unique domains. "
            "No wildcards are expanded and no domain names are looked up."
        )
        + '<p><a href="forwarding.html">Read traffic settings</a> | '
        '<a href="coverage.html">Read review limits</a></p>'
        + _disclosure(
            _paragraphs(REVIEW_CAVEATS + PATTERN_CAVEATS)
            + _paragraphs(
                "Catalog revision is recorded snapshot provenance, not the installed catalog."
            )
            + _json(provenance)
            + _json(dict(sorted(counts.items())))
            + _json(forwarding_statistics(observed))
        )
    )
    forwarding = ""
    for section in configuration_sections(observed):
        forwarding += f"<section><h2>{escape(section.title)}</h2>"
        if not section.cards:
            forwarding += _paragraphs(
                "No entries were returned. This alone does not establish that none exist; "
                "read the review limits."
            )
        for card in section.cards:
            technical = _paragraphs(REVIEW_CAVEATS)
            for item in card.resources:
                technical += (
                    f"<h4>{escape(item.kind)} / {escape(item.id)}</h4>"
                    + _json(item.model_dump(mode="json"))
                    + '<div class="notes">'
                    + resource_review(item, policies, rules, records, text=escape, json_block=_json)
                    + "</div>"
                )
            forwarding += (
                f"<article><h3>{escape(card.title)}</h3>"
                + "".join(_paragraphs(paragraph) for paragraph in card.paragraphs)
                + "".join(_summary_table(table) for table in card.tables)
                + _disclosure(technical)
                + "</article>"
            )
        forwarding += "</section>"
    missing: list[JsonValue] = [
        scope for scope in sorted(expected_scopes(observed) - records.keys())
    ]
    coverage = (
        "<h2>What still needs checking</h2>"
        + _paragraphs(
            "Missing information is not proof that a feature is unused or a rule does not exist. "
            "Empty connection lists and application identifiers do not establish group assignments."
        )
        + "".join(_paragraphs(note) for note in limitations(observed, len(missing)))
        + _table(
            "Saved read results",
            ("Check", "Count"),
            (
                ("Reads recorded", str(len(records))),
                ("Reads with limits", str(sum(not record.complete for record in records.values()))),
                ("Expected areas without read results", str(len(missing))),
            ),
        )
        + _disclosure(
            _paragraphs(REVIEW_CAVEATS + COVERAGE_CAVEATS)
            + "".join(
                _json(record.model_dump(mode="json"))
                for record in sorted(observed.coverage, key=lambda record: record.scope)
            )
            + "<h3>Expected scopes without coverage (unknown)</h3>"
            + _json(missing)
            + _paragraphs(
                "Additional unsupported feature scopes may not be enumerated. "
                "Zero relationship counters do not establish empty relationships."
            )
        )
    )
    return {
        "index.html": _page("Overview", overview, complete),
        "forwarding.html": _page("What your traffic settings say", forwarding, complete),
        "coverage.html": _page("Review limits", coverage, complete),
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
