from __future__ import annotations

import json
import socket
import stat
from html.parser import HTMLParser
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from gsa_state.cli import main
from gsa_state.models import Coverage, CoverageStatus, Observation
from gsa_state.reports import forwarding_statistics, render_reports
from gsa_state.safety import SafetyError
from gsa_state.site import render_site, write_site
from gsa_state.storage import write_encrypted

TENANT = "00000000-0000-4000-8000-000000000001"  # Synthetic UUID, not a tenant.
FILES = {"index.html", "forwarding.html", "coverage.html", "site.css", "staticwebapp.config.json"}


class Page(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.text: list[str] = []
        self.blocks: list[object] = []
        self.code: list[str] | None = None
        self.details = 0
        self.in_summary = False
        self.visible: list[str] = []
        self.visible_tags: list[tuple[str, dict[str, str | None]]] = []
        self.feed(source)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        self.tags.append((tag, attributes))
        if tag == "details":
            assert "open" not in attributes
            self.details += 1
        elif tag == "summary":
            self.in_summary = True
        if not self.details:
            self.visible_tags.append((tag, attributes))
        if tag in {"pre", "code"}:
            assert self.details > 0, "technical JSON must be inside a closed disclosure"
        if tag == "code" and attributes.get("class") == "language-json":
            assert self.code is None
            self.code = []

    def handle_data(self, data: str) -> None:
        self.text.append(data)
        if not self.details or self.details == 1 and self.in_summary:
            self.visible.append(data)
        if self.code is not None:
            self.code.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "code" and self.code is not None:
            self.blocks.append(json.loads("".join(self.code)))
            self.code = None
        if tag == "summary":
            self.in_summary = False
        elif tag == "details":
            self.details -= 1


def test_site_contains_complete_detail_navigation_and_local_assets(observed: Observation) -> None:
    files, complete = render_site(observed, TENANT)
    assert not complete
    assert set(files) == FILES
    forwarding = Page(files["forwarding.html"])
    coverage = Page(files["coverage.html"])
    for resource in observed.resources:
        assert resource.model_dump(mode="json") in forwarding.blocks
    for record in observed.coverage:
        assert record.model_dump(mode="json") in coverage.blocks
    for name in ("index.html", "forwarding.html", "coverage.html"):
        page = Page(files[name])
        text = "".join(page.text)
        assert "not destination or domain counts" in text
        assert "wildcards are not individual domains" in text
        assert "not proof of user authorship" in text
        assert "Some information is missing" in text
        assert any(tag == "table" for tag, _ in page.tags)
        hrefs = {attrs["href"] for tag, attrs in page.tags if tag in {"a", "link"}}
        assert {"index.html", "forwarding.html", "coverage.html", "site.css"} <= hrefs
        assert all(href in FILES or href in {"/.auth/logout", "#top", "#details"} for href in hrefs)
        assert not any(tag in {"script", "iframe", "img", "object", "base"} for tag, _ in page.tags)
    assert "overflow-x: auto" in files["site.css"]
    assert "text-overflow" not in files["site.css"]
    assert "url(" not in files["site.css"]
    assert "@import" not in files["site.css"]


def test_html_escapes_hostile_values_and_backticks_without_data_loss(observed: Observation) -> None:
    hostile = '"><script>alert(1)</script><img src=x onerror=alert(1)>|[a](javascript:x)\n``````\n'
    observed.resources[0].id = hostile
    observed.resources[0].spec.update(
        {
            "name": hostile,
            "associations": [{"nested": hostile}],
            "policies": [{"id": hostile, "policy": {"id": hostile}}],
        }
    )
    observed.resources[0].metadata["version"] = hostile
    observed.resources[0].extensions["nested"] = {"rich": [hostile, None, {}, []]}
    observed.resources[0].unavailable_fields = [hostile]
    observed.coverage[0].reason = hostile
    observed.catalog_revision = hostile
    files, _ = render_site(observed, TENANT)
    for name in ("index.html", "forwarding.html", "coverage.html"):
        page = Page(files[name])
        assert not any(tag in {"script", "img", "iframe"} for tag, _ in page.tags)
        for _, attrs in page.tags:
            assert not any(key.startswith("on") for key in attrs)
            assert "javascript:" not in str(attrs)
    forwarding = Page(files["forwarding.html"])
    assert observed.resources[0].model_dump(mode="json") in forwarding.blocks
    assert hostile in "".join(forwarding.text)
    assert "UNRESOLVED: missing linked policy" in "".join(forwarding.text)
    assert "``````" in files["forwarding.html"]


def test_many_rules_orphans_and_other_resources_are_all_rendered(observed: Observation) -> None:
    rule = next(item for item in observed.resources if item.kind == "forwardingRule")
    observed.resources.extend(
        rule.model_copy(update={"id": f"synthetic-rule-{index:03d}"}) for index in range(125)
    )
    observed.resources.append(rule.model_copy(update={"id": "orphan", "scope": "unmatched"}))
    observed.resources.append(rule.model_copy(update={"id": "other", "kind": "settings"}))
    files, _ = render_site(observed, TENANT)
    page = Page(files["forwarding.html"])
    actual = [block for block in page.blocks if isinstance(block, dict) and "kind" in block]
    assert len(actual) == len(observed.resources)
    assert {block["id"] for block in actual} == {item.id for item in observed.resources}
    assert "Read 126 rules in plain English" in "".join(page.text)
    assert "UNMATCHED/AMBIGUOUS rule scope" in "".join(page.text)
    first = files.copy()
    observed.resources.reverse()
    observed.coverage.reverse()
    assert render_site(observed, TENANT)[0] == first


def test_fqdn_ip_breakdown_and_distinct_patterns_are_literal_not_domains(
    observed: Observation,
) -> None:
    rule = next(item for item in observed.resources if item.kind == "forwardingRule")
    rule.spec["destinations"] = [
        {"value": "*.example.test"},
        {"value": "a.example.test"},
        {"value": "*.example.test"},
        {"@odata.type": "#microsoft.graph.networkaccess.ipSubnet", "value": "192.0.2.0/24"},
        {"value": None},
    ]
    for identifier, spec in (
        ("second", {"ruleType": "fqdn", "destinations": [{"value": "A.example.test"}]}),
        ("repeat", {"ruleType": "fqdn", "destinations": [{"value": "*.example.test"}]}),
        ("missing-list", {"ruleType": "fqdn"}),
        (
            "typed",
            {
                "destinations": [
                    {
                        "@odata.type": "#microsoft.graph.networkaccess.fqdn",
                        "value": "typed.example.test",
                    },
                ]
            },
        ),
        ("untyped", {"destinations": [{"value": "not-classified.example.test"}]}),
        ("ip", {"ruleType": "ipSubnet", "destinations": [{"value": "192.0.2.0/24"}]}),
        ("ip-address", {"ruleType": "ipAddress", "destinations": [{"value": "192.0.2.1"}]}),
        ("ip-range", {"ruleType": "ipRange"}),
    ):
        observed.resources.append(rule.model_copy(update={"id": identifier, "spec": spec}))
    expected = {
        "rule_objects": 9,
        "fqdn_rule_objects": 4,
        "ip_rule_objects": 3,
        "other_or_unknown_rule_objects": 2,
        "rule_objects_by_returned_rule_type": {
            "fqdn": 4,
            "ipSubnet": 1,
            "ipAddress": 1,
            "ipRange": 1,
            "not_returned_or_invalid": 2,
        },
        "fqdn_pattern_occurrences": 6,
        "distinct_returned_fqdn_patterns": 4,
        "fqdn_rules_with_unavailable_destination_lists": 1,
        "unrecognized_fqdn_destination_entries": 2,
    }
    assert forwarding_statistics(observed) == expected
    files, _ = render_site(observed, TENANT)
    text = "".join(Page(files["index.html"]).text)
    assert "Distinct domain-pattern strings" in text
    assert "NOT counts of actual unique domains" in text
    assert "No wildcard expansion" in text
    markdown, _ = render_reports(observed)
    assert '"distinct_returned_fqdn_patterns": 4' in markdown["overview.md"]


def test_configuration_protects_every_route_with_single_tenant_auth(observed: Observation) -> None:
    files, _ = render_site(observed, TENANT)
    config = json.loads(files["staticwebapp.config.json"])
    assert config["routes"] == [{"route": "/*", "allowedRoles": ["authenticated"]}]
    assert "navigationFallback" not in config
    assert config["responseOverrides"] == {
        "401": {"statusCode": 302, "redirect": "/.auth/login/aad"},
    }
    providers = config["auth"]["identityProviders"]
    assert set(providers) == {"azureActiveDirectory"}
    assert providers["azureActiveDirectory"] == {
        "registration": {
            "openIdIssuer": f"https://login.microsoftonline.com/{TENANT}/v2.0",
            "clientIdSettingName": "AZURE_CLIENT_ID",
            "clientSecretSettingName": "OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID",
        },
    }
    headers = config["globalHeaders"]
    assert "no-store" in headers["Cache-Control"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert "script-src 'none'" in headers["Content-Security-Policy"]
    assert "style-src 'self'" in headers["Content-Security-Policy"]
    # A single all-methods wildcard covers pages, assets, aliases, and future deep links.
    for path in ["/", *[f"/{name}" for name in files], "/forwarding", "/nested/anything"]:
        matched = next(route for route in config["routes"] if path.startswith(route["route"][:-1]))
        assert matched["allowedRoles"] == ["authenticated"]
        assert "methods" not in matched
    assert "/common" not in files["staticwebapp.config.json"]
    assert "/organizations" not in files["staticwebapp.config.json"]


@pytest.mark.parametrize(
    "tenant",
    [
        "common",
        "organizations",
        "",
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "00000000000040008000000000000001",
        f"{{{TENANT}}}",
        f" {TENANT}",
        f"{TENANT}/../common",
        "<script>synthetic</script>",
    ],
)
def test_invalid_tenant_ids_rejected_before_output(
    observed: Observation,
    tmp_path: Path,
    tenant: str,
) -> None:
    output = tmp_path / "site"
    with pytest.raises(SafetyError, match="value withheld"):
        write_site(observed, output, tenant, allow_plaintext=True)
    assert not output.exists()


@pytest.mark.parametrize(
    "extensions",
    [
        {"password": "synthetic"},
        {"nested": [{"value": "Bearer synthetic-sensitive"}]},
        {"nested": {"value": "-----BEGIN PRIVATE KEY-----"}},
    ],
)
def test_programmatic_secret_bypass_rejected_before_site_creation(
    observed: Observation,
    tmp_path: Path,
    extensions: dict[str, object],
) -> None:
    observed.resources[0] = observed.resources[0].model_copy(update={"extensions": extensions})
    output = tmp_path / "site"
    with pytest.raises(SafetyError, match="credential-shaped"):
        write_site(observed, output, TENANT, allow_plaintext=True)
    assert not output.exists()


def test_cli_build_is_offline_restricted_and_does_not_log_values(
    observed: Observation,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def no_network(*args: object, **kwargs: object) -> None:
        pytest.fail("site build must not use network")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    snapshot = tmp_path / "sensitive-observed.enc"
    output = tmp_path / "sensitive-site"
    write_encrypted(snapshot, observed.model_dump(mode="json"))
    args = [
        "site",
        "--observed",
        str(snapshot),
        "--output-directory",
        str(output),
        "--tenant-id",
        TENANT,
    ]
    with pytest.raises(SystemExit):
        main(args)
    assert not output.exists()
    assert main([*args, "--allow-plaintext"]) == 2
    assert {path.name for path in output.iterdir()} == FILES
    assert stat.S_IMODE(output.stat().st_mode) == 0o700
    for path in output.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    contents = {path.name: path.read_bytes() for path in output.iterdir()}
    assert main([*args, "--allow-plaintext"]) == 1
    assert {path.name: path.read_bytes() for path in output.iterdir()} == contents
    assert not any(snapshot.read_bytes() in content for content in contents.values())
    captured = capsys.readouterr()
    assert '"result": "site_incomplete"' in captured.out
    for value in (str(snapshot), str(output), TENANT, "mail.example.test"):
        assert value not in captured.out + captured.err


@pytest.mark.parametrize("existing", ["directory", "file", "symlink", "dangling-symlink"])
def test_site_refuses_existing_paths_including_symlinks(
    observed: Observation,
    tmp_path: Path,
    existing: str,
) -> None:
    output = tmp_path / "site"
    if existing == "directory":
        output.mkdir()
    elif existing == "file":
        output.write_text("unchanged")
    else:
        target = tmp_path / "target"
        if existing == "symlink":
            target.mkdir()
        output.symlink_to(target, target_is_directory=True)
    with pytest.raises(FileExistsError):
        write_site(observed, output, TENANT, allow_plaintext=True)
    if existing == "symlink":
        assert list((tmp_path / "target").iterdir()) == []
    elif existing == "file":
        assert output.read_text() == "unchanged"


def test_site_rejects_bad_encryption_and_schema_before_output(
    observed: Observation,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = Fernet.generate_key()
    monkeypatch.setenv("GSA_STATE_KEY", key.decode())
    snapshot = tmp_path / "input.enc"
    output = tmp_path / "site"
    with pytest.raises(SafetyError, match="allow-plaintext"):
        write_site(observed, output, TENANT)
    assert not output.exists()
    args = [
        "site",
        "--observed",
        str(snapshot),
        "--output-directory",
        str(output),
        "--tenant-id",
        TENANT,
        "--allow-plaintext",
    ]
    for content in (
        b"plaintext",
        Fernet(key).encrypt(b'{"invalid": "synthetic"}'),
        Fernet(key).encrypt(b'{"password": "synthetic"}'),
    ):
        snapshot.write_bytes(content)
        assert main(args) == 1
        assert not output.exists()
    write_encrypted(snapshot, observed.model_dump(mode="json"))
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    assert main(args) == 1
    assert not output.exists()


def test_empty_vs_missing_coverage_and_values_remain_distinct(observed: Observation) -> None:
    observed.coverage = []
    observed.resources[0].spec = {"associations": [], "state": None, "extension": {}}
    files, complete = render_site(observed, TENANT)
    assert not complete
    text = "".join(Page(files["forwarding.html"]).text)
    assert "not captured" in text
    assert "null" in text
    assert "[]" in text
    assert "{}" in text
    assert "Policy links: unknown" in text
    assert "UNKNOWN: no coverage record" in text
    empty = observed.model_copy(
        update={
            "resources": [],
            "coverage": [
                Coverage(scope="forwardingProfiles", status=CoverageStatus.NOT_CONFIGURED, pages=1),
                Coverage(scope="forwardingPolicies", status=CoverageStatus.NOT_CONFIGURED, pages=1),
            ],
        }
    )
    assert render_site(empty, TENANT)[1]
    assert not render_site(empty.model_copy(update={"coverage": []}), TENANT)[1]


def test_default_pages_are_english_with_json_and_ids_only_in_closed_details(
    observed: Observation,
) -> None:
    profile = next(item for item in observed.resources if item.kind == "forwardingProfile")
    profile.id = "00000000-0000-4000-8000-000000000002"
    profile.spec["name"] = profile.id
    files, _ = render_site(observed, TENANT)
    for name in ("index.html", "forwarding.html", "coverage.html"):
        page = Page(files[name])
        assert page.details == 0
        visible = "".join(page.visible)
        assert profile.id not in visible
        for field in ("trafficForwardingType", "unavailable_fields", "catalog_revision"):
            assert field not in visible
        assert not any(tag in {"pre", "code"} for tag, _ in page.visible_tags)
        assert any(tag == "details" for tag, _ in page.tags)
        assert "<details open" not in files[name]
    forwarding = Page(files["forwarding.html"])
    assert "Technical details" in "".join(forwarding.visible)
    assert "Who receives this? Group/user targeting was not captured" in "".join(forwarding.visible)
    assert profile.model_dump(mode="json") in forwarding.blocks
    assert "Unnamed profile" in "".join(forwarding.visible)


def test_disabled_link_and_bypass_are_readable_without_claiming_effective_targeting(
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
    profile.extensions["assignmentRules"] = None
    policy.spec["name"] = "Example traffic policy"
    rule.spec.update(
        {
            "action": "bypass",
            "protocol": "udp",
            "ports": [53],
            "ruleType": "fqdn",
            "destinations": [{"value": "*.example.test"}],
        }
    )
    files, _ = render_site(observed, TENANT)
    page = Page(files["forwarding.html"])
    visible = "".join(page.visible)
    assert "Example traffic policy" in visible
    assert "Off in this snapshot" in visible
    assert "bypass, not a block" in visible
    assert "not direct group assignment" in visible
    assert "Group/user targeting was not captured" in visible
    all_text = "".join(page.text)
    assert "Domain pattern: *.example.test. UDP. Ports: 53." in all_text
    assert "not the order traffic is evaluated" in visible
    assert "Read 1 rule in plain English" in visible
