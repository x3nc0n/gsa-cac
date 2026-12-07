from __future__ import annotations

import json
import socket
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from gsa_state.cli import main
from gsa_state.models import Coverage, CoverageStatus, Observation, ObservedResource
from gsa_state.reports import render_reports, write_reports
from gsa_state.safety import SafetyError
from gsa_state.storage import write_encrypted


@pytest.fixture
def snapshot() -> Observation:
    return Observation(
        tenant="synthetic",
        source="fixture",
        collected_at=datetime(2026, 1, 1, tzinfo=UTC),
        catalog_revision="synthetic-revision",
        resources=[
            ObservedResource(
                kind="forwardingProfile",
                id="profile",
                scope="forwardingProfiles",
                management="manual",
                spec={
                    "name": "Synthetic profile",
                    "state": "enabled",
                    "priority": 7,
                    "platforms": ["windows", "macOS"],
                    "associations": [{"user": {"id": "synthetic-user"}}],
                    "policies": [
                        {"id": "link", "policy": {"id": "policy"}},
                        {"id": "missing", "policy": {"id": "not-returned"}},
                        {"id": "unexpanded"},
                    ],
                },
                extensions={
                    "assignmentRules": [{"nested": {"enabled": False}}],
                    "clientFallbackAction": "bypass",
                    "forwardingSourceMatching": {"source": "synthetic"},
                    "isCustomProfile": True,
                    "localNetworkSettings": {"enabled": True},
                    "servicePrincipal": {"id": "synthetic-principal"},
                    "policies@odata.context": "synthetic-context",
                },
                metadata={"version": "synthetic-version"},
                unavailable_fields=["description"],
            ),
            ObservedResource(
                kind="forwardingPolicy",
                id="policy",
                scope="forwardingPolicies",
                management="manual",
                spec={"name": "Synthetic acquisition policy", "state": "enabled"},
                extensions={"privateAccessAppId": "synthetic-app"},
            ),
            ObservedResource(
                kind="forwardingPolicy",
                id="empty",
                scope="forwardingPolicies",
                management="manual",
                spec={},
            ),
            ObservedResource(
                kind="forwardingRule",
                id="rule",
                scope="forwardingPolicies/policy/policyRules",
                management="manual",
                spec={
                    "action": "forward",
                    "destinations": [{"value": "synthetic.example.test"}],
                    "protocol": "tcp",
                    "ports": [443, "8000-8100"],
                },
                extensions={
                    "category": {"nested": ["synthetic-category"]},
                    "clientFallbackAction": "block",
                    "@odata.type": "#microsoft.graph.networkaccess.syntheticRule",
                },
                unavailable_fields=["priority"],
            ),
        ],
        coverage=[
            Coverage(scope=scope, status=CoverageStatus.COMPLETE, pages=1, objects=1)
            for scope in (
                "forwardingProfiles",
                "forwardingProfiles/profile/associations",
                "forwardingProfiles/profile/policies",
                "forwardingPolicies",
                "forwardingPolicies/policy/policyRules",
            )
        ]
        + [
            Coverage(
                scope="forwardingPolicies/empty/policyRules",
                status=CoverageStatus.NOT_CONFIGURED,
                pages=1,
                objects=0,
            ),
        ],
    )


def _json_blocks(markdown: str) -> list[object]:
    blocks = []
    fence: str | None = None
    content: list[str] = []
    for line in markdown.splitlines():
        if fence is None and line.endswith("json") and set(line[:-4]) == {"`"}:
            fence = line[:-4]
        elif fence is not None and line == fence:
            blocks.append(json.loads("\n".join(content)))
            fence = None
            content = []
        elif fence is not None:
            content.append(line)
    assert fence is None
    return blocks


def test_markdown_json_is_hidden_in_native_disclosures(snapshot: Observation) -> None:
    reports, _ = render_reports(snapshot)
    for report in reports.values():
        depth = 0
        fence: str | None = None
        for line in report.splitlines():
            if fence is not None:
                if line == fence:
                    fence = None
            elif line == "<details>":
                depth += 1
            elif line == "</details>":
                depth -= 1
            elif line.endswith("json") and set(line[:-4]) == {"`"}:
                assert depth > 0, "JSON must be hidden until Technical details is expanded"
                fence = line[:-4]
        assert depth == 0
        assert fence is None
        assert "<details open" not in report
        assert "<summary>Technical details</summary>" in report


def test_full_configuration_and_relationships_are_preserved(snapshot: Observation) -> None:
    reports, complete = render_reports(snapshot)
    assert complete
    assert set(reports) == {"overview.md", "forwarding.md", "coverage.md"}
    blocks = _json_blocks(reports["forwarding.md"])
    for resource in snapshot.resources:
        assert resource.model_dump(mode="json") in blocks
    assert "resolved by forwardingPolicy ID" in reports["forwarding.md"]
    assert reports["forwarding.md"].count("UNRESOLVED: missing linked policy") == 2
    assert "Explicitly empty scoped result" in reports["forwarding.md"]
    assert "not the order traffic is evaluated" in reports["forwarding.md"]
    assert "Missing priority is unknown" in reports["forwarding.md"]
    assert "Example data, not live evidence" in reports["overview.md"]
    assert "forwarding.md" in reports["overview.md"]
    assert "coverage.md" in reports["overview.md"]
    assert "Snapshot provenance and catalog revision" in reports["overview.md"]
    assert "2026&#45;01&#45;01" in reports["overview.md"]
    for name in ("overview.md", "forwarding.md"):
        assert "not destination or domain counts" in reports[name]
        assert "not proof of" in reports[name]


def test_many_rules_orphans_and_other_resources_are_not_lost(snapshot: Observation) -> None:
    template = snapshot.resources[-1]
    snapshot.resources.extend(
        template.model_copy(update={"id": f"rule-{index:03d}"}) for index in range(125)
    )
    snapshot.resources.extend(
        [
            template.model_copy(update={"id": "orphan", "scope": "unmatched/scope"}),
            template.model_copy(
                update={
                    "id": "wrong-parent",
                    "scope": "forwardingPolicies/missing/policyRules",
                }
            ),
            template.model_copy(update={"id": "other", "kind": "settings"}),
        ]
    )
    reports, complete = render_reports(snapshot)
    assert not complete
    blocks = _json_blocks(reports["forwarding.md"])
    resources = [block for block in blocks if isinstance(block, dict) and "kind" in block]
    assert len(resources) == len(snapshot.resources)
    assert {resource["id"] for resource in resources} == {
        resource.id for resource in snapshot.resources
    }
    assert reports["forwarding.md"].count("UNMATCHED/AMBIGUOUS rule scope") == 2
    assert "Read 126 rules in plain English" in reports["forwarding.md"]


def test_relationships_never_resolve_by_name_or_wrong_kind_scope(snapshot: Observation) -> None:
    profile, policy = snapshot.resources[:2]
    profile.spec["name"] = "policy"
    policy.spec["name"] = "not-returned"
    policy.scope = "wrong-policy-scope"
    reports, complete = render_reports(snapshot)
    assert not complete
    assert "resolved by forwardingPolicy ID" not in reports["forwarding.md"]
    assert "UNMATCHED/AMBIGUOUS rule scope" in reports["forwarding.md"]
    assert "UNMATCHED/AMBIGUOUS policy scope" in reports["forwarding.md"]
    assert "Scoped rule IDs" not in reports["forwarding.md"]


def test_markdown_and_fenced_json_cannot_inject_markup(snapshot: Observation) -> None:
    hostile = "name|column\n<script>alert(1)</script>\n[x](https://example.test)\n``````\n# header"
    snapshot.resources[0].id = hostile
    snapshot.resources[0].spec["name"] = hostile
    snapshot.resources[0].extensions["nested"] = {"hostile": hostile}
    snapshot.catalog_revision = hostile
    snapshot.coverage[0].reason = hostile
    reports, _ = render_reports(snapshot)
    for report in reports.values():
        # All raw input is either escaped inline or inside a closed, parseable JSON fence.
        outside = []
        fence: str | None = None
        for line in report.splitlines():
            if fence is None and line.endswith("json") and set(line[:-4]) == {"`"}:
                fence = line[:-4]
            elif fence is not None and line == fence:
                fence = None
            elif fence is None:
                outside.append(line)
        assert fence is None
        text = "\n".join(outside)
        for fragment in ("<script>", "[x]", "name|column", "# header"):
            assert fragment not in text
        _json_blocks(report)
    assert snapshot.resources[0].model_dump(mode="json") in _json_blocks(reports["forwarding.md"])
    assert "```````json\n" in reports["forwarding.md"]


@pytest.mark.parametrize(
    "secret",
    [
        {"clientSecret": "synthetic"},
        {"nested": [{"value": "Bearer synthetic-sensitive-value"}]},
        {"nested": {"value": "-----BEGIN PRIVATE KEY-----"}},
        {"value": "eyJsynthetic.eyJsynthetic.synthetic"},
    ],
)
def test_programmatic_secret_bypass_rejected_before_output(
    snapshot: Observation,
    tmp_path: Path,
    secret: dict[str, object],
) -> None:
    # model_copy deliberately bypasses Pydantic validation, as a programmatic caller can.
    snapshot.resources[0] = snapshot.resources[0].model_copy(update={"extensions": secret})
    output = tmp_path / "reports"
    with pytest.raises(SafetyError, match="credential-shaped"):
        write_reports(snapshot, output, allow_plaintext=True)
    assert not output.exists()


def test_unknown_missing_failed_and_empty_coverage_are_distinct(snapshot: Observation) -> None:
    snapshot.coverage = []
    reports, complete = render_reports(snapshot)
    assert not complete
    assert "Some information is missing" in reports["overview.md"]
    assert "UNKNOWN" in reports["forwarding.md"]
    assert "Explicitly empty scoped result" not in reports["forwarding.md"]
    assert "No rules returned; empty collection is NOT established" in reports["forwarding.md"]
    snapshot.coverage = [
        Coverage(
            scope=f"synthetic/{status.value}",
            status=status,
            reason=f"reason-{status.value}",
            pages=2,
            objects=3,
            operation="synthetic.list",
        )
        for status in CoverageStatus
    ]
    reports, complete = render_reports(snapshot)
    assert not complete
    blocks = _json_blocks(reports["coverage.md"])
    for record in snapshot.coverage:
        assert record.model_dump(mode="json") in blocks
    assert "adapter_not_implemented" in reports["coverage.md"]
    assert "not empty results" in reports["coverage.md"]


def test_absent_null_and_empty_configuration_are_distinct(snapshot: Observation) -> None:
    snapshot.resources[0].spec = {"associations": [], "state": None, "extension": {}}
    reports, _ = render_reports(snapshot)
    block = next(
        block
        for block in _json_blocks(reports["forwarding.md"])
        if isinstance(block, dict) and block.get("kind") == "forwardingProfile"
    )
    assert block["spec"] == {"associations": [], "state": None, "extension": {}}
    assert "Policy links: unknown" in reports["forwarding.md"]


def test_zero_counter_without_read_pages_does_not_establish_empty_scope(
    snapshot: Observation,
) -> None:
    record = snapshot.coverage[-1]
    record.pages = 0
    reports, _ = render_reports(snapshot)
    assert "Explicitly empty scoped result" not in reports["forwarding.md"]
    assert "No rules returned; empty collection is NOT established" in reports["forwarding.md"]


def test_fixed_snapshot_is_deterministic(snapshot: Observation) -> None:
    first = render_reports(snapshot)
    snapshot.resources.reverse()
    snapshot.coverage.reverse()
    assert render_reports(snapshot) == first


def test_cli_offline_permissions_logs_and_no_overwrite(
    snapshot: Observation,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def no_network(*args: object, **kwargs: object) -> None:
        pytest.fail("reports must never use network")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    encrypted = tmp_path / "sensitive-input.enc"
    write_encrypted(encrypted, snapshot.model_dump(mode="json"))
    output = tmp_path / "sensitive-output"
    args = ["report", "--observed", str(encrypted), "--output-directory", str(output)]
    with pytest.raises(SystemExit):
        main(args)
    assert not output.exists()
    assert main([*args, "--allow-plaintext"]) == 0
    assert stat.S_IMODE(output.stat().st_mode) == 0o700
    original = {path.name: path.read_bytes() for path in output.iterdir()}
    assert set(original) == {"overview.md", "forwarding.md", "coverage.md"}
    for path in output.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert main([*args, "--allow-plaintext"]) == 1
    assert {path.name: path.read_bytes() for path in output.iterdir()} == original
    captured = capsys.readouterr()
    assert '"result": "reports_complete"' in captured.out
    for value in (str(output), str(encrypted), "synthetic.example.test", "synthetic-user"):
        assert value not in captured.out + captured.err


@pytest.mark.parametrize("existing", ["directory", "file", "symlink", "dangling-symlink"])
def test_existing_output_paths_refused(
    snapshot: Observation,
    tmp_path: Path,
    existing: str,
) -> None:
    output = tmp_path / "reports"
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
        write_reports(snapshot, output, allow_plaintext=True)
    if existing == "file":
        assert output.read_text() == "unchanged"
    if existing == "symlink":
        assert list((tmp_path / "target").iterdir()) == []


def test_input_errors_and_missing_optin_create_nothing(
    snapshot: Observation,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key = Fernet.generate_key()
    monkeypatch.setenv("GSA_STATE_KEY", key.decode())
    encrypted = tmp_path / "snapshot.enc"
    output = tmp_path / "reports"
    args = [
        "report",
        "--observed",
        str(encrypted),
        "--output-directory",
        str(output),
        "--allow-plaintext",
    ]
    with pytest.raises(SafetyError, match="allow-plaintext"):
        write_reports(snapshot, output)
    assert not output.exists()
    for content in (
        b"plaintext is not an encrypted observation",
        Fernet(key).encrypt(b'{"invalid": "synthetic"}'),
        Fernet(key).encrypt(b'{"password": "synthetic"}'),
    ):
        encrypted.write_bytes(content)
        assert main(args) == 1
        assert not output.exists()
    write_encrypted(encrypted, snapshot.model_dump(mode="json"))
    encrypted.write_bytes(encrypted.read_bytes()[:-5] + b"bad==")
    assert main(args) == 1
    assert not output.exists()
    write_encrypted(encrypted, snapshot.model_dump(mode="json"))
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    assert main(args) == 1
    assert not output.exists()
    captured = capsys.readouterr()
    assert str(encrypted) not in captured.out + captured.err
    assert str(output) not in captured.out + captured.err


def test_incomplete_fixture_cli_exit(
    observed: Observation,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    encrypted = tmp_path / "snapshot.enc"
    write_encrypted(encrypted, observed.model_dump(mode="json"))
    output = tmp_path / "reports"
    assert (
        main(
            [
                "report",
                "--observed",
                str(encrypted),
                "--output-directory",
                str(output),
                "--allow-plaintext",
            ]
        )
        == 2
    )
    assert len(list(output.iterdir())) == 3
    assert json.loads(capsys.readouterr().out) == {"result": "reports_incomplete"}
