from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/build-report-site.sh"
TENANT = "00000000-0000-4000-8000-000000000001"


@pytest.fixture
def runner(tmp_path: Path) -> dict[str, str]:
    binary = tmp_path / "bin"
    binary.mkdir()
    uv = binary / "uv"
    uv.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "with open(os.environ['CALLS'], 'a') as stream:\n"
        "    stream.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "sys.exit(int(os.environ.get(sys.argv[4].upper() + '_EXIT', '0')))\n"
    )
    uv.chmod(0o700)
    return {
        **os.environ,
        "PATH": f"{binary}{os.pathsep}{os.environ['PATH']}",
        "CALLS": str(tmp_path / "calls.jsonl"),
    }


@pytest.mark.parametrize(
    ("site", "report", "expected", "commands"),
    [
        (0, 0, 0, ["site", "report"]),
        (2, 0, 2, ["site", "report"]),
        (0, 2, 2, ["site", "report"]),
        (2, 2, 2, ["site", "report"]),
        (1, 0, 1, ["site"]),
        (0, 1, 1, ["site", "report"]),
        (3, 0, 1, ["site"]),
    ],
)
def test_build_wrapper_runs_locked_commands_and_preserves_incomplete_status(
    tmp_path: Path,
    runner: dict[str, str],
    site: int,
    report: int,
    expected: int,
    commands: list[str],
) -> None:
    observation = tmp_path / "observed.enc"
    reports = tmp_path / "reports"
    website = tmp_path / "website"
    args = [
        "bash",
        str(SCRIPT),
        str(observation),
        str(reports),
        str(website),
        TENANT,
        "--allow-plaintext",
    ]
    result = subprocess.run(
        args,
        env={**runner, "SITE_EXIT": str(site), "REPORT_EXIT": str(report)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == expected
    calls = [json.loads(line) for line in Path(runner["CALLS"]).read_text().splitlines()]
    assert [call[3] for call in calls] == commands
    for call in calls:
        assert call[:3] == ["run", "--frozen", "gsa-state"]
        assert call[call.index("--observed") + 1] == str(observation)
        assert "--allow-plaintext" in call
    assert calls[0][calls[0].index("--tenant-id") + 1] == TENANT
    assert not result.stdout
    assert str(observation) not in result.stderr


def test_build_wrapper_requires_optin_and_new_separate_output_paths(
    tmp_path: Path,
    runner: dict[str, str],
) -> None:
    observation = tmp_path / "input.enc"
    reports = tmp_path / "reports"
    website = tmp_path / "website"
    prefix = ["bash", str(SCRIPT), str(observation)]
    existing = tmp_path / "existing"
    existing.mkdir()
    dangling = tmp_path / "dangling"
    dangling.symlink_to(tmp_path / "absent", target_is_directory=True)
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    cases = [
        [],
        [str(reports), str(website), TENANT],
        [str(reports), str(website), TENANT, "--no-optin"],
        [str(existing), str(website), TENANT, "--allow-plaintext"],
        [str(reports), str(dangling), TENANT, "--allow-plaintext"],
        [str(reports), str(reports), TENANT, "--allow-plaintext"],
        [str(website / "reports"), str(website), TENANT, "--allow-plaintext"],
        [str(reports), str(reports / "site"), TENANT, "--allow-plaintext"],
        [str(reports), str(alias / "reports"), TENANT, "--allow-plaintext"],
    ]
    for args in cases:
        result = subprocess.run(
            [*prefix, *args],
            env=runner,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 1
        assert str(tmp_path) not in result.stderr
        assert not result.stdout
    assert not Path(runner["CALLS"]).exists()
    assert not reports.exists()
    assert not website.exists()


def test_infrastructure_template_is_empty_standard_site_with_exclusive_identity() -> None:
    template = json.loads((ROOT / "templates/report-site.azuredeploy.json").read_text())
    assert template["$schema"].endswith("/2019-04-01/deploymentTemplate.json#")
    assert set(template["parameters"]) == {"siteName", "location"}
    assert all("defaultValue" not in parameter for parameter in template["parameters"].values())
    resources = template["resources"]
    assert len(resources) == 2
    identity, site = resources
    assert identity["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities"
    assert identity["name"] == "[variables('identityName')]"
    assert template["variables"]["identityName"] == "[format('{0}-signin', parameters('siteName'))]"
    assert site["type"] == "Microsoft.Web/staticSites"
    assert site["sku"] == {"name": "Standard", "tier": "Standard"}
    assert site["identity"]["type"] == "UserAssigned"
    attached = site["identity"]["userAssignedIdentities"]
    assert len(attached) == 1
    assert list(attached) == site["dependsOn"]
    assert all(value == {} for value in attached.values())
    properties = site["properties"]
    assert properties["stagingEnvironmentPolicy"] == "Disabled"
    assert properties["enterpriseGradeCdnStatus"] == "Disabled"
    assert properties["allowConfigFileUpdates"] is True
    assert properties["buildProperties"] == {"skipGithubActionWorkflowGeneration": True}
    assert set(template["outputs"]) == {
        "hostname",
        "managedIdentityClientId",
        "managedIdentityObjectId",
    }
    text = json.dumps(template)
    for forbidden in ("repositoryUrl", "repositoryToken", "roleAssignments", "deploymentScripts"):
        assert forbidden not in text
    assert "secureString" not in text
