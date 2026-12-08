import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_inventory_workflow_is_opt_in_and_restricted() -> None:
    workflow = yaml.load(
        (ROOT / ".github/workflows/inventory.yml").read_text(),
        Loader=yaml.BaseLoader,
    )
    assert set(workflow["on"]) == {"workflow_dispatch"}
    optional = workflow["on"]["workflow_dispatch"]["inputs"]["include_app_assignments"]
    assert optional["type"] == "boolean"
    assert optional["required"] == "false"
    assert optional["default"] == "false"
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["inventory"]
    assert job["environment"] == "gsa-inventory"
    assert job["if"] == (
        "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
    )
    assert job["permissions"] == {"contents": "read", "id-token": "write"}
    collect = next(
        step for step in job["steps"] if step.get("name") == "Collect encrypted inventory"
    )
    assert collect["env"]["GSA_STATE_KEY"] == "${{ secrets.GSA_STATE_KEY }}"
    assert collect["env"]["TENANT_ALIAS"] == "${{ inputs.tenant_alias }}"
    assert collect["env"]["INCLUDE_APP_ASSIGNMENTS"] == "${{ inputs.include_app_assignments }}"
    assert '--tenant "$TENANT_ALIAS"' in collect["run"]
    assert "--output .gsa-state/observed.enc" in collect["run"]
    upload = next(step for step in job["steps"] if step.get("name") == "Retain encrypted snapshot")
    assert upload["with"]["path"] == ".gsa-state/observed.enc"
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["include-hidden-files"] == "true"


@pytest.mark.parametrize("enabled", ["false", "true"])
def test_assignment_dispatch_flag_is_passed_only_for_explicit_true(
    tmp_path: Path, enabled: str
) -> None:
    workflow = yaml.load(
        (ROOT / ".github/workflows/inventory.yml").read_text(),
        Loader=yaml.BaseLoader,
    )
    collect = next(
        step
        for step in workflow["jobs"]["inventory"]["steps"]
        if step.get("name") == "Collect encrypted inventory"
    )
    binary = tmp_path / "uv"
    calls = tmp_path / "args.json"
    binary.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "with open(os.environ['CALLS'], 'w') as stream:\n"
        "    json.dump(sys.argv[1:], stream)\n"
        "sys.exit(2)\n"
    )
    binary.chmod(0o700)
    result = subprocess.run(
        ["bash", "-e", "-c", collect["run"]],
        env={
            **os.environ,
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "CALLS": str(calls),
            "TENANT_ALIAS": "synthetic",
            "INCLUDE_APP_ASSIGNMENTS": enabled,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    arguments = json.loads(calls.read_text())
    assert ("--include-app-assignments" in arguments) == (enabled == "true")
    assert arguments[:3] == ["run", "gsa-state", "inventory"]
    assert "--live" in arguments
    assert "::warning::Inventory coverage is incomplete" in result.stdout
    assert not result.stderr


def test_offline_ci_validates_optional_tenant_pair_without_oidc() -> None:
    workflow = yaml.load(
        (ROOT / ".github/workflows/validate.yml").read_text(),
        Loader=yaml.BaseLoader,
    )
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["validate"]
    assert "permissions" not in job
    step = next(
        item for item in job["steps"] if item.get("name", "").startswith("Validate optional")
    )
    assert "[ -e tenant/desired.yaml ] || [ -e tenant/bindings.yaml ]" in step["run"]
    assert "--desired tenant/desired.yaml --bindings tenant/bindings.yaml" in step["run"]
