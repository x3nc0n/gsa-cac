from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_inventory_workflow_is_opt_in_and_restricted() -> None:
    workflow = yaml.load(
        (ROOT / ".github/workflows/inventory.yml").read_text(),
        Loader=yaml.BaseLoader,
    )
    assert set(workflow["on"]) == {"workflow_dispatch"}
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
    assert '--tenant "$TENANT_ALIAS"' in collect["run"]
    assert "--output .gsa-state/observed.enc" in collect["run"]
    upload = next(step for step in job["steps"] if step.get("name") == "Retain encrypted snapshot")
    assert upload["with"]["path"] == ".gsa-state/observed.enc"
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["include-hidden-files"] == "true"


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
