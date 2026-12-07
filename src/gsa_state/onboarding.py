from __future__ import annotations

import json
from pathlib import Path

import yaml

from gsa_state.models import Bindings, Coverage, DesiredState
from gsa_state.planner import validate_desired
from gsa_state.safety import SafetyError, canonical
from gsa_state.storage import read_encrypted, write_new_private


def initialize(tenant: str, directory: Path) -> None:
    desired = DesiredState(tenant=tenant, resources=[])
    bindings = Bindings(tenant=tenant, resources={})
    validate_desired(desired, bindings)
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    write_new_private(
        directory / "desired.yaml",
        yaml.safe_dump(desired.model_dump(mode="json"), sort_keys=False),
    )
    write_new_private(
        directory / "bindings.yaml",
        yaml.safe_dump(bindings.model_dump(mode="json"), sort_keys=False),
    )


def export_review(candidate_path: Path, output: Path) -> None:
    candidate = read_encrypted(candidate_path)
    if not isinstance(candidate, dict) or set(candidate) != {
        "candidate_only",
        "desired",
        "bindings",
        "coverage",
    }:
        raise SafetyError("invalid baseline candidate")
    if candidate["candidate_only"] is not True:
        raise SafetyError("invalid baseline candidate")
    desired = DesiredState.model_validate_json(canonical(candidate["desired"]))
    bindings = Bindings.model_validate_json(canonical(candidate["bindings"]))
    coverage = candidate["coverage"]
    if not isinstance(coverage, list):
        raise SafetyError("invalid baseline candidate")
    for item in coverage:
        Coverage.model_validate_json(canonical(item))
    # Candidates can contain fields that require human review before validation.
    # Validate their structure here, not their suitability as desired state.
    if desired.tenant != bindings.tenant:
        raise SafetyError("candidate tenant aliases differ")
    write_new_private(output, json.dumps(candidate, indent=2, sort_keys=True) + "\n")
