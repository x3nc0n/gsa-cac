from __future__ import annotations

import argparse
import json
import sys
from contextlib import ExitStack
from pathlib import Path
from typing import Literal

import httpx
import yaml
from pydantic import JsonValue, ValidationError

from gsa_state.auth import AuthenticationError, github_application_token
from gsa_state.catalog import load_catalog
from gsa_state.graph import FixtureSource, GraphSource
from gsa_state.inventory import inventory, summary
from gsa_state.models import (
    Binding,
    Bindings,
    Coverage,
    DesiredResource,
    DesiredState,
    Model,
    Observation,
    Plan,
)
from gsa_state.onboarding import export_review, initialize
from gsa_state.planner import plan, validate_desired
from gsa_state.reports import write_reports
from gsa_state.safety import SafetyError, canonical, read_document
from gsa_state.site import write_site
from gsa_state.storage import read_encrypted, write_encrypted


def _observation(path: Path) -> Observation:
    return Observation.model_validate_json(canonical(read_encrypted(path)))


def _print(value: JsonValue) -> None:
    print(json.dumps(value, sort_keys=True, indent=2))


def _schemas(directory: Path, check: bool) -> int:
    models: dict[str, type[Model]] = {
        "desired": DesiredState,
        "observed": Observation,
        "coverage": Coverage,
        "bindings": Bindings,
        "plan": Plan,
    }
    mismatches = False
    for name, model in models.items():
        path = directory / f"{name}.schema.json"
        content = json.dumps(model.model_json_schema(), indent=2, sort_keys=True) + "\n"
        if check:
            if not path.is_file() or path.read_text() != content:
                mismatches = True
        else:
            directory.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    _print({"result": "schema_mismatch" if mismatches else "schemas_valid"})
    return 1 if mismatches else 0


def _run(args: argparse.Namespace) -> int:
    if args.command == "schemas":
        return _schemas(args.directory, args.check)
    if args.command == "init":
        initialize(args.tenant, args.directory)
        _print({"result": "scaffold_created", "tenant": args.tenant})
        return 0
    if args.command == "review":
        export_review(args.candidate, args.output)
        _print({"result": "plaintext_review_file_created"})
        return 0
    if args.command == "report":
        complete = write_reports(
            _observation(args.observed),
            args.output_directory,
            allow_plaintext=args.allow_plaintext,
        )
        _print({"result": "reports_complete" if complete else "reports_incomplete"})
        return 0 if complete else 2
    if args.command == "site":
        complete = write_site(
            _observation(args.observed),
            args.output_directory,
            args.tenant_id,
            allow_plaintext=args.allow_plaintext,
        )
        _print({"result": "site_complete" if complete else "site_incomplete"})
        return 0 if complete else 2
    catalog = load_catalog()
    if args.command == "catalog":
        _print(catalog.model_dump(mode="json"))
        return 0
    if args.command == "inventory":
        origin: Literal["fixture", "graph"]
        with ExitStack() as stack:
            if args.fixture is not None:
                source: FixtureSource | GraphSource = FixtureSource(
                    read_document(args.fixture),
                    include_app_assignments=args.include_app_assignments,
                )
                origin = "fixture"
            else:
                if not args.allow_preview_read:
                    raise SafetyError("live beta inventory requires --allow-preview-read")
                client = stack.enter_context(httpx.Client(timeout=30, trust_env=False))
                # Token is acquired once per invocation and is never persisted.
                token = github_application_token(client)
                source = GraphSource(
                    client,
                    lambda: token,
                    allow_preview=True,
                    include_app_assignments=args.include_app_assignments,
                )
                origin = "graph"
            observed = inventory(
                source,
                catalog,
                args.tenant,
                origin,
                include_app_assignments=args.include_app_assignments,
            )
        if args.output is not None:
            write_encrypted(args.output, observed.model_dump(mode="json"))
        result = summary(observed)
        _print(result)
        return 0 if result["result"] == "complete" else 2
    if args.command == "baseline":
        observed = _observation(args.observed)
        desired = DesiredState(
            tenant=observed.tenant,
            resources=[
                DesiredResource(
                    key=f"{item.kind.lower()}/{item.id.lower()}",
                    kind=item.kind,
                    management="microsoft" if item.management == "microsoft" else "manual",
                    spec=item.spec,
                )
                for item in observed.resources
            ],
        )
        bindings = Bindings(
            tenant=observed.tenant,
            resources={
                resource.key: Binding(kind=item.kind, id=item.id, scope=item.scope)
                for resource, item in zip(desired.resources, observed.resources, strict=True)
            },
        )
        write_encrypted(
            args.output,
            {
                "candidate_only": True,
                "desired": desired.model_dump(mode="json"),
                "bindings": bindings.model_dump(mode="json"),
                "coverage": [item.model_dump(mode="json") for item in observed.coverage],
            },
        )
        _print({"result": "candidate_requires_review", "resources": len(desired.resources)})
        return 2
    desired = DesiredState.model_validate(read_document(args.desired))
    bindings = Bindings.model_validate(read_document(args.bindings))
    validate_desired(desired, bindings)
    if args.command == "validate":
        _print({"result": "valid", "resources": len(desired.resources)})
        return 0
    if args.command == "plan":
        result_plan = plan(desired, bindings, _observation(args.observed))
        # A plan contains no before/after values, resource IDs, or topology.
        _print(result_plan.model_dump(mode="json"))
        return {"no_drift": 0, "changes_required": 3, "incomplete": 2}[result_plan.result]
    raise SafetyError("unknown command")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only GSA inventory; no apply command exists")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("catalog", help="show operation evidence and support boundaries")
    init = commands.add_parser("init", help="create an empty tenant configuration")
    init.add_argument("--tenant", required=True, help="non-sensitive tenant alias")
    init.add_argument("--directory", type=Path, required=True, help="new configuration directory")
    review = commands.add_parser("review", help="write a sensitive plaintext candidate for review")
    review.add_argument("--candidate", type=Path, required=True)
    review.add_argument("--output", type=Path, required=True, help="new restricted local file")
    review.add_argument(
        "--allow-plaintext",
        action="store_true",
        required=True,
        help="acknowledge the output contains sensitive tenant topology",
    )
    schemas = commands.add_parser("schemas", help="generate or check JSON Schemas")
    schemas.add_argument("--directory", type=Path, default=Path("schemas"))
    schemas.add_argument("--check", action="store_true")
    report = commands.add_parser("report", help="write sensitive offline Markdown review reports")
    report.add_argument("--observed", type=Path, required=True)
    report.add_argument(
        "--output-directory", type=Path, required=True, help="new restricted directory"
    )
    report.add_argument(
        "--allow-plaintext",
        action="store_true",
        required=True,
        help="acknowledge the reports contain sensitive tenant topology",
    )
    site = commands.add_parser("site", help="build a sensitive, tenant-isolated HTML review site")
    site.add_argument("--observed", type=Path, required=True)
    site.add_argument(
        "--output-directory", type=Path, required=True, help="new restricted directory"
    )
    site.add_argument("--tenant-id", required=True, help="Entra tenant UUID for site sign-in")
    site.add_argument(
        "--allow-plaintext",
        action="store_true",
        required=True,
        help="acknowledge the website files contain sensitive tenant topology",
    )
    importer = commands.add_parser("inventory", help="collect a review-only observed snapshot")
    source = importer.add_mutually_exclusive_group(required=True)
    source.add_argument("--fixture", type=Path)
    source.add_argument("--live", action="store_true")
    importer.add_argument("--tenant", required=True, help="non-sensitive tenant alias")
    importer.add_argument("--allow-preview-read", action="store_true")
    importer.add_argument(
        "--include-app-assignments",
        action="store_true",
        help="read profile-linked enterprise-app access; requires approved Application.Read.All",
    )
    importer.add_argument("--output", type=Path, help="encrypted .enc snapshot, never stdout")
    baseline = commands.add_parser("baseline", help="write an encrypted, unadopted candidate")
    baseline.add_argument("--observed", type=Path, required=True)
    baseline.add_argument("--output", type=Path, required=True)
    for name in ("validate", "plan"):
        command = commands.add_parser(name)
        command.add_argument("--desired", type=Path, required=True)
        command.add_argument("--bindings", type=Path, required=True)
        if name == "plan":
            command.add_argument("--observed", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        return _run(args)
    except (AuthenticationError, SafetyError) as error:
        print(f"gsa-state: {error}", file=sys.stderr)
        return 1
    except ValidationError:
        print("gsa-state: schema_validation_failed (input values withheld)", file=sys.stderr)
        return 1
    except (OSError, yaml.YAMLError, ValueError, httpx.HTTPError) as error:
        # Library exceptions can embed payloads, local paths or credential-bearing URLs.
        print(
            f"gsa-state: {type(error).__name__}; check input files and environment "
            "(sensitive exception details withheld)",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
