from __future__ import annotations

from pathlib import Path

import pytest

from gsa_state.catalog import Catalog, load_catalog
from gsa_state.graph import FixtureSource
from gsa_state.inventory import inventory
from gsa_state.models import Bindings, DesiredState, Observation
from gsa_state.safety import read_document

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def catalog() -> Catalog:
    return load_catalog()


@pytest.fixture
def observed(catalog: Catalog) -> Observation:
    return inventory(
        FixtureSource(read_document(ROOT / "tests/fixtures/forwarding.json")),
        catalog,
        "example",
        "fixture",
    )


@pytest.fixture
def desired() -> DesiredState:
    return DesiredState.model_validate(read_document(ROOT / "examples/desired.yaml"))


@pytest.fixture
def bindings() -> Bindings:
    return Bindings.model_validate(read_document(ROOT / "examples/bindings.yaml"))
