from __future__ import annotations

from importlib.resources import as_file, files
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from gsa_state.models import Model
from gsa_state.safety import read_document


class Operation(Model):
    id: str
    method: Literal["GET", "POST", "PATCH", "DELETE", "MANUAL"]
    path: str | None
    version: Literal["v1.0", "beta", "none"]
    status: Literal["stable", "beta", "manual", "unverified"]
    application_permission: str | None
    delegated_permission: str | None
    sources: list[str] = Field(min_length=1)
    inventory_enabled: bool = False
    inventory_opt_in: Literal["app_assignments"] | None = None
    response: Literal["collection", "item"] = "collection"
    note: str

    @model_validator(mode="after")
    def safe_inventory(self) -> Operation:
        if self.inventory_enabled and (
            self.method != "GET"
            or not self.path
            or not self.application_permission
            or self.status not in {"stable", "beta"}
        ):
            raise ValueError("inventory requires a documented application GET")
        if any(not source.startswith("https://learn.microsoft.com/") for source in self.sources):
            raise ValueError("operation evidence must use Microsoft Learn")
        return self


class Catalog(Model):
    revision: str
    production_writes: Literal[False]
    operations: list[Operation]

    @model_validator(mode="after")
    def unique_operations(self) -> Catalog:
        ids = [operation.id for operation in self.operations]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate operation identifier")
        return self

    def operation(self, identifier: str) -> Operation:
        for operation in self.operations:
            if operation.id == identifier:
                return operation
        raise ValueError("unknown catalog operation")


def load_catalog(path: Path | None = None) -> Catalog:
    if path is not None:
        return Catalog.model_validate(read_document(path))
    packaged = files("gsa_state").joinpath("data/operations.yaml")
    if packaged.is_file():
        with as_file(packaged) as packaged_path:
            return Catalog.model_validate(read_document(packaged_path))
    return Catalog.model_validate(
        read_document(Path(__file__).resolve().parents[2] / "catalog/operations.yaml")
    )
