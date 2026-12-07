from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import cast

import yaml
from pydantic import JsonValue

MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
MAX_DEPTH = 40
MAX_NODES = 100_000
_FORBIDDEN = (
    "token",
    "secret",
    "password",
    "presharedkey",
    "privatekey",
    "authorization",
    "assertion",
    "credential",
    "cookie",
)


class SafetyError(ValueError):
    pass


def secret_field(key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", key.lower())
    return any(part in normalized for part in _FORBIDDEN)


def secret_value(value: str) -> bool:
    return (
        "-----BEGIN " in value
        or bool(re.search(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", value))
        or bool(re.search(r"(?i)\bbearer\s+\S+", value))
    )


def sanitize(value: JsonValue) -> JsonValue:
    """Drop credential-shaped fields and values before any snapshot is persisted."""
    budget = [MAX_NODES]

    def visit(node: JsonValue, depth: int) -> JsonValue:
        budget[0] -= 1
        if depth > MAX_DEPTH or budget[0] < 0:
            raise SafetyError("document complexity limit exceeded")
        if isinstance(node, dict):
            return {
                key: visit(child, depth + 1)
                for key, child in node.items()
                if not secret_field(key)
                and (not key.startswith("@odata.") or key in {"@odata.type", "@odata.etag"})
                and not key.endswith("@odata.nextLink")
            }
        if isinstance(node, list):
            return [visit(child, depth + 1) for child in node]
        if isinstance(node, str) and secret_value(node):
            return "[REDACTED]"
        return node

    return visit(value, 0)


def canonical(value: JsonValue) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value: JsonValue) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


class UniqueSafeLoader(yaml.SafeLoader):
    pass


def _mapping(
    loader: UniqueSafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str) or key in result:
            raise SafetyError("mapping keys must be unique strings")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def read_document(path: Path) -> JsonValue:
    if path.stat().st_size > MAX_DOCUMENT_BYTES:
        raise SafetyError("document size limit exceeded")
    text = path.read_text(encoding="utf-8")
    try:
        if path.suffix == ".json":
            value = json.loads(
                text, object_pairs_hook=_json_mapping, parse_constant=_invalid_constant
            )
        else:
            # Aliases can hide duplicates/cycles even with a safe loader.
            if any(
                isinstance(token, (yaml.AliasToken, yaml.AnchorToken)) for token in yaml.scan(text)
            ):
                raise SafetyError("YAML aliases and anchors are not supported")
            value = yaml.load(text, Loader=UniqueSafeLoader)
        encoded = json.dumps(value, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise SafetyError("input must contain finite JSON-compatible values") from error
    parsed = cast(JsonValue, json.loads(encoded))
    _ = sanitize(parsed)
    return parsed


def _json_mapping(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SafetyError("mapping keys must be unique strings")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise SafetyError("nonfinite JSON number")


def reject_secrets(value: JsonValue) -> None:
    if canonical(sanitize(value)) != canonical(value):
        raise SafetyError("input contains credential-shaped fields or values")
