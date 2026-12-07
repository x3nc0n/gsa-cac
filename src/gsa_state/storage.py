from __future__ import annotations

import os
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from pydantic import JsonValue

from gsa_state.models import JsonDocument
from gsa_state.safety import MAX_DOCUMENT_BYTES, SafetyError, canonical, reject_secrets


def write_new_private(path: Path, content: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)


def _cipher() -> Fernet:
    key = os.environ.get("GSA_STATE_KEY")
    if not key:
        raise SafetyError("GSA_STATE_KEY must be supplied by a secret manager")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeError) as error:
        raise SafetyError("GSA_STATE_KEY is not a valid Fernet key") from error


def write_encrypted(path: Path, value: JsonValue) -> None:
    if path.suffix != ".enc":
        raise SafetyError("restricted output must use the .enc extension")
    reject_secrets(value)
    plaintext = canonical(value)
    if len(plaintext) > MAX_DOCUMENT_BYTES:
        raise SafetyError("document size limit exceeded")
    encrypted = _cipher().encrypt(plaintext)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary: str | None = None
    try:
        descriptor, temporary = tempfile.mkstemp(prefix=".gsa-", dir=path.parent)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encrypted)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def read_encrypted(path: Path) -> JsonValue:
    if path.stat().st_size > MAX_DOCUMENT_BYTES * 2:
        raise SafetyError("encrypted document size limit exceeded")
    try:
        plaintext = _cipher().decrypt(path.read_bytes())
    except InvalidToken as error:
        raise SafetyError("snapshot authentication failed") from error
    if len(plaintext) > MAX_DOCUMENT_BYTES:
        raise SafetyError("document size limit exceeded")
    value = JsonDocument.model_validate_json(plaintext).root
    reject_secrets(value)
    return value
