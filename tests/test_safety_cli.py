from __future__ import annotations

import json
import stat
from pathlib import Path

import httpx
import pytest
import yaml
from cryptography.fernet import Fernet

from gsa_state.auth import AuthenticationError, github_application_token
from gsa_state.cli import main
from gsa_state.models import Observation
from gsa_state.safety import SafetyError, read_document, sanitize
from gsa_state.storage import read_encrypted, write_encrypted

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "text",
    [
        "tenant: one\ntenant: two\n",
        "thing: &a [*a]\n",
        "thing: !!python/object/apply:os.system ['false']\n",
        "thing: .nan\n",
    ],
)
def test_unsafe_yaml_json_is_rejected(tmp_path: Path, text: str) -> None:
    path = tmp_path / "input.yaml"
    path.write_text(text)
    with pytest.raises((SafetyError, yaml.YAMLError)) as error:
        read_document(path)
    assert error.value is not None


def test_json_nonfinite_numbers_are_not_interpreted_as_yaml_strings(tmp_path: Path) -> None:
    path = tmp_path / "input.json"
    path.write_text('{"thing": NaN}')
    with pytest.raises(SafetyError):
        read_document(path)


def test_encryption_and_tamper_detection(
    observed: Observation,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("GSA_STATE_KEY", key)
    path = tmp_path / "observed.enc"
    document = observed.model_dump(mode="json")
    write_encrypted(path, document)
    assert b"mail.example.test" not in path.read_bytes()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert read_encrypted(path) == document
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    with pytest.raises(SafetyError, match="authentication failed"):
        read_encrypted(path)


def test_refuses_plaintext_or_secret_output(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    with pytest.raises(SafetyError, match=".enc"):
        write_encrypted(tmp_path / "snapshot.json", {})
    with pytest.raises(SafetyError, match="credential-shaped"):
        write_encrypted(tmp_path / "snapshot.enc", {"preSharedKey": "synthetic"})


def test_oidc_denied_before_any_request_outside_trusted_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")

    def handler(_: httpx.Request) -> httpx.Response:
        pytest.fail("untrusted PR must not request a token")

    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as client,
        pytest.raises(AuthenticationError, match="trusted dispatch"),
    ):
        github_application_token(client)


def test_oidc_exchange_uses_only_allowed_hosts_and_application_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key, value in {
        "GITHUB_ACTIONS": "true",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "AZURE_TENANT_ID": "00000000-0000-0000-0000-000000000001",
        "AZURE_CLIENT_ID": "00000000-0000-0000-0000-000000000002",
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://example.actions.githubusercontent.com/token",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-job-token",
    }.items():
        monkeypatch.setenv(key, value)
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.method == "GET":
            assert request.url.params["audience"] == "api://AzureADTokenExchange"
            assert request.headers["Authorization"] == "Bearer synthetic-job-token"
            return httpx.Response(200, json={"value": "synthetic-assertion"})
        assert request.url.host == "login.microsoftonline.com"
        assert b"grant_type=client_credentials" in request.content
        assert "Authorization" not in request.headers
        return httpx.Response(200, json={"access_token": "synthetic-access-token"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert github_application_token(client) == "synthetic-access-token"
    assert len(calls) == 2
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://attacker.example.test/token")
    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as client,
        pytest.raises(AuthenticationError, match="not allowed"),
    ):
        github_application_token(client)
    assert len(calls) == 2


def test_cli_end_to_end_without_network(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    observed = tmp_path / "observed.enc"
    assert (
        main(
            [
                "inventory",
                "--fixture",
                str(ROOT / "tests/fixtures/forwarding.json"),
                "--tenant",
                "example",
                "--output",
                str(observed),
            ]
        )
        == 2
    )
    output = capsys.readouterr().out
    assert json.loads(output)["result"] == "incomplete"
    assert "mail.example.test" not in output
    assert "profile-microsoft-synthetic" not in output
    assert (
        main(
            [
                "baseline",
                "--observed",
                str(observed),
                "--output",
                str(tmp_path / "candidate.enc"),
            ]
        )
        == 2
    )
    candidate = read_encrypted(tmp_path / "candidate.enc")
    assert candidate["candidate_only"] is True
    assert all(not resource["adopted"] for resource in candidate["desired"]["resources"])
    assert (
        main(
            [
                "plan",
                "--desired",
                str(ROOT / "examples/desired.yaml"),
                "--bindings",
                str(ROOT / "examples/bindings.yaml"),
                "--observed",
                str(observed),
            ]
        )
        == 2
    )


def test_no_apply_command_exists() -> None:
    with pytest.raises(SystemExit) as error:
        main(["apply"])
    assert error.value.code == 2


def test_init_creates_empty_configuration_without_overwrite(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = tmp_path / "tenant"
    args = ["init", "--tenant", "test", "--directory", str(directory)]
    assert main(args) == 0
    assert (
        main(
            [
                "validate",
                "--desired",
                str(directory / "desired.yaml"),
                "--bindings",
                str(directory / "bindings.yaml"),
            ]
        )
        == 0
    )
    original = (directory / "desired.yaml").read_bytes()
    assert stat.S_IMODE((directory / "desired.yaml").stat().st_mode) == 0o600
    assert main(args) == 1
    assert (directory / "desired.yaml").read_bytes() == original
    assert main(["init", "--tenant", "../bad", "--directory", str(tmp_path / "bad")]) == 1
    assert not (tmp_path / "bad").exists()
    capsys.readouterr()


def test_candidate_review_requires_explicit_plaintext_and_never_overwrites(
    observed: Observation,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    snapshot = tmp_path / "observed.enc"
    candidate = tmp_path / "candidate.enc"
    output = tmp_path / "review.json"
    write_encrypted(snapshot, observed.model_dump(mode="json"))
    assert main(["baseline", "--observed", str(snapshot), "--output", str(candidate)]) == 2
    capsys.readouterr()
    args = ["review", "--candidate", str(candidate), "--output", str(output)]
    with pytest.raises(SystemExit):
        main(args)
    assert not output.exists()
    assert main([*args, "--allow-plaintext"]) == 0
    assert json.loads(output.read_text()) == read_encrypted(candidate)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    stdout = capsys.readouterr().out
    assert "mail.example.test" not in stdout
    original = output.read_bytes()
    assert main([*args, "--allow-plaintext"]) == 1
    assert output.read_bytes() == original
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    assert (
        main(
            [
                "review",
                "--candidate",
                str(candidate),
                "--output",
                str(tmp_path / "wrong-key.json"),
                "--allow-plaintext",
            ]
        )
        == 1
    )
    assert not (tmp_path / "wrong-key.json").exists()


def test_review_rejects_non_candidate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GSA_STATE_KEY", Fernet.generate_key().decode())
    path = tmp_path / "input.enc"
    write_encrypted(path, {"candidate_only": False})
    output = tmp_path / "review.json"
    assert (
        main(
            [
                "review",
                "--candidate",
                str(path),
                "--output",
                str(output),
                "--allow-plaintext",
            ]
        )
        == 1
    )
    assert not output.exists()


def test_redaction_preserves_subtype_but_not_private_key() -> None:
    assert sanitize(
        {
            "@odata.type": "#microsoft.graph.networkaccess.forwardingProfile",
            "future": {"private-key": "synthetic"},
        }
    ) == {
        "@odata.type": "#microsoft.graph.networkaccess.forwardingProfile",
        "future": {},
    }
