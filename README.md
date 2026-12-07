# GSA configuration as code

A **read-only, coverage-aware foundation** for inventorying Microsoft Entra Global
Secure Access, reviewing an imported baseline, and reporting drift. There is no
tenant-write command, automatic adoption, migration, or credentialed workflow.

Implemented: forwarding profiles (including expanded policy links), acquisition
policies and rules, encrypted observed snapshots, explicit coverage gaps,
logical-key bindings, offline validation and manual-only drift reports.
This is **not a complete tenant inventory**. Unsupported and not-yet-implemented
features always appear as coverage gaps.

## Local, credential-free use

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```sh
uv sync --frozen --extra dev
uv run gsa-state validate \
  --desired examples/desired.yaml --bindings examples/bindings.yaml
uv run gsa-state inventory --fixture tests/fixtures/forwarding.json --tenant example
uv run pytest
```

The fixture inventory intentionally exits **2**: it reports the supported subset
and known tenant-wide coverage gaps, rather than pretending to be complete.
It does not contact Microsoft or GitHub.

| Exit | Meaning |
|---|---|
| 0 | Offline validation passed, or the requested plan has complete coverage and no drift |
| 1 | Invalid input, authentication, file, encryption, or command failure |
| 2 | Incomplete inventory/plan, or an unadopted baseline awaiting review |
| 3 | Complete plan with changes requiring manual action |

## Encrypted observations and baseline

Supply `GSA_STATE_KEY` as a Fernet key from an approved secret manager. Never commit
it, print it in a workflow, or reuse a credential/private key as the encryption
key. Commands refuse plaintext snapshot output.

```sh
# GSA_STATE_KEY is already injected by your secret manager.
uv run gsa-state inventory --fixture tests/fixtures/forwarding.json \
  --tenant example --output .gsa-state/observed.enc
uv run gsa-state baseline --observed .gsa-state/observed.enc \
  --output .gsa-state/candidate.enc
uv run gsa-state plan --desired examples/desired.yaml \
  --bindings examples/bindings.yaml --observed .gsa-state/observed.enc
```

The candidate contains desired-state suggestions, bindings, and coverage; **nothing
is adopted or committed**. Review decrypted content only in an approved restricted
local environment. Replace ID-derived candidate keys with stable logical names.
Keep sensitive non-secret topology encrypted; keep actual secrets out of Git even
when encrypted. Observations retain sanitized unknown beta fields, not just SDK
properties. No command displays raw observed values.

`examples/` and `tests/fixtures/` contain synthetic values only. Desired state and
bindings are separate from observations. The planner compares only explicitly
declared, bound fields and never interprets omitted resources as deletions.

## Live reads: deliberately gated

An opt-in `inventory --live --allow-preview-read --tenant <alias>` entry point
exists for a **future trusted GitHub Actions dispatch/scheduled job**. It uses
GitHub OIDC and Entra client-credentials exchange, with no user credentials or
stored client secret. This repository does **not** install such a workflow or
provision an identity.

It requires `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and GitHub's job-provided OIDC
request variables. The Entra application needs only `NetworkAccess.Read.All` for
the enabled adapters. Supply `GSA_STATE_KEY` only when retaining a snapshot.
Only the commercial Graph endpoint is implemented; sovereign clouds are not
silently redirected to it.

All enabled GSA endpoints are `/beta`: Microsoft does not support beta APIs in
production applications. Obtain a specific read-only preview exception before
production use, or use approved manual evidence instead. A successful GET or
generated SDK method does not establish a supported write.

## Boundaries and next phases

- [API evidence, permissions, licensing, and conflicts](docs/api-support.md)
- [State, coverage, planning, and future approval design](docs/architecture.md)
- [Manual change and recovery procedures](docs/runbooks/manual-changes.md)
- [Pilot verification and independent recovery](docs/runbooks/recovery.md)
- [Migration review](docs/runbooks/migrations.md)
- [Phased implementation backlog](docs/backlog.md)

The catalog is deny-by-default evidence, **not an execution allowlist for writes**.
V2 policy creation documents app-only access; V2 rule creation and policy
attachment currently do not. Continue is a preview product action without a
verified concrete writable REST payload in this catalog.
