# GSA configuration as code

A **read-only, coverage-aware foundation** for inventorying Microsoft Entra Global
Secure Access, reviewing an imported baseline, and reporting drift. There is no
tenant-write command, automatic adoption, or migration. An opt-in, manually
configured GitHub Actions workflow supports read-only test-tenant inventory.

Implemented: forwarding profiles (including expanded policy links), acquisition
policies and rules, encrypted observed snapshots, explicit coverage gaps,
logical-key bindings, offline validation and manual-only drift reports. An
additional default-off collector records enterprise-app access entries only
for service principals linked from forwarding profiles.
This is **not a complete tenant inventory**. Unsupported and not-yet-implemented
features always appear as coverage gaps.

## Start here

Follow the [first tenant inventory guide](docs/getting-started.md) to prepare a
fork, create a local tenant scaffold, configure a protected GitHub environment
and read-only Entra identity, and review an encrypted baseline. This is not a
GSA deployment tool; unsupported areas require separate manual documentation.
GitHub plan and repository visibility determine which workflow protections are
available; the guide explains the security gaps and options.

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
| 0 | Offline validation passed; complete inventory/reports/site; or complete plan with no drift |
| 1 | Invalid input, authentication, file, encryption, or command failure |
| 2 | Incomplete inventory/plan/reports/site, or an unadopted baseline awaiting review |
| 3 | Complete plan with changes requiring manual action |

## Encrypted observations and baseline

Supply `GSA_STATE_KEY` as a Fernet key from an approved secret manager. Never commit
it, print it in a workflow, or reuse a credential/private key as the encryption
key. Snapshots and baseline candidates are written encrypted; plaintext review
requires an explicit local opt-in.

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
properties. The review command writes sensitive candidate values only to the
explicitly requested local file, not to stdout.

For explicit local plaintext review of a candidate, see the
[first tenant guide](docs/getting-started.md); no raw values are printed to logs.
`examples/` and `tests/fixtures/` contain synthetic values only. Desired state and
bindings are separate from observations. The planner compares only explicitly
declared, bound fields and never interprets omitted resources as deletions.

## Offline configuration review reports

With `GSA_STATE_KEY` already injected, generate a descriptive manual review from an
encrypted observation (no network, credentials acquisition, or tenant changes):

```sh
uv run gsa-state report --observed .gsa-state/observed.enc \
  --output-directory .gsa-state/reports --allow-plaintext
```

The output directory must **not exist**, including as a symlink; its parent must
already exist. The encrypted observation is authenticated, decoded and validated
before the directory is created. The new directory has owner-only permissions
(`0700`), with three owner-only files (`0600`):

- `overview.md`: fixture versus Graph provenance, collection time, snapshot catalog
  revision, resource counts, incompleteness, caveats and report links.
- `forwarding.md`: plain-English profile/policy summaries, named on/off connections,
  and expandable readable rules; complete configuration, identifiers, nested
  extensions, unavailable fields and relationship evidence in technical details.
- `coverage.md`: everyday-language review limits and what to check next, with every
  original collection record and missing expected scope in technical details.

Start with what the saved settings say; expand **Read … rules in plain English**
for domain/IP/protocol/port matching and **Technical details** for complete JSON.
Both website and Markdown use closed native disclosure controls, without scripts.
Forward means send matching traffic through Global Secure Access; bypass means
leave matching traffic unforwarded by that rule, **not block**. Profile/connection
switches do not prove effective traffic. Group/user targeting is explicitly
not captured: empty associations, null assignment settings and app IDs are not
proof that nobody or everyone receives a profile. The optional app-access
collector lists returned app recipients separately; app entitlements are not
proof of GSA traffic targeting. Policies may apply through
connected profiles, not direct group assignments on the policy.

Names never resolve relationships. Scope/ID display order does not establish
evaluation precedence; absent priority stays unknown. Omitted fields, `null`,
empty lists and empty objects are distinct. All preserved fields are included in
fenced JSON, rather than silently summarized away. These reports do not establish
effective enforcement, security, compliance, or completeness of unsupported areas,
and are neither an adoption nor a change plan. Complete means only complete
recorded/expected read scopes, **not complete tenant coverage**.
Rule-object counts are not domain counts: a rule may hold multiple FQDN patterns
or IP subnets, repeated patterns may occur across rules, and wildcards do not
count individual domains. An importer `manual` management label is not evidence
that a person authored the rule or that it is custom.

Exit **2** means all three files were written but coverage is incomplete, including
absent expected coverage; **0** requires nonempty, complete coverage records and no
missing expected scopes. Normal inventory currently includes adapter gaps, so
reports from it normally exit 2. Exit **1** means failure, not successful reports;
a filesystem failure during writing may leave partial files in the new directory.
Stdout reports only a fixed result, never input values or output paths.

**The Markdown files contain sensitive plaintext topology.** Keep them outside
Git, synced folders, CI logs/artifacts and shared viewers. Review only with an
approved local Markdown viewer. Restrictive permissions do not encrypt the files.
Remove the reports and their directory promptly under your organization's
retention/disposal policy, including editor copies, backups and trash; ordinary
file deletion does not guarantee secure erasure on SSDs or backed-up storage.
Use a fresh directory for each review; existing output is never overwritten.

For an offline HTML build with a single-tenant, server-authenticated Azure Static
Web Apps Standard configuration, see the [private report website guide](docs/private-report-site.md).
The `site` command generates restricted local files only; it does not provision,
deploy or automatically publish sensitive reports.

## Live reads: deliberately gated

The opt-in manual-dispatch workflow runs
`inventory --live --allow-preview-read --tenant <alias>` using GitHub OIDC and
Entra client-credentials exchange, with no user credentials or stored client
secret. It requires the protected environment and identity setup in the
[first tenant guide](docs/getting-started.md); this repository does **not**
provision an identity or configure its protections for you.

It requires `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and GitHub's job-provided OIDC
request variables. The Entra application needs only `NetworkAccess.Read.All` for
the default adapters. Supply `GSA_STATE_KEY` only when retaining a snapshot.
Only the commercial Graph endpoint is implemented; sovereign clouds are not
silently redirected to it.

### Optional profile-linked app access

The default inventory does not read the directory. After separate administrator
approval and consent for **application `Application.Read.All` on the inventory
identity**, opt in to profile-linked enterprise-app access:

```sh
# Credential-free synthetic example; like other inventory, exits 2 for coverage gaps.
uv run gsa-state inventory --fixture tests/fixtures/app-access.json \
  --tenant example --include-app-assignments --output .gsa-state/app-access.enc
```

In the protected **Read-only tenant inventory** workflow, select the default-off
`include_app_assignments` input. The equivalent trusted-job CLI adds
`--include-app-assignments` to `inventory --live --allow-preview-read`.
The flag does not request consent or grant permissions. Never grant this
permission to the report website's sign-in app.

Only returned profile-linked **service-principal object IDs** are read; there is
no tenant-wide app/user/group listing, app-client-ID search or group membership
expansion. `Application.Read.All` itself is tenant-wide: this collection limit is
implemented in code, not an Entra authorization boundary. Each selected app's
assignment requirement and every paged access entry are retained encrypted.
Absent, empty, refused and partial reads remain distinct.

Existing `report`, `site` and `scripts/build-report-site.sh` commands automatically
include this evidence from the encrypted snapshot, with no build flag, lookup
file, network call or upload. Named app recipients appear separately under
**Enterprise-app access (not traffic targeting)**. App assignments do not
establish effective GSA user/group/device/platform targeting; group membership
and independent forwarding conditions remain unknown. See the
[optional collection setup and limits](docs/getting-started.md#optional-record-profile-linked-enterprise-app-access).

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
