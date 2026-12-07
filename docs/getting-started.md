# First tenant inventory

This guide prepares a **read-only test-tenant pilot**, not a GSA deployment.
There is no apply command, tenant onboarding, identity provisioning, or complete
tenant inventory. Enabled Graph reads use `/beta`; obtain the required
organization-specific preview exception before using them. Microsoft does not
support beta APIs in production applications. Use a commercial-cloud test
tenant with the applicable GSA licenses and an authorized administrator.

## 1. Prepare your copy

Fork or clone the repository. A fork on GitHub is required for the supplied
live workflow; a local clone alone can run the fixture but cannot authenticate
to Graph. Make the fork private if your organization's policy requires it.
Replace the removed upstream `CODEOWNERS` with your own reviewers if you use
code-owner protection.

Install Python 3.12 and [uv](https://docs.astral.sh/uv/getting-started/installation/),
then, from the repository root:

```sh
uv sync --frozen --extra dev
uv run gsa-state init --tenant test --directory .gsa-state/test
uv run gsa-state validate --desired .gsa-state/test/desired.yaml \
  --bindings .gsa-state/test/bindings.yaml
uv run gsa-state inventory --fixture tests/fixtures/forwarding.json --tenant test
```

The last command returns **2** by design: coverage is incomplete. `init` requires
a new directory and will not overwrite a previous configuration. The alias is a
non-sensitive label, not a verified Entra tenant ID; use a different alias for
each tenant and independently check the actual tenant ID before each run.

The scaffold is empty; it is not an imported or adopted baseline. The ignored
`.gsa-state/` directory is the safe default for local work. Desired values,
bindings, IDs and topology may be sensitive: follow your organization's storage
policy before committing anything. If approved, initialize a new `tenant/`
directory instead and commit both files; offline CI validates that pair whenever
either exists. CI does not validate files only on your workstation.

## 2. Establish trust before enabling live reads

The supplied manual-dispatch workflow runs code from your fork's default branch
with a tenant read identity. **Do not configure the identity or run the workflow
until all of the following protections are in place:**

1. Protect the default branch and require review for changes to workflows,
   dependencies, and Python code. Restrict who can push, merge and dispatch
   workflows. Review the copied workflow and pinned actions before granting trust.
2. Create a GitHub environment named `gsa-inventory`. Configure deployment
   branch restrictions to permit only the protected default branch and require
   appropriate independent reviewers. Ensure your GitHub plan supports the
   necessary environment protections; if not, do not use this workflow until an
   equivalent trusted execution setup has been established.
3. In the **test tenant**, create a dedicated single-tenant Entra application and
   its service principal. Add Microsoft Graph **application** permission
   `NetworkAccess.Read.All` and have an authorized administrator grant tenant-wide
   admin consent. Do not grant write or directory-write permissions. Confirm the
   application (client) ID and directory (tenant) ID in the Entra portal.
4. Add a federated identity credential to that application for GitHub Actions:
   issuer `https://token.actions.githubusercontent.com`, audience
   `api://AzureADTokenExchange`, and exact subject
   `repo:OWNER/REPOSITORY:environment:gsa-inventory`, replacing OWNER and
   REPOSITORY with your fork's exact GitHub names. This subject trusts jobs using
   the environment; **it does not itself restrict branches or workflows**.
   Environment restrictions and branch protections are essential.
5. In that GitHub environment, create variables `AZURE_TENANT_ID` and
   `AZURE_CLIENT_ID` with the directory ID and application (client) ID. Create
   the environment secret `GSA_STATE_KEY` with a Fernet key from your approved
   secret manager: URL-safe base64 encoding of 32 cryptographically random
   bytes, including any padding. Retain the same key securely for local review
   and recovery. Never commit it, put it in a command argument, or print it.
   Store it separately from snapshots; losing it makes them unreadable.

See GitHub's [OIDC with Azure guidance](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-azure)
and [deployment environment protections](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).
Entra application permission and admin-consent changes are privileged operations
and are deliberately not automated by this repository.

## 3. Run and review inventory

From Actions, select **Read-only tenant inventory**, choose the protected default
branch, enter the same non-sensitive tenant alias as the scaffold, and run it.
Approve the environment deployment if prompted. The workflow only runs for the
default branch and saves an encrypted `gsa-observed` artifact for seven days.
The workflow does not produce a candidate or commit any tenant data. Restrict
artifact access and retention according to your policy. Confirm the displayed
environment and tenant ID before approval.

The log contains counts and coverage status categories, not resource values.
Exit 2 is expected for incomplete coverage, but **does not mean all enabled
reads succeeded**: permission failures and partial reads also produce incomplete
results. Download the encrypted artifact to `.gsa-state/observed.enc`, inject the
same `GSA_STATE_KEY` locally from your secret manager, and run:

```sh
uv run gsa-state baseline --observed .gsa-state/observed.enc \
  --output .gsa-state/candidate.enc
uv run gsa-state review --candidate .gsa-state/candidate.enc \
  --output .gsa-state/candidate-review.json --allow-plaintext
```

Baseline exits 2 because it awaits review. The second command explicitly writes
a **plaintext, sensitive** file with owner-only permissions; it refuses to
overwrite an existing file. Run it only on an approved restricted workstation,
not in Actions or an untrusted terminal. Review the file locally, including
every coverage record; identify failed enabled reads as well as missing adapters.
Delete the plaintext review file when finished using your organization's
approved disposal procedures. Do not upload it as an artifact.

In the scaffold, manually add only reviewed desired fields and corresponding
bindings. Replace candidate ID-derived keys with stable, non-sensitive logical
names in both files; preserve the typed IDs and scopes in the bindings. Keep
Microsoft-managed objects marked `microsoft`, and do not set `repo` management
without explicit adoption. The candidate contains suggestions, not a validated
or approved configuration: fields, relationships, and identifiers require
review. Unsupported capability evidence must be documented separately as
described in the [manual changes runbook](runbooks/manual-changes.md).

```sh
uv run gsa-state validate --desired .gsa-state/test/desired.yaml \
  --bindings .gsa-state/test/bindings.yaml
uv run gsa-state plan --desired .gsa-state/test/desired.yaml \
  --bindings .gsa-state/test/bindings.yaml --observed .gsa-state/observed.enc
```

Plans are offline, manual-only reports, not deployable instructions. They use
the recorded alias rather than cryptographically verifying tenant identity and
do not establish snapshot freshness. Exit 2 remains expected while coverage is
incomplete; see [API support](api-support.md) for what is and is not inventoried.
Never put credentials in configuration, even in encrypted files.
