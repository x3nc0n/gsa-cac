# First tenant inventory

This guide prepares a **read-only test-tenant pilot**, not a GSA deployment.
There is no apply command, tenant onboarding, identity provisioning, or complete
tenant inventory. Enabled Graph reads use `/beta`; obtain the required
organization-specific preview exception before using them. Microsoft does not
support beta APIs in production applications. Use a commercial-cloud test
tenant with the applicable GSA licenses and an authorized administrator.

## 1. Prepare your copy

Fork or clone the repository. The supplied live workflow requires a GitHub
repository, which can be a fork or an independent repository created from a
clone; a local clone alone can run the fixture but cannot authenticate to
Graph. Choose repository visibility according to your organization's policy.
Add your own `CODEOWNERS` if you use code-owner protection.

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

The supplied manual-dispatch workflow runs code from your repository's default
branch with a tenant read identity. Its recommended protections depend on your
GitHub plan and repository visibility:

- Confirm that branch protection and the environment features below are available
  for your particular repository. GitHub's plan and feature availability can
  change; see [protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)
  and [environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments).
- For example, GitHub Team supports environment secrets, variables, and
  deployment branch restrictions in private repositories, but required
  environment reviewers are limited to public repositories on Team. Other
  protections may vary by plan and repository settings; verify rather than
  assuming that all rules are available. GitHub Free does not provide
  environment secrets for private repositories, so the supplied workflow
  cannot use its documented configuration there.
- If an enforcement feature is unavailable, you may still choose to use a
  supported setup after assessing and explicitly accepting the residual risk.
  Restrict repository write, admin, workflow and secret access to trusted
  operators; use a documented manual review and approval process for changes
  and runs; and record the missing controls and their risk owner. These measures
  are **not equivalent** to enforced branch protection or an independent
  environment approval and can be bypassed by authorized users.

Without enforced branch protection, a writer can change the code or workflow
that runs with the identity; without required environment approval, a job can
access the identity and key without an independent reviewer. Malicious or
compromised workflow code could read tenant data or expose the encryption key.
The workflow's default-branch check and the OIDC environment subject do not
protect against a writer changing the workflow or creating another one that
uses the same environment. Use the strongest available controls, or do not
enable live reads if your organization cannot accept the remaining risk.

Before configuring the identity:

1. Protect the default branch and require review for changes to workflows,
   dependencies, and Python code where available. Restrict who can push, merge
   and dispatch workflows. Review the copied workflow and pinned actions before
   granting trust; record any unavailable enforcement and accepted risks.
2. Create a GitHub environment named `gsa-inventory`. Configure deployment
   branch restrictions to permit only the default branch and require appropriate
   independent reviewers where available. Select the named branch explicitly:
   GitHub's "protected branches only" option allows all branches if there are no
   branch protection rules. Use manual review and document the residual risk
   when reviewer enforcement is unavailable.
3. In the **test tenant**, create a dedicated single-tenant Entra application and
   its service principal. Add Microsoft Graph **application** permission
   `NetworkAccess.Read.All` and have an authorized administrator grant tenant-wide
   admin consent. Do not grant write or directory-write permissions. Confirm the
   application (client) ID and directory (tenant) ID in the Entra portal.
4. Add a federated identity credential to that application for GitHub Actions:
   issuer `https://token.actions.githubusercontent.com`, audience
   `api://AzureADTokenExchange`, and an exact subject matching your repository's
   OIDC configuration. Inspect that configuration before choosing the subject:

   ```sh
   gh api repos/OWNER/REPOSITORY/actions/oidc/customization/sub
   ```

   For the default subject template (`use_default: true`):
   - If `use_immutable_subject` is true, use the returned `sub_claim_prefix`
     followed by `:environment:gsa-inventory`. For example:
     `repo:OWNER@OWNER_ID/REPOSITORY@REPOSITORY_ID:environment:gsa-inventory`.
     Use the actual prefix, including its numeric IDs, rather than substituting
     names into the legacy format.
   - For the legacy name-only subject, use
     `repo:OWNER/REPOSITORY:environment:gsa-inventory`, replacing OWNER and
     REPOSITORY with your repository's exact GitHub names.

   If a custom subject template is configured, match its exact claim order and
   values instead; neither example above is a universal template. Subjects are
   case-sensitive. Do not disable immutable subjects or broaden trust to work
   around a mismatch. Entra sign-in error `700213` indicates that the presented
   subject did not match a federated identity record; compare the subject,
   issuer and audience without printing assertions or access tokens.

   This subject trusts jobs using the environment; **it does not itself restrict
   branches or workflows**. Environment restrictions and branch protections
   reduce that risk when available.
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

From Actions, select **Read-only tenant inventory**, choose the default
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

## Optional: record profile-linked enterprise-app access

The default `NetworkAccess.Read.All` inventory intentionally does not collect
directory app entitlements. Empty profile associations, a null saved assignment
setting, or a linked app ID cannot establish who receives GSA traffic. This
optional collector adds **app-access evidence**, not a verified modern GSA
user/device/platform targeting contract.

1. Separately approve the extra permission and personal-data collection scope.
   Have an authorized administrator grant Graph **application
   `Application.Read.All`** to the existing inventory identity. Keep
   `NetworkAccess.Read.All`; no write permission, new credentials, federation
   change, directory-write grant, or report-site identity permission is needed.
   This is a tenant-wide application-read permission even though this collector
   only follows specific profile-linked apps; the code's scope is not an Entra
   permission boundary.
2. On the repository's default branch, dispatch **Read-only tenant inventory**
   with `include_app_assignments` selected. It is a boolean input, **false by
   default**. The protected environment, default-branch gate, OIDC trust and
   encrypted-only artifact remain unchanged. Review those protections before
   each run. The equivalent CLI inside an already trusted job is:

   ```sh
   uv run gsa-state inventory --live --allow-preview-read \
     --include-app-assignments --tenant test --output .gsa-state/observed.enc
   ```

3. Build the Markdown and HTML from the downloaded encrypted observation with
   the existing commands. There is no new build option or directory lookup:

   ```sh
   bash scripts/build-report-site.sh .gsa-state/observed.enc \
     .gsa-state/reports .gsa-state/site "$REPORT_TENANT_ID" --allow-plaintext
   ```

The profile list additionally expands `servicePrincipal($select=id,appId)`.
Only valid linked **object IDs** are deduplicated and followed. The collector
does not search by app client ID or name, enumerate `/servicePrincipals`,
`/applications`, `/users`, `/groups` or `/devices`, or expand group membership.
For each linked app it reads:

- `GET /v1.0/servicePrincipals/{id}?$select=id,appId,displayName,appRoleAssignmentRequired`
- `GET /v1.0/servicePrincipals/{id}/appRoleAssignedTo`, following every same-origin,
  same-path page. It does not expand the returned principals or request credentials.

The separate **Enterprise-app access (not traffic targeting)** report section
lists returned recipient names/types and the app's assignment requirement.
`appRoleAssignmentRequired=false` means listed assignments are not an exhaustive
audience, **not** that everyone receives traffic or is guaranteed app access.
Requiring an app assignment also does not establish traffic targeting or
successful access: independent access/forwarding conditions remain. Policies
are still linked through profiles, not directly group-assigned. Group entries
are not expanded to their members; device/platform conditions, nested or dynamic
membership and effective enforcement are not resolved. Recent app-role changes
can have replication delays.

Review the individual evidence scopes, not just the overall incomplete exit:
`profileLinkedAppAccess` describes profile-link discovery only;
`forwardingProfiles/{id}/servicePrincipal` records each returned reference;
`servicePrincipals/{id}` and
`servicePrincipals/{id}/appRoleAssignedTo` record the independent item/list reads.
An explicit null reference differs from an absent/invalid reference. A fully
read empty app-access list differs from no record, a denied request, failed
request, missing required evidence, or pagination failure. Successful pages and
their entries survive a later failure. App item failure does not silently discard
independently readable app assignments. IDs, role IDs, all sanitized returned
fields, unknown extensions, unavailable fields and read outcomes remain in the
encrypted snapshot and closed technical details.

This evidence includes sensitive user/group names and identifiers. Apply
appropriate authorization, retention and disposal to snapshots and plaintext
reports; do not put them in Git or public artifacts. Report builds remain
offline and keep the same explicit plaintext, restrictive-permission, no-overwrite
and authenticated-site requirements. Neither the workflow nor the build publishes
reports automatically.

For a credential-free synthetic exercise, use
`tests/fixtures/app-access.json` with `--fixture` and
`--include-app-assignments`. No Microsoft/GitHub authentication or live data is
used by that fixture.
