# Entra-authenticated configuration review site

The offline `site` command builds sensitive HTML for a **single tenant-specific
Azure Static Web Apps Standard site**. Assigned viewers need the website's Entra
sign-in, not repository access. This is identity-protected hosting, not private
networking. The builder does not deploy, provision resources, acquire credentials,
configure enterprise-app assignments, or upload anything.

## Build locally

Inject `GSA_STATE_KEY` from your approved secret manager and supply the intended
sign-in tenant UUID separately (never `common` or `organizations`):

```sh
uv run gsa-state site --observed .gsa-state/observed.enc \
  --output-directory .gsa-state/site --tenant-id "$REPORT_TENANT_ID" \
  --allow-plaintext
```

The output directory must be new; its parent must exist. Authentication/decryption,
schema validation, secret-shaped-data rejection and tenant UUID validation happen
before directory creation. Existing paths, including symlinks, are refused.
The directory is `0700`; all five generated files are `0600`:

| File | Purpose |
|---|---|
| `index.html` | Provenance, resource/coverage counts, FQDN/IP rule breakdown and distinct returned FQDN-pattern counts |
| `forwarding.html` | Plain-English profile/policy cards, named on/off connections, expandable readable rules, and complete technical details |
| `coverage.html` | Everyday-language review limits and next checks, with every original collection record in technical details |
| `site.css` | Local, responsive styling; no external fonts/assets, JavaScript or analytics |
| `staticwebapp.config.json` | Server-enforced authentication, single-tenant issuer and defensive headers |

All preserved nested extensions and unavailable fields remain available without
truncation. HTML escaping replaces Markdown fences in the website: backticks,
HTML, link syntax, quotes and control/newline escapes are displayed as data inside
escaped JSON code blocks, not evaluated as markup. The existing `report` command
continues producing Markdown and dynamically sized fences.

### Read the summary first

The website and Markdown explain saved settings in everyday language. Profiles
show traffic purpose and on/off state; policy cards show connected profile names
and connection switches, mixed forward/bypass actions and what is still unknown.
Expand **Read … rules in plain English** for every returned domain/IP pattern,
protocol, port and reported rule switch/order. This list is in reading order,
not asserted evaluation precedence. Expand **Technical details** for exact
identifiers, complete JSON (including unknown extensions), link resolution and
collection evidence. Native `<details>` disclosure controls are closed by default,
need no JavaScript and are supported by GitHub-flavored Markdown viewers.
Viewers without disclosure support may show the content without folding it.

Summaries use deterministic translations of known saved fields, not external LLM
calls, directory queries or guesses about live enforcement. **Forward** configures
matching traffic to go through Global Secure Access; **bypass** leaves matching
traffic unforwarded by that rule and is **not a block**. A profile/connection being
on does not establish end-to-end traffic handling. Unknown enums, missing values,
explicit nulls and empty lists do not turn into defaults, "match all" or "all ports."
Client fallback/session extensions stay in technical details rather than receiving
unverified interpretations.

**Who receives this? Group/user targeting was not captured in this snapshot.**
Empty associations, null/empty assignment settings and service-principal/app IDs
do not establish nobody/everybody targeting. Application entitlements are not
proof of effective forwarding assignment; platform and other assignment conditions
are independent. A policy's potential audience comes through connected profiles,
not direct group assignment on the policy. Importer ownership labels are not
proof that a person authored a rule.

If the encrypted observation was collected with the separate
[`--include-app-assignments` opt-in](getting-started.md#optional-record-profile-linked-enterprise-app-access),
both builds automatically add **Enterprise-app access (not traffic targeting)**.
It shows each linked app's assignment requirement and returned user/group/client
app names, with empty/missing/refused/partial read distinctions and complete
technical evidence. Listed app recipients do not resolve GSA targeting, group
membership or device/platform conditions. The build remains entirely offline;
only the separately consented inventory identity uses `Application.Read.All`.
Never grant it to this website's sign-in identity.

Folding is a readability feature, **not** an access boundary: all technical data
is present in the authenticated HTML/Markdown, and authorized viewers can expand
or save it. The entire output remains sensitive.

Exit **2** means the site was written but read coverage is incomplete; this is the
normal result for snapshots with adapter gaps. Exit **0** requires nonempty,
complete coverage records and no missing expected scopes, not complete tenant
coverage. Exit **1** means failure; filesystem errors can leave partial output.
Stdout contains only a fixed result (`site_complete` or `site_incomplete`), never
tenant values, IDs or paths. No encrypted inputs or arbitrary source files are
copied into the site.

To build **both** the existing Markdown reports and the website with the same
encrypted snapshot, from the repository root:

```sh
bash scripts/build-report-site.sh .gsa-state/observed.enc \
  .gsa-state/reports .gsa-state/site "$REPORT_TENANT_ID" --allow-plaintext
```

The wrapper uses the locked `uv` environment (or `python3 -m uv` when the `uv`
executable is not on PATH). Both output paths must be new and must not contain
one another, including through aliases/symlinks. It builds the site first so a
bad tenant UUID cannot create a Markdown output directory, then builds Markdown;
status 2 is accepted as successful-but-incomplete output, not swallowed. A later
failure can leave earlier output in place: the two builds are not transactional.
The wrapper does not upload, provision, or add files to Git. HTML layout/styles
are reusable templates in `src/gsa_state/site.py`; there is no remote theme.

Counts describe **returned rule objects**, not actual unique domains. FQDN rules
are distinguished from `ipAddress`, `ipRange` and `ipSubnet` rules using returned
`ruleType` values; unknown types stay unknown. Distinct FQDN patterns deduplicate
exact nonempty strings, case-sensitively, across the snapshot. Multiple patterns
per rule, repetition across rules and wildcards are not individual-domain counts.
No DNS lookup, wildcard expansion or semantic normalization is performed.
Unavailable FQDN destination lists and unrecognized shapes are counted separately.
An importer `manual` management label is not evidence of user authorship/custom
configuration. The site does not assess effective enforcement or compliance.

## Provision separately, before publishing any real content

These are administrator prerequisites, **not actions performed by the builder**:

1. Use **Azure Static Web Apps Standard (paid)**; custom authentication is not
   supported on the Free tier. Create one site per tenant, including its assets
   and access boundary. Do not combine tenant reports into a multi-tenant asset
   bucket or rely on different folders/client-side tenant selection for isolation.
2. Register a **dedicated, single-tenant workforce Entra sign-in application**,
   never the inventory identity. Grant it **no Graph read/write permissions**.
   The standard OIDC sign-in identity claims are not inventory permissions.
3. On its enterprise application/service principal, enable required assignment
   (`appRoleAssignmentRequired=true`) and explicitly assign only approved users
   or groups. `authenticated` in the site configuration is **not** itself an
   assignment check; this prerequisite restricts who can obtain that sign-in.
   Entra guests explicitly assigned in the target tenant may also sign in;
   review guest assignments against the intended audience.
4. Register the Web redirect URI
   `https://<SITE_HOST>/.auth/login/aad/callback` for each approved site hostname.
   Use the documented `aad` provider alias. Avoid wildcard redirect URIs.
5. Follow Microsoft's [secretless workforce custom authentication guide](https://learn.microsoft.com/en-us/azure/static-web-apps/authentication-custom):
   attach a **user-assigned managed identity (UAMI) only to this static site**;
   configure a federated identity credential on the sign-in app trusting that
   identity's object ID. Follow the linked managed-identity trust instructions for
   the correct issuer/subject/audience. Sharing this UAMI with another resource
   would let that resource authenticate as the sign-in application.
6. Configure site environment settings separately:
   `AZURE_CLIENT_ID` = the dedicated **sign-in app's client ID**;
   `OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID` = the **UAMI's client ID**, not its object
   ID or the sign-in app's client ID. The generated registration references those
   names with `clientIdSettingName` and `clientSecretSettingName`, respectively.
   Despite the API property's name, this supported MI/FIC mode needs no client
   secret or certificate. The UAMI needs no Graph permissions or Azure RBAC grants
   just for this authentication trust.
7. Verify that `--tenant-id` matches the intended data tenant and sign-in boundary.
   An observation's tenant alias is not a tenant UUID; the builder cannot prove
   their correspondence. Real IDs appear only in local generated output/settings,
   not in committed configuration examples.

### Optional infrastructure template

[`templates/report-site.azuredeploy.json`](../templates/report-site.azuredeploy.json)
is a parameterized resource-group ARM template for an **empty, paid Standard**
Static Web App and a dedicated user-assigned managed identity. It disables
preview environments, the enterprise CDN and automatic GitHub workflow generation,
attaches only that identity to that site, and grants no RBAC/Graph permissions.
There is no repository connection, upload, deployment script, identity credential,
or real tenant identifier in the template. The hostname and MI client/object IDs
are deployment outputs, not secrets.

An authorized administrator can explicitly review/provision it separately
(these commands are **not** run by the report builder):

```sh
az deployment group what-if --resource-group "$REPORT_RESOURCE_GROUP" \
  --template-file templates/report-site.azuredeploy.json \
  --parameters siteName="$REPORT_SITE_NAME" location="$REPORT_AZURE_LOCATION"
az deployment group create --resource-group "$REPORT_RESOURCE_GROUP" \
  --template-file templates/report-site.azuredeploy.json \
  --parameters siteName="$REPORT_SITE_NAME" location="$REPORT_AZURE_LOCATION"
```

Choose a supported SWA region and a new site-specific identity name; verify no
other resource uses the derived `<siteName>-signin` identity. The template creates
an empty Internet-reachable endpoint, **not a fully authenticated application**.
The separate sign-in app registration, callback, FIC, required assignments,
site settings and synthetic authentication gate above/below are still mandatory.
Do not upload real reports until all are in place and tested. Applying the template
to an existing deployment can change its settings; review the what-if first.
The generator's local tests check template structure/invariants, not Azure
deployment success or tenant policy compatibility.

## Authentication configuration and verification gate

The generated config follows the documented
[whole-application route restriction](https://learn.microsoft.com/en-us/azure/static-web-apps/configuration#restrict-access-to-entire-application):
the sole route is `/*`, with `allowedRoles: ["authenticated"]` and **no methods
restriction or anonymous report/asset exceptions**. This covers root, direct file
URLs, CSS, extensionless URLs and deep links. Managed `/.auth` endpoints are
provided by Static Web Apps; there is no public report login page with data.
Unauthenticated requests redirect to `/.auth/login/aad`. Only the custom
`azureActiveDirectory` provider is configured, which disables preconfigured
providers; its issuer contains the supplied UUID, never `/common` or
`/organizations`. There is deliberately **no `navigationFallback`**, because Azure
documents that fallback requests bypass route rules.

No-store/private cache headers, no-referrer, nosniff, anti-framing, restrictive
permissions and a no-script Content Security Policy are included. These protect
the static pages but are **not** proof that deployed authentication works. They
also cannot stop an authorized viewer saving/copying content or taking screenshots.
Do not add public rewrites, anonymous routes, a fallback, other identity providers,
CDN caching or external assets without re-evaluating the access boundary.

**First deploy only a harmless synthetic auth probe and the generated config.**
Have the administrator verify all of the following before publishing real data:

- Signed-out requests to `/`, `/index.html`, `/forwarding.html`, `/coverage.html`,
  `/site.css`, extensionless aliases, unknown/deep links, query variants and direct
  URLs never return report bodies. Check both GET and HEAD and redirect chains.
- An unassigned same-tenant user cannot sign in/view reports. A wrong-tenant or
  personal account cannot view them. Explicitly assigned approved users can sign
  in through the MI/FIC provider and browse every page without repository access.
- Sign-out removes access; existing sessions, assignment removal and session
  lifetime/revocation match the retention/access policy. Entra assignment removal
  may not immediately invalidate an existing site session.
- The default Azure hostname, every custom hostname and any preview environment
  are equally protected; callbacks work on approved origins, other providers are
  unavailable, and no older/public deployment still exposes content.
- Served headers include no-store and the intended defensive policies; the
  stylesheet and sign-in/callback flow still work. Verify the config is present
  at the deployment artifact root and actually consumed by Static Web Apps.

Local filesystem previews and ordinary HTTP servers do **not** enforce Azure
authentication. Never expose a local real-data preview to a network, or use static
file preview success as an authentication test. Generator tests cover output and
configuration shape, not live Entra/SWA behavior.

## Publish and dispose deliberately

After the verification gate, publish **only the five generated output files**
through your approved administrator deployment process, keeping
`staticwebapp.config.json` at the artifact root. Do not upload `.gsa-state`, the
repository, an encrypted observation, encryption key, logs or sibling files.
There is no CI publishing or automatic upload in this repository.

Treat all HTML as sensitive plaintext just like the Markdown reports. Keep local
builds out of Git, shared/synced folders and CI artifacts/logs; restrict deployment
operator access and Azure deployment history/backups under your retention policy.
Remove local builds, editor copies, trash/backups and stale remote deployments
when no longer needed. No-store headers are not secure erasure or an access
revocation mechanism. Ordinary file deletion does not guarantee SSD erasure.
