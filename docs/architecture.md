# Architecture and trust boundaries

## Current implementation

Python, Pydantic, direct HTTP, safe YAML, authenticated Fernet encryption, and
pytest keep protocol/version boundaries explicit. The package has no Graph
mutation interface. OIDC's token exchange is an authentication POST, not a tenant
configuration write.

```text
fixture or allowlisted Graph GET
  -> normalization + credential filtering
  -> observed resources + independent coverage
  -> encrypted local snapshot
  -> candidate baseline (unadopted, encrypted)

reviewed desired YAML + explicit bindings + observed snapshot
  -> offline schema/semantic validation
  -> manual/blocked drift findings (zero executable operations)
```

### Coverage is evidence

Each collection records operation, scope, page count, object count, result, and a
fixed sanitized reason. Profile policies/associations have separate relationship
coverage. Failure after page one is partial, not an empty collection. Missing
fixture scopes are unknown. All disabled catalog reads appear in the report.

`complete` and `not_configured` require successful enumeration. Other statuses
are `not_licensed`, `permission_denied`, `not_exposed`, `unsupported_auth`,
`partial`, `failed`, and `unknown`. A generic 403 is permission denied, not a
licensing determination. Authoritative licensing evidence is not implemented;
never substitute guesswork. The current tenant-wide report is intentionally
incomplete because several feature adapters do not exist.

HTTP GET retries honor Retry-After (seconds or HTTP date), then bounded backoff
with jitter. Excessive Retry-After ends the run budget rather than retrying early.
Pagination rejects foreign origins, other routes, redirects, loops, malformed
collections, and oversized pages. Token headers never follow redirects.
Microsoft's [paging](https://learn.microsoft.com/en-us/graph/paging) and
[throttling](https://learn.microsoft.com/en-us/graph/throttling) guidance informs
these contracts.

There is no atomic tenant snapshot. Current observations are point-in-time
evidence only; the offline planner does not assert that a tenant is still equal
to an old snapshot. Live consistency checks and freshness limits block the next
phase, not silently default to success.

### Desired state and identity

`schemas/` are generated from the runtime models with `gsa-state schemas`.
CI rejects stale schemas. Desired resources have a logical key, resource kind,
management mode, explicit adoption, ensure present/absent, and a spec.

- IDs belong in separate bindings. Object ID, app client ID, service-principal ID,
  link ID, and assignment ID must not be interchanged.
- A binding is typed and scoped. No display-name adoption or duplicate aliases.
- `{"$ref": "group/pilot"}` resolves through bindings, including external
  references. It must not be mixed with other keys in the same object.
- Order is retained. The importer does not sort policy/rule/assignment arrays
  or equate reordered arrays without a documented unordered-set contract.
- Missing properties are unavailable, never implicit null/default/empty values.
- Unknown beta fields and raw enum values survive in encrypted extensions.
  They are never automatically included in a write payload.
- Microsoft-managed objects cannot be adopted for repo management. Manual and
  repo-managed differences both require manual action in this release.
- Omitted resources/fields do not request deletion. `ensure: absent` is explicit,
  needs complete coverage, and still produces a blocked, separately reviewed task.

`spec` supports JSON-compatible data, not a promise that every future resource
kind has a complete semantic validator. Current semantic checks include profile
field shape, unique positive V2 rule priorities, allowed V2 actions, Baseline
Continue prohibition, V1/V2 mixing, references, adoption, and V1 creation after V2.
Full per-capability field models are future adapter work.

### Privacy and storage

Credential-shaped fields and values are filtered before persistence. Raw bodies,
exception payloads, query strings, tokens, PSKs and private keys are never logged.
Unknown data remains sensitive even after filtering: observations and candidates
are authenticated-encrypted and created with owner-only file permissions.
`GSA_STATE_KEY` comes from a secret manager, is never generated into Git, and must
be retained separately to read observations. Missing/wrong keys fail closed.

Logs expose counts and status categories. Drift plans include logical keys,
changed property names, input digests and reasons, but no before/after values,
Graph object IDs or topology. Use non-sensitive logical names. Do not upload
raw observations or decrypted candidates as GitHub artifacts. Fernet encryption
does not hide ciphertext length/timestamp or replace retention/access policy.

## Future trusted planning and apply contract (not implemented)

1. Offline PR validation has no cloud identity, OIDC permission, decrypt key, or
   environment secret. No `pull_request_target` execution of PR code.
2. A manually configured read-only inventory workflow exists; it is not a
   trusted planning workflow. Future trusted planning executes protected, pinned
   code and treats proposed desired state strictly as data. Use a separate
   per-tenant read application.
3. Post-merge plan binds reviewed commit SHA, tool/catalog revision, desired and
   observed digests, coverage, tenant, expiry, and risk classes. Merge changes
   require replanning. Artifacts must have authenticated provenance.
4. Protected environments require independent reviewers and restrict deployment
   branches. Exact OIDC issuer/audience/environment-subject trust is required.
   Environment subjects alone do not restrict branch access. Pin action SHAs.
5. A separate write application gets only the permissions for the narrow approved
   operation. Broad app-role-assignment capability remains a residual risk;
   workflow allowlists are not an Entra resource-scoping boundary.
6. Serialize per tenant, including a shared lease across repositories. Never
   cancel an active apply to start another. Re-read all affected dependencies
   before the first change and stop if fingerprints differ.
7. Production refuses beta and unverified operations. Verified preview writes
   belong only in the test tenant. Manual changes prevent a converged result.
8. Dependency stages create prerequisites/configuration before links, pilot
   assignments and activation. Re-read after each stage. Stop on partial failure.
   Ambiguous POST timeouts require read-back, not blind retries.
9. ETags/If-Match are used only where supported. Without atomic conditional writes,
   re-reading does not eliminate races: exclude manual writers in a maintenance
   window or keep that change manual.
10. Deletes, tenant-wide assignments, bypasses, Baseline/TLS changes and CA
    targeting/enforcement require separate review. Rollback is operation-specific.

The current plan JSON is **not an approved executable apply artifact**: it has
no commit approval, expiry enforcement, atomic snapshot, or writer.
