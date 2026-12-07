# Migrations are not reconciliation

Traffic Forwarding Profiles v2 and Web Filtering V2 are unrelated migrations.
Neither is an `apply` operation in this repository.

## Traffic Forwarding Profiles v2

The [switch is non-reversible](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-manage-private-access-profile).
Require explicit migration approval, inventory/evidence before switching, pilot
readiness, client/platform compatibility checks, and an independent management
path. Record the switch as an irreversible event. Recovery is forward remediation,
not switching a desired-state version back.

## Web filtering V1 to V2

Read [evaluation semantics](https://learn.microsoft.com/en-us/entra/global-secure-access/concept-web-filtering)
and the [migration guide](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-migrate-web-content-filtering-policies).

- V2 Block precedes V1 Allow even when the V1 profile has higher priority.
- V2 Allow ends V2 evaluation but can still be blocked by V1.
- V2 Allow/Block defaults can shadow lower V2 profiles, including Baseline.
- Preview Continue passes unmatched traffic to the next applicable V2 profile.
  It is a default, not a rule action, and Baseline cannot use it.
- The catalog does not verify a concrete writable Continue REST payload.
- Terminal defaults can lose V1 blocks formerly contributed by lower profiles.
- V1 FQDN destinations become V2 URL destinations. No string replacement is
  evidence of equivalent matching.
- Any existing V2 policy prohibits creation of new V1 policies. Existing V1
  editing/deletion and returning to V1 authoring are distinct questions.
- A security profile cannot mix V1 and V2 web policies.

Required controlled URL probes for each migrated destination include exact host
root, intended path, child subpath, unrelated path, wildcard/non-wildcard subdomain,
lookalike hostname, explicit port and HTTP/HTTPS where relevant. Establish expected
outcomes through current product documentation and actual pilot enforcement under
the required TLS/protocol conditions. The offline fixture oracle intentionally
does not invent URL or category matching semantics.

Record every original profile, policy, link, rule, priority, destination and
assignment. Evaluate coexistence before deleting anything. Include an explicit
review of stacked blocks and tenant-wide Baseline. Config equality does not prove
semantic rollback; use the documented migration process and a separately approved
recovery plan. Deleting a newly created V2 object as an "inverse" is not sufficient.

Synthetic decision-table fixtures cover module precedence, terminal shadowing,
Continue, and a lost stacked-block example. Real URL/subpath matching remains a
mandatory manual pilot blocker, not a passing mocked traffic test.
