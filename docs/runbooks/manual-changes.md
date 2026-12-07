# Manual changes and imported evidence

## Baseline review

1. Confirm tenant alias, actual tenant identity, environment and approved beta-read
   exception. Do not put credentials in the repository.
2. Inventory using an explicitly configured read identity or the synthetic
   fixture. Retain the encrypted snapshot in restricted storage.
3. Review collection AND relationship coverage. An absent connector/DNS/V2-rule
   adapter is not proof that the feature is not configured.
4. Create an encrypted baseline candidate. Decrypt only in an approved restricted
   local environment. Review names, priorities, assignments, references, unknown
   extensions and Microsoft ownership before choosing desired fields.
5. Replace ID-derived candidate keys with stable logical names; maintain separate
   typed bindings. Never adopt on display name. No object is automatically adopted.
6. Review a normal PR. Keep sensitive non-secret topology encrypted or externally
   versioned; actual secrets must never enter Git, even encrypted.

Operator evidence for unsupported inventory should identify capability, logical
object key, source, reviewer, timestamp, expiry and restricted evidence reference.
Record `manual` management. A stale screenshot or attestation is not a complete API
read. An attestation ingestion/expiry engine is deferred; the current importer does
not turn a manual declaration into `complete`.

## Changing unsupported capabilities

Use the documented Entra administration experience and an authorized operator.
No private portal endpoint, captured portal token, stored user password, or
delegated directory-write permission in the read workflow.

The change record must name exact objects/fields, dependency and priority effects,
affected users/devices/branches, change approver, timing, verification, and
recovery. Re-import what the API exposes afterwards; verify unexposed settings
through separately reviewed operator evidence. A manual-only difference is not
silently skipped and marked successful.

For private apps, separately review application/service-principal identity,
connector group/health, app segments and ports/protocols, DNS enablement/suffixes,
forwarding assignment, app entitlement and Conditional Access. None substitutes
for another. Connector host installation, OS maintenance and DNS are operational
dependencies, not just Graph objects.

For Internet Access, preserve profile/rule priority and links. Review Baseline
separately. Do not attach V1 and V2 web policies to the same security profile.
An unattached V2 policy can still prohibit new V1 authoring.

## Rollback is operation-specific

| Operation | Recovery requirement |
|---|---|
| Add entitlement | Remove the exact created assignment only after reviewing revocation impact |
| Remove entitlement | Re-create principal/resource/role tuple; assignment ID may differ |
| Mutable field/order/link | Restore supported prior values and explicit priorities; verify effective traffic |
| Create object | Check side effects and dependencies before removal |
| TLS inspection | Restore configuration plus endpoint trust/certificate dependencies |
| Forwarding Profiles v2 | No reverse switch; forward remediation only |
| Web-filtering migration | Restore reviewed semantics, not just JSON; see migration runbook |

No automatic rollback implementation is provided.
