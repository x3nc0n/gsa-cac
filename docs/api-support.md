# API support and evidence

Evidence baseline: 2026-12-07. The machine-readable source of truth is
[`catalog/operations.yaml`](../catalog/operations.yaml), also available through
`gsa-state catalog`. Each operation records method/path, Graph version,
least-privileged permissions where established, status, sources, and caveats.
`null` means **no permission is authorized by this catalog**; the note distinguishes
explicitly unsupported access from a contract that has not been established.

## Separate dimensions

1. Graph `/v1.0` versus `/beta` is an API lifecycle boundary.
2. Traffic Forwarding Profiles v2 is a forwarding model and irreversible switch.
3. Web Filtering V2 is a different security-policy model.

None implies either of the others. SDK methods, portal traffic, metadata, or a
successful GET are not proof that a write is supported.

`stable` identifies documented v1.0 operations, not permission to execute them.
`beta` identifies documented preview operations; any future writer is test-tenant
only. `manual` has no suitable unattended path. `unverified` has incomplete or
conflicting evidence. **This release implements no writer for any status.**

Microsoft's beta API disclaimer excludes supported production use. Production
beta reads require an explicit read-only preview exception outside this tool;
the flag alone is not organizational approval.

## Implemented inventory

Three catalog operations are enabled by default:

| Method and beta path | Application / delegated minimum |
|---|---|
| `GET /networkAccess/forwardingProfiles` | `NetworkAccess.Read.All` / same |
| `GET /networkAccess/forwardingPolicies` | `NetworkAccess.Read.All` / same |
| `GET /networkAccess/forwardingPolicies/{policyId}/policyRules` | `NetworkAccess.Read.All` / same |

The profile request uses the documented `policies($expand=policy)` expansion.
Top-level pagination is followed. Nested expanded pagination is **detected but
not fetched through an undocumented navigation route**; that relationship is
partial and cannot support comparison or deletion.

Profiles retain returned state, priority, traffic type, associations, platforms,
policy links, and unknown sanitized fields. The system `entra` enum is requested
with `Prefer: include-unknown-enum-members`. Microsoft, Internet, and Entra
service profiles are not adopted. Private profiles remain manual because the
importer does not guess whether an ID is a default or custom profile.

Two additional adapters require the explicit `--include-app-assignments` opt-in
and separately approved **application `Application.Read.All`**:

| Method and v1.0 path | Scope |
|---|---|
| `GET /servicePrincipals/{servicePrincipalId}` | Only profile-linked object IDs; select `id,appId,displayName,appRoleAssignmentRequired` |
| `GET /servicePrincipals/{servicePrincipalId}/appRoleAssignedTo` | Every page for those same IDs; no principal/group-member expansion |

The opt-in profile query expands
`policies($expand=policy),servicePrincipal($select=id,appId)`. Missing/invalid
references remain unknown; only canonical UUID object IDs are followed, never
app client IDs or names. Shared app references are read once. The item adapter
does not treat an object as a collection or accept item pagination.
The catalog's `inventory_opt_in: app_assignments` gates both adapters even when
calling the Graph/fixture reader directly. Without opt-in, their coverage reason
is `opt_in_not_requested`, not an empty list. Tenant-wide application and
service-principal list adapters remain disabled.

The [app assignment endpoint](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignedto?view=graph-rest-1.0)
returns users, groups and client service principals with access to that resource
app; recent changes can have replication delays. The
[item endpoint](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0)
returns the app's assignment requirement. This is **enterprise-app entitlement,
not effective GSA forwarding targeting**. No group membership, devices,
platform conditions or independent forwarding assignment contract is inferred.
The broad permission is not reduced by the collector's code-level scoping.
See the [optional collection guide](getting-started.md#optional-record-profile-linked-enterprise-app-access).

## Important capability boundaries

| Capability | Current handling |
|---|---|
| Onboarding status | Delegated read documented; app-only unsupported. Manual evidence; never infer status from another GET. |
| Onboarding | Operation exists, but permission tables list NS/NS. Never attempted. |
| Custom Private Access profiles | Preserve exposed fields; complete creation/platform/assignment/attachment contract remains unverified. |
| Quick Access / per-app Private Access | Cataloged identity operations and beta segment creation; adapters deferred. `quickaccessapp` and `nonwebapp` differ. |
| Profile-linked enterprise-app access | Optional item/app-role reads only; not tenant-wide app inventory or effective GSA targeting. |
| Connector and connector-group reads | App-only unsupported; delegated minimum is directory-write. Never grant that to a reader. |
| Private DNS | Quick Access restrictions and suffix semantics require a dedicated verified adapter; no portal workaround. |
| V1 web filtering | Separate object model. New V1 creation is restricted once any V2 policy exists. |
| V2 policy objects | Documented beta app-only list/create/update does not establish a full enforcement pipeline. |
| V2 rule reads and creation | Operation pages explicitly list both permission modes as not supported. |
| V2 policy attachment | `$ref` operation explicitly lists both permission modes as not supported. |
| Continue | Preview policy-default action; no verified concrete REST payload. Not a rule action; never valid for Baseline. |
| Baseline and GSA CA session control | Separate profile/session-control concerns; no production writer. Preserve preview fields rather than round-tripping v1.0-only objects. |
| Remote networks/device links | Permission gaps; manual topology evidence. Documentation examples can contain PSKs. |
| TLS, threat intelligence, cloud firewall | Policy-object APIs are not proof of rule/link/certificate support. Adapters deferred. |
| Signaling and packet tagging | Beta settings, separate from CA targeting and tenant-restrictions policy. |
| Forwarding options | App-only unsupported, including `skipDnsLookupState`. |
| Tenant restrictions | Stable policy API exists; default plus partner overrides are needed for effective inventory. |
| Traffic/deployment telemetry | Separate read permissions, retention, privacy, and report-specific authentication; deferred. |

The importer reports `unknown/adapter_not_implemented` for a supported read whose
adapter is absent, not `not_configured`. Missing verified field contracts are
also unknown, not proof that Microsoft has no API. `not_exposed` is reserved for
an authoritative API-exposure gap and is not inferred from a 404.

## Conflicts must stay unresolved

- [Internet Access tutorial](https://learn.microsoft.com/en-us/graph/tutorial-entra-internet-access)
  creates policy links through the profile's `policies` collection. The
  [operation page](https://learn.microsoft.com/en-us/graph/api/networkaccess-filteringpolicylink-post?view=graph-rest-beta)
  shows a different HTTP route and unsupported permission tables. Do not select
  the SDK example as the authoritative workaround.
- [Baseline tutorial](https://learn.microsoft.com/en-us/entra/global-secure-access/tutorial-internet-access-web-content-filtering)
  says Baseline always executes.
  [V2 evaluation](https://learn.microsoft.com/en-us/entra/global-secure-access/concept-web-filtering)
  and the [migration guide](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-migrate-web-content-filtering-policies)
  describe terminal V2 outcomes. Do not promise lower-priority Baseline V2 rules
  will run after a terminal higher V2 decision.
- The migration guide says V2 has no FQDN destination type; the
  [general configuration guide](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-web-content-filtering)
  discusses FQDN filtering. Version attribution is mandatory.

A test-tenant success records behavior, not resolution of a support contradiction.
No stored user credentials or undocumented portal endpoints are acceptable.

## Licensing and clouds

Check entitlement separately from configuration:

- Microsoft traffic: Entra ID P1/P2 includes Microsoft-services capabilities.
- Internet Access: P1/P2 prerequisite plus Internet Access or applicable Suite.
- Private Access: P1/P2 prerequisite plus Private Access or applicable Suite.
- System Entra traffic profile: independent of other profiles and SKU assignment.
- Conditional Access and individual advanced features: their applicable licenses.

Sources: [traffic profiles](https://learn.microsoft.com/en-us/entra/global-secure-access/concept-traffic-forwarding),
[Microsoft traffic prerequisites](https://learn.microsoft.com/en-us/entra/global-secure-access/tutorial-microsoft-traffic-introduction).

[Current limitations](https://learn.microsoft.com/en-us/entra/global-secure-access/reference-current-known-limitations)
document GCC availability but not GCC High, DoD, or other sovereign environments.
Service availability is not operation-level Graph availability.
[China guidance](https://learn.microsoft.com/en-us/entra/global-secure-access/reference-china-user-support)
distinguishes users in China from tenants hosted in China's cloud.
The implemented live transport allows only `graph.microsoft.com` and the
commercial Entra authority; other clouds must not use it.

## Adding an adapter or future write

Record operation-level REST evidence, permission mode, supported cloud, license,
resource subtype, writable fields, pagination, conditional-write behavior, and
rollback limitations. Add failure fixtures before enabling inventory. A future
write additionally requires independent approval, test-tenant evidence, a
documented inverse/recovery operation, and production v1.0 support. No generic
CRUD inference and no beta production override.
