# Phased implementation backlog

This repository implements the first inventory slice plus offline drift
foundations. It does not claim all four phases are complete.

| Phase | Files / deliverable | Acceptance criteria | Remaining blockers |
|---|---|---|---|
| Read-only inventory MVP | `catalog/`, `schemas/`, `src/gsa_state/{graph,inventory,storage,auth,cli}.py`, fixtures, offline CI and opt-in inventory workflow | GET-only forwarding profile/policy/rule discovery; pagination, throttling, explicit relationship gaps, encrypted sanitized observations, unadopted candidate | Production beta-read exception; operator-configured trusted identity and environment; complete per-capability adapters and read evidence |
| Drift reporting | `planner.py`, desired/binding models, schema validation and manual-only plan implemented; future trusted planner workflow | No absence inference from incomplete coverage; references/order/ownership preserved; manual gaps visible | Trusted pinned planner workflow; commit/provenance binding; snapshot freshness and consistency re-reads; manual-evidence expiry; encrypted desired topology integration |
| Test-tenant apply | Future `apply.py`, `verify.py`, `apply-test.yml`, per-operation recovery tests | Explicit verified beta app-only allowlist; idempotency; dependency stages; stale-plan rejection; partial-failure stopping and recovery rehearsal | Test tenant/licenses; separate write identity; unresolved V2 rule/link/Continue contracts; real pilot verification |
| Narrow production apply | Future `apply-production.yml`, stable-only capability allowlist, protected-environment runbooks | Only supported v1.0 operations; reviewed commit/plan approval; tenant lock; precondition re-read; staged verification | Permission blast-radius acceptance, independent recovery, sufficiently complete read coverage, stable GSA-specific write availability |

Initial future production candidate: explicitly approved group entitlement changes
on allowlisted existing Private Access enterprise apps through stable app-role
assignment APIs. Exclude arbitrary service principals, API permission grants and
tenant-wide access. Workflow allowlists cannot remove the underlying permission's
tenant-wide capability; if that risk is unacceptable, remain report-only.

## Deliberately excluded from this initial implementation

No automatically configured credentialed workflow, tenant identity provisioning,
tenant writes, adoption/auto-commit, deletion execution, profile migration,
web-filtering migration, full connector/remote-network inventory, publishing/DNS
management, V1/V2 rule/link authoring, CA mutation, TLS/threat/firewall changes or
telemetry collection. API catalog entries and semantic resource kinds for future
work do not imply those adapters exist.
