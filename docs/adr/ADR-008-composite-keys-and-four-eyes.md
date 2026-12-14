# ADR-008: Parameter Budgeting and Four-Eyes Approval Lifecycle

## Status
Accepted

## Context
1. **Parameter budget exhaustion:** database engines have strict limits on the number of bind parameters. When pre-checks (tenant filter, row predicates, owner checks) already consume parameters, the capacity left for ID lists shrinks drastically. Composite keys (several columns per entity) multiply the parameters needed per key.
2. **Four-eyes principle and audit chain integrity:** highly sensitive tables (`Sensitivity = HIGH` or `RequiresFourEyes = true`) require two independent approvers (separation of duties). The audit hash chain must also continue seamlessly after a process or server restart.

## Decision
1. **Dialect-aware parameter budgeting:** the effective parameter capacity per dialect is provided by `IParameterBudgetProvider`. A statement over the limit is rejected with a typed error and is never split silently.
2. **Strict four-eyes principle:**
   - For tables with `RequiresFourEyes = true`, the first approval moves the request to `PENDING_SECOND_APPROVAL`.
   - The second approver must be neither the requester nor the first approver.
   - Only after a successful second approval is the status set to `APPROVED` and an active `Consent` created.
3. **Resilient audit hash chain:** on startup the repository reads the last `entry_hash` from `AUDIT_LOG_ENTRIES`, so the chain continues tamper-evidently across restarts (see ADR-005).

## Consequences
### Positive
- Parameter limits are respected on all supported database dialects.
- Separation of duties is enforced and the audit history stays gap-free.

> **Addendum 2026-12-13 (#1851):** Autheris has a single governance domain; the tenant filter pre-check mentioned above no longer exists.
