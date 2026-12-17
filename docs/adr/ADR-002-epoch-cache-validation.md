# ADR-002: Multi-Tier Caching with Deterministic Epoch Invalidation

## Status
Accepted

## Context
Caching is essential for low-latency consent resolution. A revoked access right must nevertheless take effect cluster-wide within about one second. A TTL-only cache is too slow to converge; pure pub/sub is unreliable under network partitions (fire and forget).

## Decision
We use **epoch-based cache validation**:
1. Every table has a running `POLICY_EPOCHS.epoch` version number in the governance database.
2. Every change or revocation increments the epoch atomically in the same transaction.
3. Decisions are stored in L1 (`IMemoryCache`) and L2 (distributed cache) together with the epoch they were computed under.
4. On lookup the current epoch is compared with the stored one. A mismatch discards the cached entry immediately.
5. Redis pub/sub (`consent:invalidations`) is only an accelerator for proactive L1 eviction. On reconnect the L1 cache is flushed completely.
6. Fail-closed: if epoch validation is unavailable, access to highly sensitive tables is denied.
7. With Redis, lookups compare against the Redis epoch (a per-table counter bumped by the writer after its commit), not against the database row on every request. The database epoch stays the source of truth: every replica reads the policy epochs committed since its previous read (`PolicyEpochDatabaseReconciler`, every `Caching:EpochValidation:DatabaseReconcileSeconds`, default 10 s; each read overlaps the previous one by 5 minutes, and the first read after a start looks back one day). A table whose database epoch this replica has not applied yet is invalidated locally, and the first replica to see that database epoch also bumps the Redis epoch (a per-table marker `epoch-db:<table>` in Redis makes that happen once cluster-wide). A revocation whose post-commit Redis bump was lost, for example because the writer stopped right after its commit, is therefore applied by every surviving replica within one interval plus the read time; the bound does not depend on the writer.
8. Access profiles are cached per replica and keyed by the Redis governance epoch. Access profile writes also bump the governance epoch (`GOVERNANCE_EPOCHS`, one row for the governance domain) inside their transaction; when the same database read finds that the governance epoch moved, it drops every cached access profile, with the same bound.
9. While database reconciliation is enabled, a replica whose last successful read is older than three intervals confirms no cached decision (every lookup is re-evaluated) and drops its cached access profiles after every failed read, until a read succeeds again. Without Redis there is a single node, whose local epoch is authoritative.

## Consequences
### Positive
- Correctness and fast revocation do not depend on lossy pub/sub.
- High hit rate for regular reads.

### Negative
- An additional epoch check on every L1 hit.

> **Addendum 2026-12-17 (#1863):** decisions 1 to 9 describe the implemented behaviour. The database epoch is the source of truth and Redis is the accelerator that every replica compares against on lookup; the database reconciliation of decision 7 (`PolicyEpochDatabaseReconciler`) bounds the time a lost post-commit Redis bump can survive, and decision 9 makes a replica stop confirming cached decisions when that reconciliation is stale. Decision 6 means: a replica that cannot validate an epoch re-evaluates the decision against the governance store, and a request whose decision cannot be made fails closed (`503 GOVERNANCE_STORE_UNAVAILABLE`, see arc42 §11); there is no path that serves a cached decision without validation.
