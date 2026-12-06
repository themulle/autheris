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

## Consequences
### Positive
- Correctness and fast revocation do not depend on lossy pub/sub.
- High hit rate for regular reads.

### Negative
- An additional epoch check on every L1 hit.
