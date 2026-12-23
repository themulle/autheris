# F-AUDIT-02: Cryptographic Audit Retention Purge & Checkpoint Anchors

## 1. Executive Summary & Problem Statement

The Autheris governance database maintains an append-only audit trail in `AUDIT_LOG_ENTRIES` secured by database-level triggers and continuous cryptographic HMAC-SHA256 hash chains ([F-AUDIT-01](f-audit-01-hardened-cryptographic-audit.md)). Every data read, administrative mutation, consent request, and security denial writes an immutable audit record linking to the hash of the preceding entry.

While enterprise compliance regulations (such as GDPR Art. 5(1)(e) Storage Limitation) require purging historical audit records beyond configured retention horizons (e.g., 90 or 400 days), naively deleting expired rows introduces three critical failure modes:
1. **Cryptographic Verification Breakdown:** Traditional verification algorithms walk the hash chain sequentially from the genesis sequence (position 1). Deleting historical prefix records `[1..K]` causes chain verification to fail with a missing sequence error, triggering a system-wide audit violation latch that denies all subsequent data queries (`AuditChainViolationPolicy.DenyDataAccess`).
2. **Trigger-Level Abort:** Database-level append-only triggers in PostgreSQL (`autheris_audit_append_only`, error code `42501`) and SQL Server (`trg_audit_append_only`, error code `50042`) unconditionally block all `DELETE` and `TRUNCATE` commands.
3. **Transaction Log Saturation & Lock Contention:** Deleting millions of historical records in a single monolithic transaction causes table lock escalation, blocking concurrent incoming audit writes and exhausting database transaction logs.

`F-AUDIT-02` resolves these challenges through a bounded, cryptographic retention purge architecture:
- **Cryptographic Purge Checkpoint Anchors:** Prior to purging rows `[1..K]`, the system computes and signs a purge checkpoint anchor (`AuditPurgeCheckpoint`) capturing the first surviving sequence ($K+1$), the previous hash of row $K+1$, the purged record count, and the purge horizon timestamp. The checkpoint is stored in `AUDIT_PURGE_CHECKPOINTS` and mirrored to external storage via [`IAuditChainAnchorStore`](../../src/Autheris.Application/Audit/IAuditChainAnchorStore.cs).
- **Continuous Chain Verification Across Horizons:** The hash chain verifier ([`VerifyAuditHashChainAsync`](../../src/Autheris.Infrastructure/Persistence/GovernanceRepository.Audit.cs)) loads the active purge checkpoint anchor and validates the surviving sequence forward to the current tail anchor, mathematically preserving non-repudiation and tamper-evidence without retaining raw historical rows.
- **Definer-Rights Purge Routine:** The worker deletes through the routine `autheris_audit_purge_batch` of the base schema (PostgreSQL `SECURITY DEFINER` function, SQL Server procedure `WITH EXECUTE AS OWNER`). The runtime login needs `EXECUTE` on it and no `DELETE` on the audit table. The routine deletes only rows below the latest purge checkpoint, which must match the live chain; the append-only trigger enforces the same bound and additionally requires the owner context, so a session that sets the purge flag itself cannot delete anything.
- **Bounded Batch Processing:** Purges records in bounded transactions ($\le 5,000$ rows) with configurable inter-batch delays, eliminating lock escalation and preventing transaction log saturation.
- **Self-Audit Logging:** Emits a Tier A fail-closed audit event (`AUDIT_RETENTION_PURGE`) recording purge metrics under the Zero-Payload Rule (strictly zero actor SIDs or payload data).

---

## 2. Architecture & Component Wiring

```mermaid
flowchart TD
    subgraph PurgeWorkerSubsystem ["Background Purge Subsystem"]
        Worker["AuditRetentionPurgeWorker<br/>(BackgroundService / Distributed Lease)"]
        Validator["AuditRetentionOptionsValidator<br/>(Startup Retention Floor Verification)"]
    end

    subgraph CryptographicEngine ["Cryptographic Anchoring Engine"]
        Engine["AuditChainEngine<br/>(HMAC-SHA256 Anchor Generation)"]
        AnchorStore["IAuditChainAnchorStore<br/>(External KMS / Disk / WORM Storage)"]
        Verifier["AuditChainVerifier<br/>(Checkpoint-Aware Hash Verifier)"]
    end

    subgraph DatabaseTier ["Governance Database"]
        LogEntries["AUDIT_LOG_ENTRIES<br/>(Append-Only Audit Trail)"]
        Triggers["Append-Only DB Triggers<br/>(PostgreSQL / SQL Server)"]
        CheckpointsTable["AUDIT_PURGE_CHECKPOINTS<br/>(Immutable Purge Horizons)"]
    end

    Validator -->|Validate On Startup| Worker
    Worker -->|1. Acquire Distributed Lease| Worker
    Worker -->|2. Compute Horizon & Target K| Engine
    Engine -->|3. Create Purge Checkpoint| CheckpointsTable
    Engine -->|4. Mirror Anchor| AnchorStore
    Worker -->|5. Set Session Context & Batch DELETE| Triggers
    Triggers -->|Allow Authorized Purge| LogEntries
    Worker -->|6. Emit AUDIT_RETENTION_PURGE| LogEntries

    Verifier -->|Load Active Checkpoint| CheckpointsTable
    Verifier -->|Verify Surviving Chain| LogEntries
```

### 2.1 Component Responsibilities

| Component | Responsibility |
|---|---|
| [`AuditRetentionPurgeWorker`](../../src/Autheris.Application/Audit/AuditRetentionPurgeWorker.cs) | Hosted background service executing periodic purge sweeps under distributed cluster leasing; coordinates checkpoint creation and batch deletions. |
| [`AuditRetentionOptionsValidator`](../../src/Autheris.Application/Audit/AuditRetentionOptionsValidator.cs) | Enforces fail-closed configuration validation at startup: requires retention $\ge 7$ days in production and validates categorical retention floors. |
| [`AuditChainEngine`](../../src/Autheris.Domain/Audit/AuditChainEngine.cs) | Manages cryptographic hashing and anchor construction for audit chains and purge checkpoints. |
| [`IAuditChainAnchorStore`](../../src/Autheris.Application/Audit/IAuditChainAnchorStore.cs) | Abstraction for persisting purge checkpoints and tail anchors to disk, memory, or cloud KMS storage. |
| [`AuditPurgeCheckpoint`](../../src/Autheris.Domain/Audit/AuditPurgeCheckpoint.cs) | Immutable domain record containing `FirstSurvivingSequence`, `SurvivingPrevHash`, `PurgedCount`, `PurgedThroughUtc`, and cryptographic signature. |
| Schema Triggers (`autheris_audit_append_only`, `trg_audit_append_only`) | Database-level triggers enforcing append-only immutability. `UPDATE` and `TRUNCATE` are always rejected; a `DELETE` passes only inside the purge routine (purge flag set, owner context) and only for rows below the latest purge checkpoint. |
| Purge routine (`autheris_audit_purge_batch`) | Definer-rights routine that deletes one bounded batch of the purgeable prefix; fails closed without a checkpoint, when the checkpoint does not match the chain, or (PostgreSQL) when a temporary relation shadows an audit table. |
| Ledger triggers (`autheris_ledger_append_only`, `trg_grant_records_append_only`, `trg_audit_purge_checkpoints_append_only`, `trg_consent_events_no_update`) | `GRANT_RECORDS` and `AUDIT_PURGE_CHECKPOINTS` reject `UPDATE`/`DELETE`; `CONSENT_EVENTS` rejects `UPDATE`. The migration runner verifies these triggers and the definer rights of the purge routine (fail closed). |

---

## 3. Technical Deep-Dive

### 3.1 Checkpoint Anchor Protocol

Before deleting any historical audit records up to sequence $K$:
1. **Target Identification:** The worker queries for candidate records older than the retention cutoff ($T_{\text{cutoff}} = \text{UtcNow} - \text{RetentionDays}$).
2. **Surviving Boundary Resolution:** The worker identifies the first surviving entry at sequence $K+1$ and extracts its `prev_hash` (which cryptographically seals record $K$).
3. **Anchor Computation:** An `AuditPurgeCheckpoint` record is constructed:
   $$\text{AnchorHash} = \text{HMAC-SHA256}_{K_{\text{audit}}}(\text{FirstSurvivingSequence} \parallel \text{SurvivingPrevHash} \parallel \text{PurgedCount} \parallel \text{PurgedThroughUtc})$$
4. **Atomic Checkpoint Insertion:** The checkpoint is inserted into `AUDIT_PURGE_CHECKPOINTS` and mirrored to external anchor storage via `IAuditChainAnchorStore`.
5. **Chain Verification Transition:** Any subsequent verification sweep checks `AUDIT_PURGE_CHECKPOINTS` first. If an active checkpoint exists, verification begins at `FirstSurvivingSequence` using `SurvivingPrevHash` as the expected initial hash, successfully verifying the remaining records without requiring deleted entries.

### 3.2 Definer-Rights Purge Routine

Direct execution of `DELETE FROM AUDIT_LOG_ENTRIES` is rejected (the runtime login holds no `DELETE` right; the trigger rejects it for every other login). The worker calls the routine once per batch:
- **PostgreSQL:** `SELECT autheris_audit_purge_batch(@maxSeq, @batchSize)` (`SECURITY DEFINER`, `search_path` pinned at creation).
- **SQL Server:** `EXEC dbo.autheris_audit_purge_batch @maxSeq, @batchSize` (`WITH EXECUTE AS OWNER`; returns the count as a one-row result).

The routine reads the latest checkpoint (`MAX(first_surviving_seq)`), requires the row at `first_surviving_seq` to exist with `prev_hash = surviving_prev_hash`, clamps `@maxSeq` to `first_surviving_seq - 1`, sets the purge flag only for its own delete and clears it again. The triggers allow a delete only when the flag is set, the statement runs in the owner context (`current_user` owns the table / `USER_NAME() = 'dbo'`) and every deleted row lies below the latest checkpoint. Grants: `deploy/sql/governance-app-role.postgresql.sql` and `.sqlserver.sql` grant `EXECUTE` on the routine to the runtime role.

### 3.3 Bounded Batching & Resource Protection

To avoid lock escalation and write-ahead log saturation:
- Bounded batch size: Purges at most `BatchSize` rows (default: 5,000) per transaction.
- Inter-batch delay: Waits `InterBatchDelay` (default: 50 ms) between batches to allow concurrent incoming audit writes to proceed without contention.
- Transaction lock timeout: Enforces `LockTimeout` (default: 30 minutes) to prevent blocking if external queries hold locks.

---

## 4. Configuration & Options

Configure audit retention under `Gateway:Audit:Retention` in `appsettings.json`:

```json
{
  "Gateway": {
    "Audit": {
      "Retention": {
        "Enabled": true,
        "RetentionDays": 3650,
        "SecurityDays": 3650,
        "DataAccessDays": 400,
        "AggregatedDays": 90,
        "OperationsDays": 30,
        "BatchSize": 5000,
        "PurgeInterval": "1.00:00:00",
        "LockTimeout": "00:30:00",
        "InterBatchDelay": "00:00:00.050"
      }
    }
  }
}
```

### Configuration Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `Enabled` | `bool` | `true` | Enables or disables the background purge worker. |
| `RetentionDays` | `int` | `3650` | General audit record retention horizon in days. |
| `SecurityDays` | `int` | `3650` | Retention horizon for security-critical audit events. |
| `DataAccessDays` | `int` | `400` | Retention horizon for table queries and data access events. |
| `AggregatedDays` | `int` | `90` | Retention horizon for aggregated audit events. |
| `OperationsDays` | `int` | `30` | Retention horizon for operational and health events. |
| `BatchSize` | `int` | `5000` | Maximum rows deleted per single transaction. |
| `PurgeInterval` | `TimeSpan` | `1.00:00:00` | Frequency of background purge execution. |
| `LockTimeout` | `TimeSpan` | `00:30:00` | Lock timeout of a purge transaction. |
| `InterBatchDelay` | `TimeSpan` | `00:00:00.050` | Throttle delay between consecutive purge batches. |

---

## 5. Usage & Verification

### 5.1 Verification Query

Administrators can inspect active purge checkpoints in the governance database:

```sql
SELECT 
    checkpoint_id,
    first_surviving_sequence,
    surviving_prev_hash,
    purged_count,
    purged_through_utc,
    created_at
FROM AUDIT_PURGE_CHECKPOINTS
ORDER BY first_surviving_sequence DESC;
```

### 5.2 Purge Self-Audit Entry

Upon completing a purge run, the worker records an audit event:
```json
{
  "event_type": "AUDIT_RETENTION_PURGE",
  "action": "PURGE",
  "result": "SUCCESS",
  "metadata": {
    "purged_count": 15420,
    "first_surviving_sequence": 15421,
    "purged_through_utc": "2026-07-21T00:00:00Z",
    "duration_ms": 3420
  }
}
```

---

## 6. Security, Zero-Trust & Fail-Closed Behavior

1. **Mandatory Production Retention Floors:** Outside of the `Development` environment, configuring `RetentionDays < 7` causes immediate application startup failure via `AuditRetentionOptionsValidator` (`SEC-AUD161-01`), preventing accidental or malicious elimination of audit trails.
2. **Immutable Trigger Protection:** The append-only trigger remains active at all times. A compromised runtime login cannot delete audit rows directly (no `DELETE` right; `42501` / `229`), the purge flag set by a session itself grants nothing (`42501` / `50042`), and the purge routine never deletes at or above the latest checkpoint, so the surviving row and every newer row are protected. A forged checkpoint inserted with the runtime login is still detected by the signature check of the chain verification.
3. **Cryptographic Chain Invariance:** Chain verification failure triggers a system-wide read latch (`AuditChainViolationPolicy.DenyDataAccess`). Purge checkpoint anchors guarantee that valid purges preserve verification continuity, while unauthorized row deletions are immediately detected and blocked.
4. **Distributed Lease Fencing:** Multi-node cluster deployments coordinate purge sweeps through distributed leases, preventing competing workers from creating interleaving checkpoint records.
5. **Zero-Payload Rule:** Purge self-audit records record execution metadata only, with zero personal actor information or sensitive business payloads.
