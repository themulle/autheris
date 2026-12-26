# F-AUDIT-01: Hardened Cryptographic Audit & Asymmetrically Signed Anchors (AU-01..AU-19)

## Executive Summary

Autheris writes its audit log to an append-only table and links the entries in an HMAC-SHA256 hash chain. Anchors of the chain, signed when a signer is configured, are stored outside the database, so a changed, removed or cut-off entry is found by the chain verification.

These are technical controls. Autheris is not certified or assessed against a law or a standard; whether a deployment meets one (for example a retention rule for records) depends on the storage of the database and the anchors, the retention settings and the processes of the operator.

The audit subsystem decouples in-memory high-throughput hash chaining from periodic, asymmetrically signed chain anchors. It enforces strict **fail-closed startup guarantees** in production, **transactional audit enrollment** to prevent phantom records upon database rollbacks, and **redaction of literal values**, so that personal data in statements is not written to the append-only log.

---

## Key Capabilities & Architectural Invariants

### 1. Dual-Tier Cryptographic Architecture (AU-02)
- **Tier A (In-Process High Throughput):** Every query execution, authorization check, and consent decision is chained in-memory using HMAC-SHA256 (`PrevHash -> EntryHash`). Keys are derived via HKDF key separation from root secrets.
- **Tier B (Asymmetrically Signed WORM Anchoring):** Block anchors are periodically written to the anchor file, optional mirrors and an optional WORM directory, and signed with an ECDSA or RSA key (`Audit:ChainAnchorSignerKeyVaultRef`). When the value is a versioned Azure Key Vault or Managed HSM key identifier (`https://<vault>.vault.azure.net/keys/<name>/<version>`), the built-in signer (`AsymmetricAuditAnchorSigner` over `AzureKeyVaultAsymmetricSigner`) sends only the SHA-256 digest to the Key Vault `sign` operation and the private key never enters the gateway. Any other value is a PEM/PKCS#8 private key that the signer loads into the gateway process from an environment variable, configuration or a mounted secret file (see *Secret references* below). A custom `IAuditAnchorSigner` registered in DI takes precedence over the built-in signer. The asymmetric signature is made outside the audit write path and coalesced: writes store the HMAC anchor together with the newest signed anchor, and the latest anchor is signed at most every 2 seconds (earlier after 1000 unsigned sequences); a failing signer is reported by the health component `AuditAnchorSignature` and retried without failing writes.
- **Threat model:** the chain and the signed anchors detect tampering by an attacker who can write only to the governance database. An attacker who controls the gateway host or its environment holds both the HMAC chain key and (with the built-in signer) the anchor signing key, and can rewrite and re-sign the history. Only a remote signer whose key stays outside the gateway closes that gap.

### 2. Production Fail-Closed Default (AU-01 & AU-03)
- Outside Development/Test the gateway strictly refuses to start if no persistent audit anchor store (`Audit:ChainAnchorPath` or `Audit:ChainAnchorWormDirectory`) is configured. The anchor signer (`Audit:ChainAnchorSignerKeyVaultRef` or a custom `IAuditAnchorSigner`) is an add-on that signs the anchors of that store; it never counts as a store, because an anchor held only in process memory is lost on restart and could no longer reveal a truncated chain tail.
- Ephemeral fallback keys and in-memory audit chains are explicitly prohibited outside development and test environments.

### 3. Transaction-Enrolled Audit Coupling (AU-04)
- Audit log entries generated during database mutations (such as consent granting or access profile updates) participate directly in the underlying database transaction (`DbTransaction`).
- If the outer transaction commits (`OnTransactionCommitted`), the audit sequence numbers and entry hashes are permanently finalized.
- If the transaction is rolled back (`OnTransactionRolledBack`), the in-memory sequence numbers and chain hashes automatically revert to the committed state. This completely eliminates phantom audit records.

### 4. Redaction of Literal Values (AU-06 & AU-07)
- Raw SQL queries sent through WebSQL or Declarative SQL endpoints are canonicalized via [`AuditCanonicalizer`](../../src/Autheris.Domain/Audit/AuditCanonicalizer.cs).
- Literal values (strings, numbers, timestamps) are scrubbed and parameterized (`@p_redacted`), so personal data in a statement does not enter the append-only log while its structure stays verifiable.

### 5. Resilient Dead-Letter Channel & Backpressure (AU-05)
- The audit ingestion pipeline uses bounded channel buffering with `BoundedChannelFullMode.Wait`.
- In case of storage latency or transient network partitions, audit entries apply backpressure to callers rather than silently dropping security events.
- Failed deliveries are routed to an isolated Dead-Letter Queue (DLQ) with alert probes.

### 6. Latched Chain Violation Policy (SR-L-08)
- A detected audit hash chain violation is latched in its own field for the process lifetime. A successful write after a transient failure never clears it; recovery is a restart after forensic review (there is deliberately no reset endpoint).
- `Gateway:Audit:OnChainViolation` selects the reaction. Default: `DenyDataAccess` outside Development/Test, `AlertOnly` in Development/Test.
  - `DenyDataAccess`: query (Tier-B) audit events are refused with an `AuditUnavailableException`, so the data request fails closed. Security and admin (Tier-A) events are still written, carry `chainViolation=true` in their details, and one `AUDIT_PIPELINE_FAULT` event is written per latch.
  - `DenyAll`: every audit event is refused.
  - `AlertOnly`: the violation is logged and reported as an unhealthy `AuditChain` health component; it fails readiness only when `FailReadinessOnChainViolation` is set (default `false`, because the audit store is shared by all replicas).

### 7. Anchor Monotonicity (SR-L-07)
- Anchor stores never move backwards: the file store (read-compare-write under an in-process lock and an exclusive sibling `<anchor>.lock` file for replicas sharing a path), the in-memory store and all three repositories ignore an anchor with a lower sequence than the stored one. The WORM directory store is append-only and always loads the highest sequence.

### 8. Unsequenced Rows
- Every audit row is written with a sequence number; there is no legacy HMAC key and no migration path for rows without one.
- Chain verification rejects audit rows without a sequence number.

### 9. Unified Audit Contract (`IAuditWriter`)
- Endpoints and services write audit records through `Autheris.Application.Audit.IAuditWriter` instead of resolving `IAuditLogRepository` ad hoc.
  - `RecordRequiredAsync` throws `AuditUnavailableException` when the record cannot be written ("no audit, no data"); the API maps it to `503` with `Retry-After`. Used for ALLOW records and administrative changes.
  - `RecordBestEffortAsync` logs and counts (`autheris_audit_write_failed_total{tier}`) but never throws. Used where a failing sink must not change the outcome (for example denial records on a request path that already fails).
  - `RecordAsync` dispatches through `AuditPolicyTable`, which assigns an explicit `AuditFailurePolicy` (`FailClosed` or `BestEffort`) to every `AuditEventTypes` entry; unknown types are `FailClosed`.
- Api endpoints, `AccessAuditMiddleware` and `GovernedSqlExecutor` write only through `IAuditWriter`; an architecture rule rejects direct `IAuditLogRepository` writes in the Api layer.
- Required records written after a committed change (token revocation) use a non-cancelable token, so a client disconnect cannot drop the record. `RecordAsync`/`RecordRequiredAsync` rethrow `OperationCanceledException` only when the caller's own token was cancelled.
- `WEBSQL_DML_FAILED` (a DML statement that failed during execution; `WEBSQL_DML_REJECTED` is used for rejections) is `FailClosed`.

- When the audit store is unavailable, `POST /api/v1/admin/tokens/revoke` answers `503` with `Retry-After: 5` (`AuditUnavailableException`); the change itself may already be committed, so clients retry idempotently.
- A denial never depends on the audit outcome: `AccessAuditMiddleware` writes `DENY` records best-effort and every other decision as a required record (an unavailable store fails the request closed). A denial is never turned into an allow by an audit failure.
- A request of an anonymous caller that ends with a client error (4xx) is a `DENY`, never an `ALLOW`, and is not a required record. `AuthFailureAggregator` writes the first one per route, status and minute and a summary with the count and the number of different client addresses (`distinctSources`, at most 100; `moreSources` is true when there were more). A refused tenant selector is a `DENY` for known callers too (reason `TENANT_SELECTOR_REJECTED`), counted per caller, route and minute. A document that an authentication handler serves without an endpoint (OAuth resource metadata) is counted, not audited.

### 10. Batched Group Commit of Required Audit Writes
- `IAuditWriter.RecordRequiredAsync` hands entries to the singleton `AuditGroupCommitSink`. Concurrent required writes are coalesced into batches: **one transaction, one chain-tail read and one anchor per batch** instead of one round trip and one global lock per row.
- The ambient caller context is resolved on the request thread before the entry enters the sink (the drain loop has no request context).
- Chain hashes are computed in memory from the single tail read; the rows are then written with multi-row `INSERT` statements (`AuditBatchInsertSql`, 13 parameters per row, well below the SQL Server limit of 2,100). The statement shape never influences the chain.
- **Acknowledgement:** every caller awaits the durable commit of its own batch. A batch that contains a Tier-A event (security-critical mutation, administrative action or denial; everything except allowed query reads) is acknowledged only **after its anchor is written**. When the anchor cannot be persisted, the rows stay committed (the next batch anchors the tail) but the callers receive `AuditUnavailableException` (fail closed, `503`). Tier-B-only batches never fail on a late anchor.
- A persistence failure faults every caller of the batch. Chain-violation admission (section 6) is applied per entry inside the batch.
- Sink limits (built-in defaults, `AuditGroupCommitOptions`):

  | Setting | Default | Meaning |
  | :--- | :--- | :--- |
  | `MaxBatchSize` | `64` | Maximum entries per transaction. |
  | `MaxBatchDelayMs` | `5` | Maximum wait for more entries after the first one of a batch arrived. |
  | `ChannelCapacity` | `4096` | Pending entries before callers are back-pressured (`BoundedChannelFullMode.Wait`). |

- Best-effort writes (`RecordBestEffortAsync`) and the Tier-B query audit channel are unchanged.

---

### 11. Anchor Acknowledgement on the In-Transaction Path and Manifest Audit

- The in-transaction audit path (consent grant, revoke, renewal, `ReplaceConsentsAsync`) is tied to the anchor like the batch path: after the commit, `OnTransactionCommitted` raises `AuditUnavailableException` when the anchor cannot be written. The rows stay committed and the chain stays linear; the caller is not acknowledged. The batch path additionally refuses to acknowledge a Tier-A batch when a chain violation is latched while it is being written (a violation latched before admission follows the configured `OnChainViolation` policy).
- `ReplaceConsentsAsync(revoke, create, actor, reason, auditEntries)` writes the caller's audit entries (the manifest `GITOPS_CONSENT_APPLY` / `APPLIED` entries) in the same transaction, so a committed manifest always has its record and a later failure of the epoch invalidation cannot lose it.
- Rollbacks use `CancellationToken.None`, so `OnTransactionRolledBack` always restores the in-memory chain state.
- `AuditGroupCommitSink`: when a batch fails with anything other than `AuditUnavailableException`, its entries are retried one by one so a single bad entry fails only its own caller; if the drain loop dies, pending and later callers fail immediately with `AuditUnavailableException`.

## Paged Audit Listing (`GET /api/v1/governance/audit`)

Keyset-paged, newest-first listing of audit rows by chain sequence.

| Query parameter | Description |
| :--- | :--- |
| `cursor`, `limit` | Opaque continuation token from `nextCursor` (bound to the caller and every filter); page size `1..200` (default 50; any other value is `400 INVALID_QUERY`). A malformed cursor is `400 INVALID_CURSOR`. The retired names `pageSize` and `since` are refused with `400`. |
| `targetTable` | Restrict to one table. |
| `actor` | Restrict to one actor SID. |
| `updatedAfter` | Only rows at or after this RFC 3339 timestamp with offset (for example `2025-06-15T08:30:00Z`). |
| `view` | `decisions`, `self-grants` or `decisions-by-service-principals`; any other value is `400`. |
| `scope` | `platform` reads the platform bucket; `GatewayAdmin` only. |

**Authorization:** `GovernanceAdmin`, `GatewayAdmin` and `SecurityAuditor` read the audit of the governance domain. A member of the owner group of a governance domain or a data product reads only the audit of the objects in the containers it owns (optionally narrowed with `targetTable`); a larger ownership is truncated deterministically and reported as `scopeTruncated: true`. Any other caller receives `403`, also before a paging or filter error is reported. Every read writes a summarized `AUDIT_READ` event.

Items carry `sequence`, `occurredAt`, `eventType`, `decision`, `actorSid`, `actorKind`, `targetTable`, `targetColumn` and `traceId`; the response carries `items`, `nextCursor` (null on the last page) and `scopeTruncated`. The grant list `GET /api/v1/grants` uses the same paging model ([F-GOV-11, section 7](f-gov-11-declarative-access-profiles.md#7-grant-listing-get-apiv1grants)).

**Table-level entries of SQL reads.** A governed single-source SQL read writes its `WEBSQL_QUERY` statement entry (target: the data source, details: anonymized statement, digest, `tableEntries: true`) and, through the same audit path, one `TABLE_QUERY` entry per accessed table (target: the table; details: statement digest, channel, data source and the grants behind the decision, no statement text). Filters by table (`targetTable`, the table access report, impact analysis) therefore find these reads. Channels that write their own table entry (OData, GraphQL, aggregations) do not get a second one; cross-source statements write one source-read entry per table.

---

## Configuration Example

```json
{
  "Gateway": {
    "Audit": {
      "Enabled": true,
      "ChainAnchorPath": "/var/data/autheris/audit_anchors.dat",
      "ChainAnchorWormDirectory": "/mnt/worm/audit_anchors",
      "ChainAnchorSignerKeyVaultRef": "file:/run/secrets/audit-anchor-signer.pem",
      "FlushIntervalSeconds": 10,
      "MaxBatchSize": 500,
      "SanitizeLiterals": true,
      "OnChainViolation": "DenyDataAccess"
    },
    "GovernanceDb": {
      "Provider": "sqlserver",
      "ConnectionString": "Server=tcp:sql.corp.local;Database=Governance;Integrated Security=SSPI;TrustServerCertificate=True;",
      "AuditHmacKeyVaultRef": "audit-hmac-key"
    }
  }
}
```

### Secret references (`*KeyVaultRef`)

Despite their names, the `*KeyVaultRef` options (`Audit:ChainAnchorSignerKeyVaultRef`, `Audit:ChainAnchorVerifyKeyVaultRef`, `GovernanceDb:AuditHmacKeyVaultRef`, `DataMasking:HmacSecretKeyVaultRef` and the others) hold **secret names, not vault calls**. The built-in provider (`DefaultEnvironmentSecretProvider`) resolves them as follows:

- `file:/run/secrets/<name>` reads the mounted secret file (only below `/run/secrets`; symlinks must stay inside it).
- Any other value is looked up as a configuration key and as an environment variable, also in the upper-case form with `:` replaced by `__` and `-` by `_` (for example `audit-hmac-key` -> `AUDIT_HMAC_KEY`).
- For an `https://<vault>.vault.azure.net/secrets/<name>` value only `<name>` is derived and looked up the same way; the vault is not contacted.
- Exception: `Audit:ChainAnchorSignerKeyVaultRef` and `Gateway:Governance:GrantRecords:SigningKeyVaultRef` also accept a versioned Key Vault **key** identifier (`https://<vault>.vault.azure.net/keys/<name>/<version>`). Those two signers then call Azure Key Vault (`DefaultAzureCredential`) and hold no private key; all other references, including the audit HMAC key, stay secret names.

Outside Development an unresolvable reference fails startup.

## Unrouted request handling

Requests that match no endpoint and are answered by the router with a non-authentication 4xx status (typically 404, 405 or 400) are scanner noise and are never written to the audit chain, because the target of such a request is chosen by the client. Instead the counter `autheris_unrouted_requests_total` (tags `status_code` and `channel`, no path tag) is incremented and one in 100 occurrences is logged at Information level with a truncated path.

The following behaviour is unchanged:

- 401 and 429 responses are aggregated through `IAuthFailureAggregator` and not persisted individually.
- 403 responses on routed endpoints are persisted as DENY rows.
- Any exception and any 5xx response is still audited as an error.
- Routed endpoints that answer 404 are still audited.

The `TargetTable` of every persisted middleware audit row is capped at 256 characters.
