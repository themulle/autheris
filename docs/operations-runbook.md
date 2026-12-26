# Operations Runbook - GraphQL Enterprise Gateway

This runbook outlines operational procedures, emergency incident response, rolling update execution, and audit verification for the GraphQL Enterprise Gateway.

---

## 1. Emergency Consent Revocation

### 1.1 Objective
Immediately cut off unauthorized or compromised user or group access to a table without taking down the gateway.

### 1.2 Procedure via GraphQL Mutation
An authorized Data Owner or System Administrator executes the `revokeConsent` mutation:

```graphql
mutation EmergencyRevokeConsent {
  revokeConsent(
    consentId: "b8a92e10-67c3-4d7a-8f81-54625b902da1"
    reason: "Security incident: Compromised user credentials"
  )
}
```

### 1.3 Direct Database Fallback (Break-Glass)
If the GraphQL API is inaccessible, update the governance database directly. Column names are those of the `CONSENTS` and `POLICY_EPOCHS` tables (timestamps are `TIMESTAMPTZ` on PostgreSQL and `DATETIMEOFFSET` on SQL Server, always written in UTC).

PostgreSQL:

```sql
UPDATE CONSENTS
SET is_revoked = 1,
    revoke_reason = 'Emergency security incident',
    revoked_at = now()
WHERE id = 'b8a92e10-67c3-4d7a-8f81-54625b902da1';

UPDATE POLICY_EPOCHS
SET epoch = epoch + 1,
    updated_at = now()
WHERE table_id = (SELECT table_id FROM CONSENTS WHERE id = 'b8a92e10-67c3-4d7a-8f81-54625b902da1');
```

Microsoft SQL Server (T-SQL):

```sql
UPDATE CONSENTS
SET is_revoked = 1,
    revoke_reason = 'Emergency security incident',
    revoked_at = TODATETIMEOFFSET(SYSUTCDATETIME(), 0)
WHERE id = 'b8a92e10-67c3-4d7a-8f81-54625b902da1';

UPDATE POLICY_EPOCHS
SET epoch = epoch + 1,
    updated_at = TODATETIMEOFFSET(SYSUTCDATETIME(), 0)
WHERE table_id = (SELECT table_id FROM CONSENTS WHERE id = 'b8a92e10-67c3-4d7a-8f81-54625b902da1');
```

Notes:
- A direct database change **bypasses the audit chain**: no `CONSENT_REVOKED` event is written and nothing is published on the Redis channels. Document the intervention manually (ticket, who, when) and write the audit event as soon as the API is available again. Never edit `AUDIT_LOG_ENTRIES`; it is hash-chained and (PostgreSQL) append-only.
- Nodes pick up the change through the epoch check. After the update, verify with a test query from an affected account that access is `FORBIDDEN`; if a node still serves the old decision, restart it.
- Token revocations (compromised tokens) are not stored in the governance database; use `POST /api/v1/admin/tokens/revoke`.
- A revocation by a `GatewayAdmin` covers every token of the subject. A revocation by any other administrator never matches a token that carries `GatewayAdmin`; have a `GatewayAdmin` revoke those.

---

> **Scope of an emergency revocation (review R4-3):** the response names the scope of the revocation. A `GatewayAdmin` revokes globally (`scope: global`). A `GovernanceAdmin` without `GatewayAdmin` writes a non-admin revocation (`scope: non-admin`) that never matches a token of a `GatewayAdmin`; for a compromised administrator identity, have a **GatewayAdmin** revoke it.

## 2. Rolling Updates & Zero-Downtime Drain

### 2.1 Drain Protocol Lifecycle
The gateway implements a 6-phase graceful shutdown:
1. **SIGTERM / Stopping Trigger**: `TrafficDrainController.StartDraining()` is called.
2. **Readiness Probe Drop**: `/health/ready` immediately returns `503 Service Unavailable`. `/health/live` remains `200 OK`.
3. **Drain Delay Window**: The gateway sleeps for `DrainDelaySeconds` (default: 5 seconds), allowing Kubernetes Ingress and internal load balancers to route new incoming connections to other pods.
4. **In-Flight Request Drain**: Actively waits for `activeRequestCount == 0` or until `ShutdownTimeoutSeconds` (default: 30 seconds) expires.
5. **GraphQL Pipeline Stop**: Halts accepting HTTP requests.
6. **Resource Cleanup**: Flushes buffered audit log entries and cleanly disposes database connection pools.

### 2.2 Kubernetes Deployment Verification
Ensure the `deployment.yaml` matches the following configuration:

```yaml
spec:
  terminationGracePeriodSeconds: 60
  template:
    spec:
      containers:
        - name: gql-gateway
          readinessProbe:
            httpGet:
              path: /health/ready
              port: 5000
            initialDelaySeconds: 5
            periodSeconds: 3
            timeoutSeconds: 6
            failureThreshold: 1
          livenessProbe:
            httpGet:
              path: /health/live
              port: 5000
            initialDelaySeconds: 10
            periodSeconds: 10
            timeoutSeconds: 3
            failureThreshold: 3
```

Readiness reflects pod-local conditions only; see [Health probes and the degradation model](#4ab-health-probes-and-the-degradation-model).

---

## 3. Redis Degraded Mode & Fallback

### 3.1 Failure Detection
If the Redis cluster becomes unavailable:
- L2 distributed cache calls fail gracefully and log a warning.
- Consent cache (`ConsentCacheService`): only genuine L2 faults (Redis errors, timeouts, L2 frame crypto and serialization failures) degrade. A failed read is treated as a cache miss (the decision is re-evaluated), a failed write keeps the entry in L1 only, and a failed delete of a stale entry leaves it to expire by TTL. They are logged as warnings with the stable event ids `4111` (`ConsentCacheL2ReadFailed`), `4112` (`ConsentCacheL2DeleteFailed`) and `4113` (`ConsentCacheL2WriteFailed`). Any other exception propagates (fail closed).
- Redis event bus: failed publishes are counted in `autheris_event_bus_publish_failed_total{message_type}` and rethrown; failed subscriber handlers in `autheris_event_bus_handler_failed_total{message_type}`.
- The gateway automatically falls back to L1 local `IMemoryCache`.
- Epoch validation queries the database directly with brief local caching.
- Queries continue executing without dropping client requests or returning 500 errors.
- **Token revocation always fails closed, in every environment including Development** (there is no switch; the former `Caching:Redis:FailClosedOnRevocationLookupError` key fails startup on presence). When the Redis revocation lookup fails and the token is not revoked locally, HTTP requests are answered with `503` (`Retry-After: 5`, error code `TOKEN_REVOCATION_UNAVAILABLE`), new WebSocket connections are rejected, and open subscriptions and WebSocket sessions are closed. Tokens issued less than `Caching:Redis:RevocationLookupGraceSeconds` (default 60, range 0 to 3600, 0 disables) ago are still accepted because they cannot have been revoked on another node before the outage began. Revocations known to the local node are always enforced. The failures are counted in `autheris_token_revocation_lookup_failures_total{outcome=fail_closed|grace}`.
- **There is no availability-over-security escape hatch.** Revocations issued on other nodes must be visible before a token is accepted, so restore Redis quickly during an outage. With PostgreSQL and several replicas Redis is required (startup check), so an outage affects all nodes the same way. Single-node deployments without Redis use the in-memory revocation service and are unaffected.

### 3.1.1 Cluster State Contract (absent vs unavailable)
The shared cluster state (`IDistributedClusterStateProvider`) distinguishes "key absent" from "store unavailable":
- A read of a missing key returns no value. An infrastructure failure (connection loss, timeout, Redis error) throws `ClusterStateUnavailableException` for reads, writes, deletes, event publishing and lock acquisition. A `null` lock lease only ever means "lock busy". Counters return `null` and budgets return `StoreUnavailable` when the store cannot be reached.
- Consumers decide explicitly: TOTP secret reads and TOTP replay consumption fail closed (a valid code is rejected while the store is down), MCP session reads and HitL ticket reads treat the remote entry as not found, HitL step-up tickets are neither issued, decided nor redeemed while the store is down (`HitLStepUp:FailClosedOnClusterPartition`, default `true`: HTTP `503` `STEP_UP_UNAVAILABLE` with `Retry-After: 5`, MCP error `STEP_UP_UNAVAILABLE`; an approved ticket stays unconsumed and can be redeemed after recovery; setting it to `false` falls back to per-replica state, so a ticket can then be redeemed once per replica), federation nonce replay checks reject requests when the topology is cluster-wide. Background singletons (catalog sync, CDC, ITSM) skip the cycle.
- Every store failure increments `autheris.redis.failures{autheris.redis.component="cluster_state", autheris.redis.operation}` (Prometheus: `autheris_core_autheris_redis_failures`); alert on a sustained rate. `autheris_cluster_state_connected` (Prometheus: `autheris_core_autheris_cluster_state_connected`) is 0 while the connection is down; the shipped alert `AutherisRedisClusterDisconnected` fires on it (section 14).
- Cluster singletons (MSSQL change tracking) run under renewed, fenced leases (`TryAcquireLeaseAsync`). A replica that cannot confirm its lease for two thirds of the TTL cancels its job. Watch `autheris_scheduled_job_last_success_timestamp_seconds{job}`, `autheris_scheduled_job_skipped_total{job,reason}` and `autheris_cluster_lease_lost_total{reason}` (see F-OPS-02).
- Multi-replica deployments require an external Redis with AOF persistence; without it a store restart drops leases and fence counters.
- Multi-replica deployments require `Caching:Redis:Enabled = true`. Outside Development, startup fails closed if multi-node mode or more than 1 replica is configured without external Redis.

### 3.2 Recovery
Once Redis connectivity is restored:
- L2 cache operations resume automatically.
- Issue a manual schema reload or restart pods sequentially to re-establish real-time pub/sub listeners.

---

## 4. Tamper-Evident Audit Hash Chain Verification

### 4.1 Verification Principle
Every row of `AUDIT_LOG_ENTRIES` carries:
- `id`, `occurred_at` (ISO-8601 `O` format), `event_type`, `actor_sid`, `target_table`, `target_column`, `decision`, `trace_id`, `details_json`
- `seq`: gap-free sequence number starting at 1
- `prev_hash`: `entry_hash` of the preceding row (`GENESIS_` followed by 64 zeros for the first row)
- `entry_hash`: **HMAC-SHA256** (upper-case hex) with the audit key (secret name `GovernanceDb:AuditHmacKeyVaultRef`, or derived from `DataMasking:HmacSecretKeyVaultRef`) over the payload `v3|<seq>|<id>|<prev_hash>|<occurred_at>|<event_type>|<actor_sid>|<target_table>|<target_column>|<decision>|<trace_id>|<details_json>` (`v3u|...` without the sequence for an unsequenced entry); inside the text fields `\` and `|` are escaped with a backslash (PostgreSQL additionally escapes line breaks as `\n`/`\r`).

Entries written before governance schema step 0004 used the former `v2` layout, which ended with the tenant field. The step verifies the chain before it drops the column; after the step these entries can no longer be re-verified, so export and verify them before the upgrade if you must keep offline evidence (see [Upgrading to the single governance domain](#13-upgrading-to-the-single-governance-domain)).

The hash is keyed. It cannot be recomputed without the key, so a plain SHA-256 script can neither verify nor "repair" the chain. A modified, deleted or reordered row breaks `prev_hash`/`entry_hash`/`seq`. Removal of the **end** of the chain is detected through the signed anchor (`Audit:ChainAnchorPath`); configure it on a different volume/identity than the database.

### 4.2 Verification
Preferred: use the built-in verification (`VerifyAuditHashChainAsync`), which also checks the anchor; a violation sets the audit pipeline to faulted and the health details report the `AuditPipeline` component as unhealthy (degraded; readiness is unchanged, see [Health probes and the degradation model](#4ab-health-probes-and-the-degradation-model)). The built-in check is not scheduled automatically; run it from your monitoring at least daily.

Offline check of an export (needs the audit key as hex in `AUDIT_HMAC_KEY_HEX`; PostgreSQL variant; escape `\n`/`\r` in the same way as the gateway):

```python
import hashlib, hmac, os
import psycopg

KEY = bytes.fromhex(os.environ["AUDIT_HMAC_KEY_HEX"])
GENESIS = "GENESIS_" + "0" * 64

def esc(v):
    return "" if not v else v.replace("\\", "\\\\").replace("|", "\\|")

def verify_audit_chain(dsn):
    conn = psycopg.connect(dsn)
    rows = conn.execute("""
        SELECT id, occurred_at, event_type, actor_sid, target_table, target_column, decision,
               trace_id, details_json, prev_hash, entry_hash, seq
        FROM audit_log_entries ORDER BY seq ASC""").fetchall()
    print(f"Verifying {len(rows)} audit log records...")

    expected_prev = GENESIS
    for pos, (id_, ts, ev, actor, table, col, dec, trace, details, prev, stored, seq) in enumerate(rows, start=1):
        if seq is not None and seq != pos:
            raise ValueError(f"Sequence gap at position {pos}: seq {seq}")
        if prev != expected_prev:
            raise ValueError(f"Chain broken at record {pos} ({id_}): expected prev {expected_prev}, got {prev}")
        payload = f"{id_}|{prev}|{ts}|{esc(ev)}|{esc(actor)}|{esc(table)}|{esc(col)}|{esc(dec)}|{esc(trace)}|{esc(details)}"
        if seq is not None:
            payload = f"v3|{seq}|{payload}"
        else:
            payload = f"v3u|{payload}"
        calc = hmac.new(KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest().upper()
        if not hmac.compare_digest(calc, stored.upper()):
            raise ValueError(f"Tamper detected at record {pos} ({id_})")
        expected_prev = stored
    print("Chain consistent. Compare the last seq/hash with the signed anchor to rule out truncation.")

if __name__ == "__main__":
    verify_audit_chain(os.environ["GOVERNANCE_DSN"])  # libpq connection string of a read-only account
```

The script cannot check the anchor signature or a truncated tail; compare the last `seq`/`entry_hash` with the anchor file.

---

### 4.x Periodic runtime verification (review E-11)

`AuditChainIntegrityMonitor` verifies the chain in the background: first run about two minutes after start, then every `Audit:VerifyHashChainIntervalHours` (default 24). A broken chain is logged as **critical** ("AUDIT HASH CHAIN VIOLATION") and the health details report the component `AuditChain` as unhealthy. The audit store is shared by all replicas, so by default the violation does not fail readiness: it is enforced per request by `Audit:OnChainViolation` (default `DenyDataAccess` outside Development). Settings:

- `Audit:VerifyHashChainEnabled` (default `true`)
- `Audit:FailReadinessOnChainViolation` (default `false`; `true` also fails readiness on a detected violation, which takes every replica out of the load balancer at once. A verification run that cannot complete never fails readiness.)

With several replicas one replica verifies per interval: the replica whose timer fires first claims the slot `audit:chain-verification:slot` in the cluster state store, runs the full verification and publishes its verdict; the other replicas adopt a verdict that is newer than their own, so the `AuditChain` component is the same on every replica. The shared verdict carries an HMAC-SHA256 over all its fields (result, time, slot id, verifying node) with a key derived from the active audit HMAC key (HKDF, purpose `Autheris:AuditChainVerdict:v1`): a verdict with a missing or invalid MAC, or one older than the interval plus one hour, is never adopted and the replica verifies on its own (logged as a warning). A replica that holds no verdict (its own or an adopted one) newer than the interval plus one hour verifies on its own as well, so an occupied slot or a missing verdict never suppresses verification for longer than that. Without an audit HMAC key every replica verifies on its own; during an audit key rotation replicas with different active keys also verify on their own. A violation stays reported until a newer intact verdict arrives, notifications come only from the verifying replica, and a replica that cannot reach the cluster state store verifies on its own.

A run that cannot complete (database unreachable) is logged as an error and is **not** reported as a violation. The monitor does not replace an external anchor on separate WORM storage; an attacker who can restore database and anchor together is still not detected (see threat model, known limitations).

Audit events written for the approval workflow: `CONSENT_APPROVAL_STEP`, `CONSENT_REQUEST_REJECTED`, `CONSENT_GRANTED` (actor = approver/creator), `CONSENT_REVOKED`, `CONSENT_EXPIRY_EXTENDED`, `REBAC_TUPLE_ADDED`, `REBAC_TUPLE_REMOVED`, `SCHEMA_RELOAD`.

### 4.y PostgreSQL schema: duplicate ITSM tickets (review PG-12)

The schema creates `ux_consent_requests_ticket` (unique per `itsm_ticket_id`). If the DDL fails on an existing database, find the duplicates first and resolve them (keep one request, clear the ticket id on the others):

```sql
SELECT itsm_ticket_id, COUNT(*)
FROM CONSENT_REQUESTS WHERE itsm_ticket_id IS NOT NULL
GROUP BY 1 HAVING COUNT(*) > 1;
```

### 4.aa Health probe caching (review R3-4)

`/health/ready` is anonymous. Its dependency report is cached for 2 seconds and computed single-flight with a 5 second timeout, so concurrent probes never multiply the load on the governance database.

### 4.ab Health probes and the degradation model

Readiness answers one question: can **this replica** serve while other replicas could? A dependency that all replicas share (governance database, Redis, audit store, data sources) never fails readiness, because it would take every replica out of the load balancer at the same time and turn a short outage into connection-refused errors. Such an outage is reported as a degraded component, and every request that needs the dependency fails closed on its own with a typed error. No request is served with weaker authorization because a dependency is down.

| Endpoint | Meaning | Fails when |
|---|---|---|
| `/health/live` | The process answers. Cheap, no I/O. | Never while the process serves HTTP; the kubelet restarts the pod only when it stops answering. |
| `/health/ready` (anonymous) | This replica can serve. | Draining after SIGTERM; GraphQL executor not built yet or failed; MCP schema discovery pending or failed; warm-up pending; governance store not initialized in this process (schema verification and initialization pending); governance schema with a newer step that does not allow this binary, without `Migrations:AllowNewerSchema=true` ([4.ac](#4ac-governance-schema-upgrades-wp-arc-b-12-issue-388)), or never verified since start; DANGER switches active outside Development; the local checks do not finish within 5 s (starved or hung process); opt-in: a detected audit chain violation (`Audit:FailReadinessOnChainViolation=true`). |
| `/api/v1/governance/system/health` (authenticated, `SystemMetrics` roles) | Full report: the readiness components plus the shared dependencies. Status `Unhealthy` for a failing pod-local component, `Degraded` for a shared one. | Answers `503` with `"status":"Degraded"` while any component is not healthy; it is not a probe endpoint. |

The governance schema version is re-read on every readiness evaluation with a 2 s limit. A failed or timed-out re-read keeps the last verdict (detail `degraded: governance schema version could not be re-read ...`). Before the first successful read the replica is not ready.

Shared dependencies:

| Dependency | Health component | Request behaviour while it is down | Client sees |
|---|---|---|---|
| Governance database | `GovernanceDb` | Every request that has to open a governance connection fails closed. Cached catalog snapshots, access profiles and consent decisions are used within their documented TTL and epoch rules; a cache miss reads the database and fails closed. | `503 GOVERNANCE_STORE_UNAVAILABLE`, `Retry-After: 5` (REST). Data-plane authorization lookups that fail are denials. |
| Audit store / pipeline | `AuditPipeline`, `AuditChain`, `AuditAnchorSignature` (only with an anchor signer) | Requests whose audit record cannot be written are refused (fail closed); a chain violation applies `Audit:OnChainViolation`. A failing external anchor signer refuses nothing: anchors stay HMAC-signed and the signature is retried. | `503`, `Retry-After: 5` ("The audit store is temporarily unavailable"). |
| Redis (`Caching:Redis:Enabled`) | `Redis` | Rate limiting falls back to the per-node in-memory limiter with a reduced budget; consent and epoch caches fall back to L1 plus database re-evaluation; token revocation lookups fail closed (see [section 3](#3-redis-degraded-mode--fallback)); cluster-state operations (async jobs, locks) fail closed per operation; HitL step-up approvals across nodes follow `Gateway:HitLStepUp:FailClosedOnClusterPartition` (default `false`: approvals are not deduplicated across nodes while Redis is down; set `true` to deny them). | `503 TOKEN_REVOCATION_UNAVAILABLE`, `503 SERVICE_UNAVAILABLE` for cluster-state operations; otherwise normal answers. |
| Cluster topology (peer detection) | `ClusterTopology` | Several replicas use the governance database without shared cluster state (section 12): every request except `/health/*` and `/metrics` fails closed outside Development. The component is also degraded while the heartbeat cannot be written (detection unavailable; the last verdict stays). | `503 CLUSTER_TOPOLOGY_CONFLICT`, `Retry-After: 30`. |
| Data sources | `DataSources` | Statements against the unreachable source fail; other sources keep serving. The default data source is reported as `degraded: default data source not reachable` after 3 consecutive failed probes (about 30 s). | `503 SERVICE_UNAVAILABLE` ("The data source is temporarily unavailable"), `Retry-After: 5`; `504` on a timeout. |

Visibility: the `DependencyHealthMonitor` evaluates the full report every 15 seconds per replica, publishes `autheris.health.component.healthy{component}` (1 healthy, 0 unhealthy; Prometheus name `autheris_metrics_autheris_health_component_healthy`) and logs each state change once (`Shared dependency {Component} is degraded ...` as warning, `Health component {Component} is unhealthy; this replica is not ready ...` as error, `... recovered` as information). The Helm `PrometheusRule` alerts with `AutherisDependencyDegraded` when a component stays at 0 for 2 minutes. Component names are a closed set and the descriptions are fixed texts (no host names, connection strings or exception messages).

**GraphQL schema status after catalog writes.** A catalog write (dbt sync, governance import, catalog API) makes new datasets queryable through GraphQL once the schema is rebuilt, usually a few seconds later, longer on a large catalog. A client that queries right after a write (a seeding job, integration tests) polls `GET /api/v1/catalog/graphql-schema-status` until it answers 200 `{"status":"Current"}`; 503 `{"status":"Updating"}` carries `Retry-After: 1`. The endpoint needs an authenticated caller and is not a load-balancer probe: `/health/ready` stays 200 during a schema rebuild on purpose. Each instance answers for its own schema. With Redis every instance learns about the write at once; without Redis another instance answers `Updating` until its periodic catalog check (`Gateway:GraphQL:CatalogSchemaRefreshSeconds`, default 60 s) has rebuilt its schema.

**GraphQL catalog schema rebuilds.** The catalog part of the GraphQL schema is rebuilt after catalog changes. A burst of writes (a dbt sync, a governance import) is checked once after no further write has arrived for 5 s, at the latest five minutes after the burst started, so a sync leads to one rebuild after it settles. At most one rebuild runs at a time per instance: a change found while a rebuild runs (from the refresh timer, a change event, or a restrictive change such as a hidden table or a revoked transport) is checked again once, right after that rebuild has finished, and rebuilt then if it is still pending; a running rebuild is never cancelled. On a large catalog one rebuild can take minutes and several GB of managed memory, so size the liveness probe timeout and memory limit for one rebuild next to the served schema. Deployments that do not use GraphQL set `Gateway:GraphQL:SchemaPartitioning=NoCatalogTables`: the catalog is then never read for GraphQL and no catalog schema is built (at startup, on changes or by the timer); `/graphql` stays mapped with its static root fields only, a query for a catalog table fails validation because the field does not exist, and MCP tools that run GraphQL find no catalog tables. The declared table relations of the catalog tools (`search_catalog` join relations, `describe_dataset` relations) come from the stored relations and stay the same in every partitioning mode; only GraphQL relation field names are left out where the schema has no such field. `Gateway:GraphQL:CatalogSchemaRefreshSeconds=0` only stops the periodic check; change events still rebuild.

### 4.ab Anchor hardening and durable query audit (reviews E-11, R2-3)
- `Audit:ChainAnchorWormDirectory`: directory on **separate / WORM storage** (object-lock backed mount, WORM NAS). Every anchor is written as a new, never overwritten, read-only file `anchor-<seq>-<ticks>.json`. `Audit:ChainAnchorMirrorPaths` adds further mirror files. On startup the newest anchor of all copies is used, so deleting or rolling back a single copy cannot hide a truncation; two different anchors for one sequence are treated as a violation. Every anchor names the sequence of the anchor it followed (covered by the anchor HMAC), so anchors of multi-entry batches may jump by more than one sequence, while an anchor whose predecessor is missing among the newest eight files is treated as a removed span (violation). Anchor files written before this link existed carry none and are not checked for gaps.
- `Audit:ChainAnchorSignerKeyVaultRef`: either an Azure Key Vault or Managed HSM key identifier with version (`https://<vault>.vault.azure.net/keys/<name>/<version>`, EC P-256 or RSA 2048+) or the secret name of a PEM (PKCS#8) ECDSA or RSA private key. With a Key Vault key the gateway reads the public key once at startup (`get`), sends only the SHA-256 digest to the Key Vault `sign` operation and verifies locally; the private key never enters the process. Credentials come from `DefaultAzureCredential` (workload identity, managed identity or the `AZURE_*` environment variables); an unversioned reference, a non-Azure host or an unreachable vault fails the startup. Any other value is resolved from a mounted file (`file:/run/secrets/<name>`), configuration or an environment variable and the private key is loaded into the gateway process (see [F-AUDIT-01, secret references](features/f-audit-01-hardened-cryptographic-audit.md#secret-references-keyvaultref)). The asymmetric signature (`ExternalSignature`) is made outside the audit write path and coalesced: an audit write stores the HMAC anchor at once, and it carries the newest externally signed anchor (`Attested`); a background task signs the latest anchor at most every 2 seconds, earlier after 1000 unsigned sequences, one signature at a time. Only the first anchor of a chain is signed inline. An anchor that is neither signed itself nor carries a valid signed anchor of the same chain is rejected (fail-closed), and the chain verification requires the signed anchor to match the chain at its sequence. A failing signer does not fail audit writes: it is logged as an error, counted in `autheris_audit_anchor_signature_failed_total`, reported by the health component `AuditAnchorSignature` and retried every 2 seconds; while it fails, the anchors written after the newest signed one are protected by the HMAC only. In the WORM directory the signed copy of an anchor is written as `anchor-<seq>-<ticks>.signed.json`. Mixed versions: replicas from before this change reject anchors without their own signature, so when an anchor signer is configured, upgrade all replicas together. Verify-only replicas can use `Audit:ChainAnchorVerifyKeyVaultRef` (public key PEM). A custom `IAuditAnchorSigner` registered in DI takes precedence.
- Anchors are advanced only after the audit transaction commits, so an append-only anchor can never be ahead of the database.
- Query audit events are written in group commits before the request is answered, like every other required event. The in-memory channel of `Audit:QueryAuditChannelCapacity` entries (default 5000) carries only the few query events that background work records outside a request; a hard crash can lose what it holds, a graceful shutdown drains it, and `Audit:SynchronousQueryAudit=true` bypasses it.
- When the database answers but the chain cannot be written, the entries of the channel go in batches to the table `AUDIT_DEAD_LETTER` of the same database. When the database is not reachable at all, that table is not either: the entries waiting in the channel are lost and the log says so (`entries lost`). In both cases `AuditPipeline` turns unhealthy and further events of the channel are refused. The gateway tries again every 30 seconds: once the database answers it appends the stored entries to the hash chain, removes them from the table and accepts events again, without a restart. A batch (up to 250 entries) that the database refuses because of the content of one entry stays in the table as a whole and is logged with its id (`cannot be appended to the chain`); the others are appended. A replayed entry keeps its original time, so it can follow later entries in the chain. About 30 seconds after every start the gateway also appends what earlier processes or versions left in the table.

### 4.ab1 Key custody and key rotation (issue #1862)

**Custody.** The secret provider resolves references from configuration, environment variables and files under `/run/secrets`; a `https://<vault>.vault.azure.net/secrets/<name>` reference is mapped to the name `<name>` and is not fetched from Azure. The audit HMAC key, the masking key and PEM signing keys therefore share the custody of the process environment. Only the two asymmetric signers can move their private key out of the process: `Audit:ChainAnchorSignerKeyVaultRef` and `Gateway:Governance:GrantRecords:SigningKeyVaultRef` accept a versioned Azure Key Vault / Managed HSM key identifier (`https://<vault>.vault.azure.net/keys/<name>/<version>`). Grant records need an EC P-256 key; anchors accept EC P-256 or RSA 2048+. The gateway identity needs the key permissions `get` and `sign` (RBAC role *Key Vault Crypto User*) and nothing else.

**Audit HMAC key rotation.** Every audit entry written with `GovernanceDb:AuditHmacKeyId` set stores that id in `AUDIT_LOG_ENTRIES.key_id` (schema step `0005`); entries written before carry no id. Verification picks the key by the stored id: the active key (`AuditHmacKeyVaultRef` with `AuditHmacKeyId`), the verify-only next key (`AuditHmacNextKeyVaultRef` with `AuditHmacNextKeyId`), a retired key from `GovernanceDb:AuditHmacRetiredKeyVaultRefs` (`<id>` to secret reference), or for entries without id the retired key `legacy` (default: the active key; configuring `legacy` requires `AuditHmacKeyId`, otherwise startup fails). An entry whose id is unknown, and an entry whose hash does not match its key, is a chain violation.

Keys are bound to their range of the chain: along the chain the keys follow the order retired, active, next, and once another key follows a key, that key never verifies a later entry. A retired key therefore only verifies the entries up to the rotation point (the first entry with a newer key). The anchor HMAC and purge checkpoints carry no key id: they verify with the active or next key, or with a retired key only when that key's range of the chain reaches their sequence.

A replica only verifies entries and anchors of keys it knows. A rolling restart that switches the active key directly would make replicas still on the old configuration see unknown key ids and anchors they cannot verify, which latches a chain violation (and, with `DenyDataAccess`, refuses data access) until they restart. Rotate in two phases:

1. Generate a new key of at least 32 random bytes (Base64) and store it as a new secret.
2. Phase one: on every replica set `GovernanceDb:AuditHmacNextKeyVaultRef` to the new secret and `GovernanceDb:AuditHmacNextKeyId` to a new id (1-64 characters `A-Z a-z 0-9 . _ -`, not `legacy`), keeping the active key unchanged. Roll this out and wait until every replica runs with it. Nothing is written with the new key yet.
3. Phase two: point `GovernanceDb:AuditHmacKeyVaultRef` at the new secret, set `GovernanceDb:AuditHmacKeyId` to the new id, remove the two `AuditHmacNext*` settings and add the old key to the retired keys: first rotation away from unversioned entries `AuditHmacRetiredKeyVaultRefs:legacy`, later rotations `AuditHmacRetiredKeyVaultRefs:<old-id>`. Roll this out (a rolling restart is safe). As soon as a replica on the new configuration writes, the replicas still in phase one verify its entries and anchors with their next key and switch their own writes to the new key when they find its id at the chain tail (logged as a warning), so the chain never alternates between the keys.
4. Confirm the next chain verification succeeds: it runs shortly after startup and then every `Audit:VerifyHashChainIntervalHours`; the log shows `Audit hash chain verification succeeded.` and the `AuditChain` health component stays healthy.
5. Keep every retired key as long as entries with its id exist (until the audit retention purge has removed them). Removing a retired key too early makes those entries unverifiable (fail closed).

A single replica (or a restart of all replicas together) can skip phase one and apply phase two directly.

A retired key cannot authenticate entries after the rotation point, but whoever holds it can still rewrite the chain up to that point, and the whole chain from the rotation point on together with the anchor when the anchor store is writable too. After a suspected compromise, rotate at once and record the sequence of the first entry with the new id (the rotation point); an external anchor signature (`Audit:ChainAnchorSignerKeyVaultRef`) binds the chain independently of the HMAC keys.

**Anchor signer rotation.** In-process PEM: replace the secret behind `Audit:ChainAnchorSignerKeyVaultRef` and restart all replicas together; the anchor is re-signed on the next write. Key Vault: create a new key version, put the new versioned identifier into `Audit:ChainAnchorSignerKeyVaultRef` and restart all replicas together. An existing anchor signed with the old key fails the external signature check until it is re-signed, so write the rotation during a maintenance window and verify the chain right after the first write. WORM directory anchors from before the rotation stay as they are; on startup only the newest anchor is used.

**Grant-record signer rotation.** Add the current public key to `Gateway:Governance:GrantRecords:PreviousPublicKeys` (`KeyId` = the current key id, `PublicKeyPem`), then switch `SigningKeyVaultRef` (or `SigningKey`) to the new key and set a new `KeyId`. Records carry their key id; verification picks the key by id and an unknown id fails. The public keys (active first) are published in the grant-record JWKS.

### 4.ac Governance schema upgrades (WP-ARC-B-12, issue #388)

- **Base and upgrade path.** The governance schema is versioned in `autheris_schema_migrations`. **`governance_base_v3` is the only supported base** (migration `0001`, frozen; it contains the former bases v1.5.0 and `governance_base_v2` with all their steps). A database created by this base upgrades automatically to the schema of the running build by ordered, forward-only steps (`0002`, `0003`, ...). The release notes list the steps a release adds (`Governance schema: steps NNNN-MMMM`) and flag any non-additive step.
- **Who applies.** Default (`GovernanceDb:Migrations:Mode=Apply`): the first start of a new build applies pending steps under the cross-replica schema lock with the runtime login (or with `MigrationConnectionString` when set); later replicas wait up to `Migrations:LockTimeoutSeconds`, find nothing pending and only verify. Talos or a pre-deployment job: run `Autheris.Api --migrate-governance` (always applies, ignores `Mode`, uses `MigrationConnectionString` when set) and start the application with `Mode=Verify`; an application that starts before the job ran fails closed with `GOVERNANCE_SCHEMA_PENDING`. `Autheris.Api --verify-governance` checks without any DDL or write (same checks and codes as `Verify`). Both commands exit `0` on success and `1` on failure.
- **Upgrade procedure.** (1) Back up the governance database. (2) Run `--migrate-governance` (or start the new build in `Apply`). (3) On failure read the error code on stderr / the critical log entry `Governance database migration or initialization failed`; a failed step is rolled back completely (PostgreSQL and SQL Server run each step in its own transaction), earlier committed steps stay and a rerun continues after them. (4) With a separate runtime login, run the grant script again (see below). (5) Start the new build; `Verify` must pass.
- **Which older replicas may keep serving next to a newer schema.** Every step states the oldest schema version whose build may keep serving next to it; the value and its reason are stored in the columns `min_compatible_version` and `compatibility_reason` of `autheris_schema_migrations`. A step that brings a rule older builds would not enforce, or that changes something they use, names itself. A step that only adds tables or columns repeats the value of the step before it. A replica compares its own newest step with the highest value of the steps it does not know: when its own step is at least that high, it stays ready and reports `degraded: ...` for the component `GovernanceSchemaVersion`; otherwise, and when a step states nothing, it is not ready. Builds up to 3.4.0 (step `0007`) do not read them and are never ready next to a newer schema. The upgrade adds the columns with the migration login before it applies the next pending step.

  | Step | Adds | Oldest version that may keep serving |
  |---|---|---|
  | `0008` | origin of clear columns in grants, which decides whether a later mask applies | `0008` |
  | `0009` | data contracts (they affect no read) | `0008` |
  | `0010` | runs and proposals of metadata imports | `0008` |
  | `0011` | lifecycle, intake decisions, load runs and refresh requests of data products | `0008` |
  | `0012` | glossaries | `0008` |

- **Running replicas during an upgrade with schema steps.** With `governanceMigrationJob.enabled=true` the job commits the steps before the first new pod is scheduled.
  - *Every step allows the running release* (table above, release notes): nothing has to be set, the old replicas stay ready. A replica of the old build that restarts next to the newer schema does not start without `AllowNewerSchema` (last bullets); set it on the running release first when that matters to you.
  - *A step does not allow the running release, or the running release is 3.4.0 or older:* the old replicas leave the load balancer as soon as that step commits. Plan a short maintenance window: stop the old replicas, or accept that they stop receiving traffic, apply the steps and start the new build. The upgrade from 3.4.0 always needs this window, because of step `0008` and because 3.4.0 takes no setting into account for readiness.
- **Rights of a separate runtime login after the upgrade.** `deploy/sql/governance-app-role.postgresql.sql` and `governance-app-role.sqlserver.sql` grant rights on the tables that exist when they run. Run the script again after every upgrade whose steps create tables (`0009` to `0012` create twelve), before the new build serves. Otherwise data contracts, metadata imports, glossaries, load history and refresh requests fail with a permission error; `Verify` does not check it.
- **Error codes** (full table in the [configuration guide](configuration-guide.md)): `GOVERNANCE_SCHEMA_PENDING` (Verify, run the job), `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE`, `GOVERNANCE_SCHEMA_DRIFT`, `GOVERNANCE_SCHEMA_CHECKSUM_MISMATCH`, `GOVERNANCE_SCHEMA_HISTORY_GAP` / `_DUPLICATE` / `_RENAMED`, `GOVERNANCE_SCHEMA_NEWER_THAN_BUILD`, `GOVERNANCE_MIGRATION_STEP_FAILED`, `GOVERNANCE_MIGRATION_LOCK_TIMEOUT`, `GOVERNANCE_UNSUPPORTED_COLLATION` / `GOVERNANCE_UNSUPPORTED_DEFAULT_SCHEMA` (SQL Server: recreate the database with a `_CI_AS` collation, give the logins the default schema `dbo`), `GOVERNANCE_DATA_INTEGRITY` (`--verify-governance`: duplicate catalog natural keys, orphan rows, or a `POLICY_EPOCHS` natural key that differs from its `TABLES` row; restore from backup or remove the listed rows after analysis). Error texts carry the code, engine, database name, versions, step and table/column names only, never SQL text, row values or connection details.
- **Locks and timeouts.** `Migrations:LockTimeoutSeconds` (default 300, 10-3600) bounds opening the connection and acquiring the schema lock; exceeding it fails with `GOVERNANCE_MIGRATION_LOCK_TIMEOUT` and nothing is changed (the orchestrator restarts the pod; a killed migrator never leaves a stale lock). Inside a step, `Migrations:StepLockTimeoutSeconds` (default 30) and `Migrations:StepStatementTimeoutSeconds` (default 900; PostgreSQL `statement_timeout` and the client command timeout on both engines) roll the step back when exceeded. `Verify` takes no lock.
- **Database created by an earlier build.** Such a database (history written by a former base, `baseline_governance_schema` or `governance_base_v2`, or by one of their steps; also any foreign schema in the governance tables) is not upgraded. Startup and both jobs fail with `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE` and a drift report, **before any statement runs** (not even the history table is created); `AllowNewerSchema` does not change this. Recreate the governance database with this build and re-create the governance data through the Admin API or seeding ([migration guide](operations/migration-simplification.md#4a-governance-schema-re-baseline-governance_base_v3)). Do not edit `autheris_schema_migrations` to make the check pass: checksums and the shape of every applied version are verified.
- **Least privilege.** Without `MigrationConnectionString` the runtime login holds DDL rights and can disable the append-only audit trigger. In `Production` on PostgreSQL / SQL Server `Apply` then logs `GOVERNANCE_MIGRATION_RUNTIME_DDL` once per start and records an audit event after a successful apply (best effort). Prefer a separate migration login that owns the governance objects (steps `ALTER` existing tables) and a runtime login with `Mode=Verify`. In `Verify` the runtime login is checked: write access to the history or DDL rights logs `GOVERNANCE_RUNTIME_LOGIN_PRIVILEGED`; `Migrations:RequireLeastPrivilege=true` turns it into a startup failure.
- **History table content.** `autheris_schema_migrations.applied_by` records the host name and OS user of the migrator process; treat the table as operational metadata and restrict read access accordingly.
- **Reading the drift report.** Schema drift (`GOVERNANCE_SCHEMA_DRIFT` / `_UNSUPPORTED_BASE`) logs `Governance schema drift on <engine> database '<name>': the schema does not match this build (applied migrations: ...; pending: ...)` followed by at most 50 lines `<kind> <table>.<name> (expected <type>; found <type>)` plus `... and N more`. Kinds: `missing table`, `missing column`, `wrong type`, `wrong nullability`, `wrong primary key`, `missing index`, `wrong index`. Extra tables, columns and indexes are tolerated. The report compares the database with the expected shape of the highest **applied** version: it names what a manual change or a restore of an older backup broke. Fix by restoring the matching backup (or reverting the manual change); never by editing the history ([F-GOV-12](features/f-gov-12-multi-engine-governance-storage.md#schema-shape-verification)).
- Unavailable tables: a table whose persisted key or index definition is invalid is logged as a Warning and treated as unavailable (404 on reads, skipped by catalog syncs). Fix or delete its rows in `TABLE_PRIMARY_KEY_COLUMNS`, `TABLE_INDEXES` and `TABLE_INDEX_COLUMNS` ([F-GOV-21](features/f-gov-21-declared-table-keys-and-read-ordering.md#22-fail-closed-on-an-invalid-persisted-definition)). Direct loads into these tables bypass the governance epoch; load before start or bump the epoch.
- WebSQL `504` (`urn:autheris:problem:websql-execution-timeout`): usually a user `ORDER BY` on an unindexed column of a large table. Add an index on the ordering column in the source or raise `WebSql:ExecutionTimeoutSeconds` ([F-DATA-02](features/f-data-02-governed-websql.md#44-execution-timeouts)).
- Separate pipelines: set `GovernanceDb:Migrations:Mode=Verify` on the application and run `Autheris.Api --migrate-governance` as a pre-deployment job (with `GovernanceDb:MigrationConnectionString` for a DDL-capable role that owns the governance objects). The command exits `0` on success and `1` on failure; it applies whatever `Mode` is set to.
- Helm: `governanceMigrationJob.enabled=true` renders this as a `pre-install,pre-upgrade` hook Job (`<release>-autheris-migrate`, `Migrations:Mode=Apply`) and sets the application to `Migrations:Mode=Verify`. The job runs with the same configuration and secrets as the application (governance connection string, audit and masking keys, Redis); set `governanceMigrationJob.migrationConnectionStringSecretKey` to a key of `gateway.governanceDb.existingSecret` that holds a DDL-capable connection string. A failed job (`backoffLimit: 0`) aborts the release before any application pod is replaced; read the job pod log for the migration error.
- Migrations are forward-only. An older build refuses to start against a newer schema (`GOVERNANCE_SCHEMA_NEWER_THAN_BUILD`) unless `GovernanceDb:Migrations:AllowNewerSchema=true`: it then logs `GOVERNANCE_SCHEMA_NEWER_ALLOWED` per start, runs no DDL and still verifies the history, checksums and shape of every step it knows. The setting is your decision and also applies to a step that states that this build is too old: a running replica then stays ready, logs an error, and its component `GovernanceSchemaVersion` names the step and its reason (`degraded: ... step 0008 (...) states that only builds from schema version 8 on may keep serving: ... Accepted by AllowNewerSchema.`). Such a replica does not apply the rule of that step, so use the setting only when every newer step allows the older build, and remove it after the upgrade.
- **Rolling back to a build that does not know the newest step.** When every newer step allows the older build, set `AllowNewerSchema=true` with the rollback. In every other case restore the database backup taken before the upgrade. Version 3.4.0 starts with the setting but never becomes ready next to a newer schema.

### 4.ad State directory (WP-ARC-B-13)

- `Gateway:State:StateDirectory` (default `./state`; the container images set `/app/data`) is the writable location for local state (audit chain anchor file, local caches). The governance store itself is PostgreSQL or SQL Server and holds no local file.
- Outside Development/Test a persistent audit chain anchor store must be configured explicitly (`Audit:ChainAnchorPath` on a separately protected, durable volume or `Audit:ChainAnchorWormDirectory`); the gateway refuses to start otherwise. An anchor signer (`Audit:ChainAnchorSignerKeyVaultRef` or a registered `IAuditAnchorSigner`) only signs the anchors of that store and never replaces it, so a signer without a store also fails the startup. Only in Development/Test the anchor may be kept in process memory.
- Backup set: back up the governance database and the audit anchor file (`Audit:ChainAnchorPath`) as one unit. Restoring the database without the matching anchor makes the audit chain verification report a violation.
- In a container the directory must be an absolute path on a mounted volume and not `/app`; the gateway refuses to start otherwise.

---

### 4.ad Prometheus scrape access (SEC2-09)

`/metrics` requires the `MetricsScrape` policy: the authenticated principal must carry the `MetricsScraper` (or `GatewayAdmin`) role. Any other authenticated caller gets 403, anonymous callers get 401. Grant the scrape identity (for example the service principal behind the ServiceMonitor bearer token) an app role named `MetricsScraper`; there is no configuration switch that relaxes this. `MetricsScraper` is a gateway role: the realm that authenticates the scrape identity must list it in `AllowedGatewayRoles`, otherwise the identity pipeline drops the claim and the scrape gets 403. The role must come from an authentication scheme that carries roles (JWT, Basic or Kerberos). A ForwardAuth-only deployment cannot be scraped by default: `GatewayAdmin` is never accepted from proxy headers and the default `ForwardAuth.AllowedRoles` does not include `MetricsScraper`; either list `MetricsScraper` in `ForwardAuth.AllowedRoles` for a trusted scrape proxy or scrape through a JWT-capable path.

### 4.ad.1 Typed privileges and the realm role allowlist

Every privilege is a gateway role bounded by the realm's `AllowedGatewayRoles` or a functional right conferred by an approved functional-right mapping. Role claim values and OAuth scope values outside these confer nothing, whatever the identity provider or a ForwardAuth proxy sends. Former free-string privileges map as follows:

| Former claim value | Now | Operator action |
|---|---|---|
| role `MetricsScraper` | gateway role `MetricsScraper` | list `MetricsScraper` in `AllowedGatewayRoles` of the scrape identity's realm |
| role `CdcIngestionService` | gateway role `CdcIngestionService` | list `CdcIngestionService` in `AllowedGatewayRoles` of the ingest identity's realm |
| role `DbtAdmin` | gateway role `DbtAdmin` | list `DbtAdmin` in `AllowedGatewayRoles` of the administrators' realm |
| role or scope `governance:simulate` | functional right `Governance.Simulate` | save a functional-right mapping from the group or role to `Governance.Simulate` (the save is the approval) |
| role or scope `governance:admin` | gateway role `GovernanceAdmin` or functional right `Governance.Simulate` | grant `GovernanceAdmin` through the realm, or map `Governance.Simulate` as above |

The three new gateway roles imply no other role and are implied by no other role (`GatewayAdmin` included; `GatewayAdmin` keeps its own access to `/metrics` and CDC ingest, `GovernanceAdmin` its access to the dbt administration).

### 4.ae Webhook outbox (WP-ARC-A-02)

- Undelivered webhooks are in `WEBHOOK_OUTBOX` (governance database). Watch `autheris_webhook_outbox_pending`, `autheris_webhook_deliveries_total{outcome}` and `autheris_webhook_dead_letters_total{code}`.
- A growing `dead_letters_total{code="egress_denied"}` or `{code="http_status"}` points at a misconfigured target; `subscription_not_found` appears after a subscription `Id` was renamed or removed while rows were queued (ids must stay stable).
- A subscription that fails `AutoDisableAfterConsecutiveFailures` times in a row has its pending rows paused for `CircuitCooldownSeconds` (log entry `... failed N times in a row; M pending delivery(ies) paused ...`); it resumes automatically.
- Nodes must be NTP-synchronised: outbox times come from the node clock.

### 4.af MSSQL change tracking watermark (WP-ARC-A-11)

- `autheris_cdc_watermark_expired_total` increasing: the stored watermark is below `CHANGE_TRACKING_MIN_VALID_VERSION`; polling of that table stops (with backoff) until an operator deletes its row in `autheris_cdc_watermarks`, accepting the gap. Procedure: F-CDC-02, section 3.3.
- `autheris_cdc_watermark_fenced_total` increasing without a lease handover: the fence counter of the cluster-state store was reset; verify AOF persistence.

### 4.ag Async query jobs on several replicas (WP-ARC-A-12)

Reference: F-DATA-07, section 6.

- **Choose one result-routing model.** A result file exists only on the replica that ran the job unless the scratch directory is shared.
  - *Sticky routing* (default Helm layout, node-local `/tmp/autheris-jobs`): configure session affinity on the ingress or load balancer (for example cookie affinity) so a client reaches the same replica for submit, status and download. Without it, downloads of another replica's job answer `503` with `ASYNC_JOB_RESULT_NODE_LOCAL`.
  - *Shared volume*: mount one ReadWriteMany volume (NFS, Azure Files, CephFS) at the same path on every replica and set `Gateway__AsyncJobs__ScratchDirectory` to that path and `Gateway__AsyncJobs__SharedScratchDirectory=true`. The chart does not provision this volume; add it through your own overlay. Restrict the volume to the gateway pods: it holds governed result files of all users.
- **Size the scratch volume.** Results are kept for `RetentionHours` (default 24). Set `tmpVolume.sizeLimit` for the node-local layout; a full volume makes jobs fail.
- **Capacity limits are per node.** `MaxConcurrentJobs`, `MaxQueuedJobs` and `MaxActiveJobsPerUser` apply to each replica; the cluster-wide limit is the per-node value times the replica count. Clients receive `429` (`Retry-After: 30`) at the cap.
- **Cluster state outage.** Submits, and status/result/cancel requests for jobs of other replicas, answer `503` (`Retry-After: 5`). Restore Redis/Garnet; no manual job cleanup is needed.
- **Node loss and rolling restarts.** Jobs are not resumed. Queued jobs of a stopping pod end `Cancelled` (`autheris_asyncjobs_discarded`); jobs of a crashed pod are reported `Failed` with `job owner node lost` once `MaxTimeoutSeconds + 60 s` have passed since submission. Clients resubmit. Leftover result files are removed by the startup sweeper and the purge loop.
- **Watch:** `autheris_asyncjobs_running`, `autheris_asyncjobs_pending` (sustained growth means too few slots), `autheris_asyncjobs_cluster_write_failures`, `autheris_asyncjobs_tombstone_check_failures` and `autheris_asyncjobs_subscribe_failures` (remote cancels then take effect only at the owner's next state change).

### 4.ai Shared Data Protection key ring on several replicas

Product list and discovery cursors, stored notification webhook URLs, TOTP secrets at rest and BasicAuth session cookies are sealed with ASP.NET Core Data Protection. Every replica must use the same key ring, otherwise each replica rejects the values sealed by the others (cursors answer `400 INVALID_CURSOR`, cookies and TOTP secrets stop working).

- **Application.** Set `Gateway:DataProtection:KeyDirectory` (environment variable `Gateway__DataProtection__KeyDirectory`) to a directory on a shared, writable volume. The legacy `Authentication:BasicAuth:Session:KeyDirectory` is still honoured; when both are set they must name the same directory. With `HighAvailability:Replicas` above 1 or `HighAvailability:MultiNodeClusterMode=true` and no directory, startup fails with a `ValidationException` in every environment. A single instance without a directory starts and logs a warning outside Development; its keys are lost on restart.
- **Helm.** `gateway.dataProtection.existingClaim` names a ReadWriteMany PersistentVolumeClaim that you create before installing; the chart mounts it at `gateway.dataProtection.keyDirectory` (default `/var/lib/autheris/dataprotection`) and renders `Gateway__DataProtection__KeyDirectory`, and for a multi-replica release also `Gateway__HighAvailability__Replicas`. The default value is a placeholder name (`autheris-dataprotection-keys`), like the default Redis Secret: create a claim with that name or override it. The render fails when `replicaCount` is above 1 or autoscaling is enabled and the claim is empty. For a single replica without autoscaling set `gateway.dataProtection.existingClaim=""`.
- **Write access is checked at startup.** With a directory configured the gateway creates it when missing and writes and deletes a probe file; a read-only or root-owned volume fails the start with a `ValidationException` naming the directory. The container runs as uid/gid `10001`: give the volume that owner (and group, via `fsGroup` or the storage class), mode `0700` or `0770`. Some CSI drivers ignore `fsGroup` (see the driver's `fsGroupPolicy`); then fix ownership on the share itself, for example with an init step or the NFS export options.
- **Key encryption at rest.** Outside Development a persisted key ring (either key directory setting) requires `Gateway:DataProtection:Certificate:Path`; without it the start fails with a `ValidationException` naming the configuration keys. Development starts and logs a warning. The certificate encrypts every key file (`encryptedSecret` instead of a plaintext `masterKey`), so the volume alone no longer reveals the keys that seal session cookies, webhook URLs and TOTP secrets. Settings: `Gateway:DataProtection:Certificate:Path` (PEM certificate, private key in the same file or in `Certificate:KeyPath`, or a PKCS#12 file), `Certificate:PasswordRef` (secret reference such as `file:/run/secrets/<name>` or a Key Vault reference for a PKCS#12 password or an encrypted PEM key; never the password itself). The key must be RSA and the private key is required. Every replica must use the same certificate. A certificate that cannot be loaded aborts the start with a message naming only the configuration key. Key files written before encryption was enabled stay readable and in plaintext until they expire; delete them (all replicas stopped) if they must not remain on the volume, which invalidates the values they sealed.
- **Certificate rotation.** Point `Certificate` at the new certificate and list the old one under `Gateway:DataProtection:DecryptionCertificates:0:Path` (and `KeyPath`/`PasswordRef`). New keys are encrypted with the new certificate; keys written before the rotation are still decrypted with the old one. Keep the old certificate listed for as long as its key files remain in the key directory: a key stops sealing new values after 90 days by default, but values sealed earlier that are not re-sealed (TOTP secrets, stored notification webhook URLs) still need it.
- **Start-time key ring check.** With a certificate configured, the gateway reads every non-expired key file at startup. A key encrypted with a certificate whose private key is neither `Certificate` nor a `DecryptionCertificates` entry fails the start with a `ValidationException` that names the key ids and the missing certificate thumbprints (no paths or key material); so does a key file that cannot be parsed. Without this check Data Protection would skip the key, create a new one and every value sealed with the old key (TOTP enrolments, webhook URLs, cursors, session cookies) would be lost silently. Expired keys are resolved too (a renewal with the same RSA key stays transparent for them), but an expired key that no configured certificate can open does not stop the start; plaintext keys are not checked.
- **Renewal in place.** Data Protection finds the decryption certificate by thumbprint. A certificate renewed with the **same** private key (new thumbprint) is accepted for the old keys automatically. A Secret renewed in place with a **new** private key loses the key ring: with cert-manager set `spec.privateKey.rotationPolicy: Never` (the default since cert-manager 1.18 is `Always`) and a long `duration`, or manage the Secret manually. The chart's `values.yaml` has a commented `Certificate` example.
- **Recovery after a failed start.** If the start fails because a certificate is missing: restore the previous certificate (Secret backup, cert-manager does not keep old keys) and list it under `DecryptionCertificates` / `gateway.dataProtection.previousCertificates`. If the old private key is lost, the sealed values cannot be recovered: stop all replicas, move the key files named in the message out of the key directory and start again. A new key is created; users must re-enrol TOTP, webhook URLs must be stored again, and sessions and cursors are invalidated.
- **Helm certificate.** `gateway.dataProtection.certificate.existingSecret` names a `kubernetes.io/tls` Secret (`tls.crt`, unencrypted `tls.key`, RSA; for example issued by cert-manager) that you create before installing; the default is a placeholder name (`autheris-dataprotection-certificate`). The chart mounts it read-only at `/etc/autheris/dataprotection/current` and renders `Gateway__DataProtection__Certificate__Path` and `__KeyPath`. Do not let the Secret be re-keyed in place (see *Renewal in place*). For a rotation to a new private key, create a new Secret, switch `certificate.existingSecret` to it and add the previous Secret names to `gateway.dataProtection.previousCertificates` (mounted at `/etc/autheris/dataprotection/previous-<n>`, rendered as `Gateway__DataProtection__DecryptionCertificates__<n>__Path`/`__KeyPath`). The render fails when `gateway.dataProtection.existingClaim` is set without a certificate Secret, when a previous entry is blank, and when `gateway.dataProtection.keyDirectory` overlaps `/etc/autheris/dataprotection`.
- **Protect the volume.** Even encrypted, restrict the volume to the gateway pods with a dedicated StorageClass or ACL, and restrict read access to the certificate Secret. The keys rotate every 90 days; the volume must stay writable.
- **Scaling outside the chart.** `kubectl scale` and non-chart deployments do not set `HighAvailability:Replicas`; set it (and the key directory) yourself. With `gateway.production.enforceRequiredSettings=false`, `extraEnv` can mask the rendered replica count. A claim that does not exist shows as a Pending pod with a `FailedMount` event.

### 4.aj Audit group commit

Required audit writes (administrative changes, security events, denials and allow records written through `IAuditWriter.RecordRequiredAsync`) are coalesced by `AuditGroupCommitSink` into batches of up to 64 entries (5 ms coalescing window, 4,096 pending entries before back-pressure), each written in one transaction with one chain-tail read and one anchor ([F-AUDIT-01, section 10](features/f-audit-01-hardened-cryptographic-audit.md)).

- **Latency:** a required write may wait up to the coalescing window plus one batch commit. Callers block until their batch is committed (and, for Tier-A entries, anchored).
- **Anchor failures:** when the anchor of a batch with a Tier-A entry cannot be persisted, the rows are committed but the callers get `503` (`AuditUnavailableException`). Check the anchor store (file path, WORM directory, anchor signer) and `autheris_audit_write_failed_total{tier="required"}`. The next successful batch anchors the tail; chain verification (section 4.2) stays valid.
- **Back-pressure:** when the governance database is slow, pending entries fill the channel and callers wait instead of losing entries. Watch governance DB latency and connection pool usage before raising replica counts.

### 4.aj.1 Audit chain lock and audited-write capacity

All replicas append to one hash chain, serialized by one database lock (`pg_advisory_xact_lock` on PostgreSQL, `sp_getapplock` on SQL Server).

- **Synchronous appends** that do not go through `AuditGroupCommitSink` (direct repository writes of Tier-A events) are group-committed per replica. Concurrent callers share one lock acquisition, one tail read and one commit.
- **Governance transactions with audit entries** (consent and request decisions, revocations, expiry, workflow administration, profile assignments, UC provisioning, virtual filters) append their entries at the commit. The chain lock is the last lock of the transaction and covers only the append and the commit, not the business work.
- **Capacity:** the cluster-wide ceiling for audited governance transactions is about one commit per chain-lock hold. It does not grow with the replica count. Measure it on your hardware with `benchmarks/load/run_audit_append.sh` (see `benchmarks/protocol/README.md`, section 4.7). On a shared 8-core development host it was about 120 to 150 transactions/s on PostgreSQL and 60 to 90 on SQL Server. Group-committed synchronous appends reached about 2,200 to 2,700 entries/s (PostgreSQL) and 1,000 to 1,500 (SQL Server) with 24 concurrent writers.
- **Signals:** rising audited-write latency with flat throughput as replicas are added means the chain lock is the bottleneck. Scale the governance database (commit latency), not the replica count.

### 4.ak Individual grant expiry and clamped grants

Individual grants are time-bound ([F-GOV-22](features/f-gov-22-time-bound-individual-grants.md)). Existing individual grants with no or an over-long expiry are clamped at read time, and grants older than the class maximum become inactive immediately after an upgrade.

- **Before an upgrade or a change of `Gateway:Governance:IndividualGrants`:** list the affected grants with `GET /api/v1/grants?clamped=true&state=ALL` as an administrator or auditor (paged with `cursor` and `limit`), and plan renewals with the data owners.
- **After a user reports lost access:** check the grant in `GET /api/v1/grants?granteeRef.id=<sid>&state=ALL` as an administrator or auditor (`effectiveValidTo`, `clamped`, `isActive`). Restore access through a renewal by an owner or delegate, or convert recurring needs into a group/role mapping. The grantee cannot renew its own grant.
- **`Unmasked` profiles:** an `Unmasked` assignment is effective only as an approved group/role mapping, a four-eyes individual grant (≤ 30 days) or a break-glass exception (≤ 72 hours, approved within 24 hours). Unapproved assignments are ignored, so masking stays on.
- **The queries of 4.ak1 to 4.ak6 on SQL Server:** expiry times are stored with an offset, and `CURRENT_TIMESTAMP` of SQL Server is the local time of the server without one. On a server that does not run in UTC write `SYSUTCDATETIME()` instead, otherwise the list is shifted by the offset of the server. On PostgreSQL the queries are right as they stand.

### 4.ak0 Owner grants of domains and data products

Every table of a governance domain, and every data product, carries one automatic owner grant for its current owner group. The gateway keeps these grants equal to the stored owner:

- **After a change:** assigning, replacing or removing an owner group, deleting a domain, or assigning tables to a domain moves the grants of all affected tables, page by page, without a table limit. The work does not depend on the client connection. A call to `PUT .../owner-group` with the owner that is already stored runs the same comparison again, so repeating a call that ended in an error finishes it.
- **Periodically:** the job `governance:owner-grant-reconcile` (every 15 minutes, one run per cluster under a fenced lease) finds the mismatching objects with one set-based, paged query per container kind (tables of domains, data products) and converges only those: it revokes the active owner grants of any other group and creates the owner's grant where it is missing. A run with nothing to repair costs a small number of statements that does not depend on the number of tables. A grant that an administrator revoked on purpose (any revocation reason other than an ownership change) counts as present, so such a table is not found again and the grant is not created again; only an ownership change creates it.
- **Products inside a domain:** a data product that is assigned to a domain is governed by its own owner group. Domain owner changes and domain deletion do not touch it, and the reconcile revokes domain owner grants that an earlier release created on a product.
- **What was repaired:** each revoked or created grant has its own entry in the grant ledger (actor `system:owner-grant-reconcile`, reason `OWNER_GRANT_SUPERSEDED`, `OWNERSHIP_REMOVED`, `DOMAIN_DELETED` or `PRODUCT_RETIRED`) and a `CONSENT_REVOKED` audit event. Each container with changes also has one `OWNER_GRANTS_RECONCILED` audit event with the number of changed grants. A failed owner grant move after a domain change is audited as `OWNER_GRANT_RECONCILIATION_FAILED` and the request answers with an error; the periodic job finishes it.
- **After an upgrade:** the first run repairs grants that an interrupted owner change left with a former owner, and domain owner grants on products. Check the ledger entries of the actor above, and the job metrics `autheris_scheduled_job_*` (job `OwnerGrantReconcileJob`).
- **Who may name an owner group:** a caller acting as `DataProductAdmin`, and the synchronisation identity, must not name an owner group of a data product that the caller belongs to, judged on the complete group resolution of the caller; an incomplete resolution refuses (`PRODUCT_OWNER_MUST_DIFFER`). Members of Data Governance are not restricted: a governance team may own a domain or a product through its own group. An owner of all base objects of a product keeps the product in its own group.

### 4.ak1 Grants approved from access profile requests before 3.5.0

Since 3.5.0 a grant that results from an approved access profile request carries the row scope of the profile, and a profile with the masking mode `Strict` or `Unmasked` is refused in this workflow. Grants approved earlier keep the content they were created with. After the upgrade, list the active grants whose profile defines a row scope they do not carry (PostgreSQL and SQL Server; [on SQL Server replace `CURRENT_TIMESTAMP`](#4ak-individual-grant-expiry-and-clamped-grants)):

```sql
SELECT c.id, c.grantee_type, c.grantee_sid, c.table_id, c.object_pattern, c.valid_to, p.profile_id
FROM CONSENTS c
JOIN CONSENT_REQUESTS r ON r.id = c.profile_assignment_id
JOIN ACCESS_PROFILES p ON p.profile_id = r.profile_id
WHERE c.grant_source = 'ACCESS_PROFILE' AND c.is_revoked = 0 AND c.valid_to > CURRENT_TIMESTAMP
  AND p.row_scope_json IS NOT NULL AND p.row_scope_json <> '[]'
  AND NOT EXISTS (SELECT 1 FROM CONSENT_ROW_SCOPES s WHERE s.consent_id = c.id);
```

Also check the active `ACCESS_PROFILE` grants of profiles whose `maskingMode` is `Strict` or `Unmasked` (`GET /api/v1/governance/access-profiles`): such a grant applies the catalog masking only.

Revoke the listed grants and request the profile again, or assign the profile directly. Do not edit the grant rows: revocation writes the ledger record and the audit entry.

### 4.ak2 Data grants approved from column-scoped or read-and-write requests before this version

Since this version an approved data request that names target columns opens exactly those columns (every other column is denied), and an approved read-and-write request grants read access to every column next to the write rules. Grants approved earlier keep the rules they were created with: a column-scoped grant carries only deny rules for the other columns and no rule for the requested ones, and a read-and-write grant carries write rules and no column rules. Both give less access than was approved; the gateway fails closed on them and never reads more than they state. A renewal or a new request writes the new form. To restore the approved access before then, list the active grants of this shape (PostgreSQL and SQL Server) and renew them or ask for a new request:

```sql
SELECT c.id, c.grantee_type, c.grantee_sid, c.table_id, c.valid_to, 'ALL_COLUMN_RULES_DENY' AS finding
FROM CONSENTS c
WHERE c.grant_source IN ('CONSENT_REQUEST', 'SELF_GRANT') AND c.grant_kind = 'DATA'
  AND c.is_revoked = 0 AND c.valid_to > CURRENT_TIMESTAMP
  AND EXISTS (SELECT 1 FROM CONSENT_COLUMN_RULES r WHERE r.consent_id = c.id)
  AND NOT EXISTS (SELECT 1 FROM CONSENT_COLUMN_RULES r WHERE r.consent_id = c.id AND r.access_level <> 0)
UNION ALL
SELECT c.id, c.grantee_type, c.grantee_sid, c.table_id, c.valid_to, 'WRITE_RULES_WITHOUT_COLUMN_RULES' AS finding
FROM CONSENTS c
WHERE c.grant_source IN ('CONSENT_REQUEST', 'SELF_GRANT') AND c.grant_kind = 'DATA'
  AND c.is_revoked = 0 AND c.valid_to > CURRENT_TIMESTAMP
  AND EXISTS (SELECT 1 FROM CONSENT_WRITE_RULES w WHERE w.consent_id = c.id)
  AND NOT EXISTS (SELECT 1 FROM CONSENT_COLUMN_RULES r WHERE r.consent_id = c.id);
```

The query is read-only. The second finding also lists grants that were requested as write-only on purpose; compare them with the request before renewing.

### 4.ak3 Deputy relations and grantee references stored with a user name or e-mail address

Deputy and grantee authority is matched on the identifiers the authentication pipeline bound to the caller (the user SID, the realm user key and the directory id). Display names, user names and e-mail addresses never confer authority. Deputy relations are resolved to the realm-qualified user key when they are saved, so relations written through the gateway already carry bound identifiers. A relation whose stored key is an e-mail address or user name, or a grant whose grantee reference is one, no longer lets that person act as deputy or revoke as grantee after the upgrade. List them (PostgreSQL and SQL Server):

```sql
SELECT d.id, d.source, d.external_id, d.principal_ref, d.deputy_ref, d.valid_to, 'DEPUTY_RELATION' AS finding
FROM GOVERNANCE_DEPUTY_RELATIONS d
WHERE d.valid_to > CURRENT_TIMESTAMP
  AND (d.principal_lookup LIKE '%@%' OR d.deputy_lookup LIKE '%@%')
UNION ALL
SELECT c.id, c.grant_source, NULL, NULL, c.grantee_sid, c.valid_to, 'GRANTEE_REFERENCE'
FROM CONSENTS c
WHERE c.is_revoked = 0 AND c.valid_to > CURRENT_TIMESTAMP
  AND c.grantee_type = 'USER' AND c.grantee_sid LIKE '%@%' AND c.grantee_sid NOT LIKE '%|%';
```

The query is read-only. Remedy for a deputy relation: send it again from its source system (`PUT /api/v1/governance/deputies/sources/{source}/relations/{externalId}` or the next reconciliation) naming both persons by realm-qualified user key, SID or directory id; the gateway resolves them and replaces the stored keys. Remedy for a grant: revoke it and request it again for the bound identifier of the user (the SID or realm-qualified key). A grant with such a reference never opened data access, because data access also matches bound identifiers only.

### 4.ak4 Columns that a grant recorded as clear before they were protected

A column rule of a grant that says `Clear` carries the reason (`CONSENT_COLUMN_RULES.clear_origin`):

- **`RELEASE`:** the column was protected when the rule was written, and the author stated it in clear (consent manifest or access plan). The column stays in clear.
- **`SNAPSHOT`:** the column was not protected at that time. A mask override or classification that is added later masks the column, on every channel. Filters, sorting, grouping and aggregates on it are then refused like on any other masked column.
- **`NULL`:** the rule was stored without a reason: every row from before governance schema step `consent_column_rule_origin`, and every row a replica of an earlier version writes during a rolling upgrade. It counts as `SNAPSHOT`.

A release stands until the grant ends: changing the mask function of an override, or removing a classification and adding it again, does not change the reason of a rule. A classified column is in clear only under an active unmask grant or an effective `Unmasked` profile, whatever the rule says.

The schema step records `RELEASE` for existing rows only where the stored data proves it: a manifest grant that was never renewed, on a column whose table-wide mask override is not younger than the grant, without an earlier manifest grant for the same grantee, table and clear column from before that override. It cannot prove a release for access plan grants (stored without a source of their own), for renewed grants, and where the override was edited after the grant (only the time of the last edit is stored).

**Before the upgrade**, list the grants that name a column in clear which only a mask override protects (PostgreSQL and SQL Server, from version 3.4.0 on). `protected_since` is the last edit of the override; `covered_by_unmask_grant = 1` means that the grantee keeps the clear text through an unmask grant of its own:

```sql
SELECT c.id, c.grantee_type, c.grantee_sid, t.source_name, t.schema_name, t.table_name, tc.column_name,
       c.grant_source, c.renewal_count, c.valid_from, c.valid_to, p.protected_since,
       CASE WHEN EXISTS (
         SELECT 1 FROM CONSENTS u
         WHERE u.table_id = c.table_id AND u.grant_kind = 'UNMASK' AND u.effect = 'ALLOW' AND u.is_revoked = 0
           AND u.valid_from <= CURRENT_TIMESTAMP AND u.valid_to > CURRENT_TIMESTAMP
           AND u.grantee_type = c.grantee_type AND u.grantee_sid = c.grantee_sid
           AND (u.target_columns IS NULL OR u.target_columns = '[]' OR LOWER(u.target_columns) LIKE CONCAT('%"', LOWER(tc.column_name), '"%'))
       ) THEN 1 ELSE 0 END AS covered_by_unmask_grant
FROM CONSENTS c
JOIN CONSENT_COLUMN_RULES r ON r.consent_id = c.id AND r.access_level = 2
JOIN TABLES t ON t.id = c.table_id
JOIN TABLE_COLUMNS tc ON tc.table_id = c.table_id AND LOWER(tc.column_name) = LOWER(r.column_name)
JOIN (SELECT m.table_column_id, MAX(m.updated_at) AS protected_since FROM COLUMN_MASK_OVERRIDES m WHERE m.code IS NULL GROUP BY m.table_column_id) p
  ON p.table_column_id = tc.id
WHERE c.effect = 'ALLOW' AND c.grant_kind = 'DATA' AND c.is_revoked = 0 AND c.valid_to > CURRENT_TIMESTAMP
  AND NOT EXISTS (SELECT 1 FROM COLUMN_CLASSIFICATIONS cc WHERE cc.table_column_id = tc.id)
ORDER BY t.source_name, t.schema_name, t.table_name, tc.column_name, c.grantee_sid;
```

The query is read-only. An unmask grant of a group the grantee belongs to is not taken into account. Classified columns are not listed: they were masked before the upgrade as well. Pattern grants have no table; list the ones with a clear rule with `SELECT c.id, c.object_pattern, c.grantee_sid, r.column_name FROM CONSENTS c JOIN CONSENT_COLUMN_RULES r ON r.consent_id = c.id AND r.access_level = 2 WHERE c.object_pattern IS NOT NULL AND c.is_revoked = 0` and compare the columns with the overrides of the matching tables. After the upgrade, add `AND (r.clear_origin IS NULL OR r.clear_origin <> 'RELEASE')` to list what is masked now.

**Confirming a release.** Where the clear text is intended, request an unmask grant for the column (`POST /api/v1/consents/requests` with `kind` `UNMASK`, naming the grantee, the table and the column) and have it approved; this works before and after the upgrade. For a manifest grant, state the column anew: apply the manifest once with the column as `Mask` and then again with `Clear`. Applying an unchanged manifest again, restoring an older one or changing another part of the policy keeps the reason of the rule. Do not edit the rule rows.

**Finding the reason of a masked column.** The access explanation of the caller lists the reason `SNAPSHOT_CLEAR_MASKED` with the column. The grant list (`GET /api/v1/grants`) shows owners, reviewers, auditors and administrators `clearColumns` with the origin `RELEASE`, `SNAPSHOT` or `NOT_RECORDED` per column.

**Rolling upgrade.** A replica of the previous version ignores the reason and keeps the former behaviour until it is replaced; rules it writes count as `SNAPSHOT`. The versions do not reuse each other's cached decisions.

### 4.ak5 Staging limits of cross-source queries and data products after the upgrade

Joins between tables of one source are no longer computed by the source in a cross-source query or a data product load. Every table is read on its own, and `CrossSource:MaxStagedRowsPerTable` (default 50,000), `MaxTotalStagedRows` (200,000), `MaxStagedBytesPerTable` and `MaxTotalStagedBytes` apply to the tables, not to the joined result. A statement or product that stayed below the limits because its source returned only the join can fail with `ROW_LIMIT_EXCEEDED` or a byte limit. This also concerns products over a single source.

1. **Before the upgrade**, list the products and saved cross-source statements that join a large table, and compare the rows of each table that pass its own filters and row policies with the limits.
2. **Give the large table a smaller partner.** A table is read by the keys of a joined table when that one has a filter on its own columns (`WHERE r.name = 'EU'`) or an expected row count (`expected_rows`) of at most a tenth, the join is an inner join on two number columns or two text columns (on SQL Server also two `uniqueidentifier` columns), and there are at most `DynamicKeySet:MaxKeySetKeys` keys (2,000; for text without the `exact_compare` hint at most one batch, `MaxKeySetBatchSize`, 500). A table on the preserved side of a `LEFT` or `RIGHT JOIN` is always read whole.
3. **Otherwise** filter the large table itself, define a view with the join at the source and use the view, or raise the limits. The rows are held in memory of the replica; raise `DuckDbOlap:MemoryBudgetBytes` with them.
4. **After the upgrade**, load each product once and check its rows. A failed load keeps the previous result and marks the product stale; it is served while `MaxStaleness` allows it.

### 4.ak6 Grants created by access plans

An access plan (`POST /api/v1/governance/plans`, MCP `admin_plan_access`) creates one grant per principal with explicit column rules. Since this version a plan with a `rowFilter` is refused (`ACCESS_PLAN_ROW_FILTER_UNSUPPORTED`), when it is made and when a plan stored before the upgrade is applied, and so is a grant without columns (`ACCESS_PLAN_COLUMNS_REQUIRED`). To restrict rows, use the row scope of a consent or of an access profile.

Earlier versions accepted a `rowFilter` in a plan and did not apply it: the grant covers all rows of the table. An empty column map created a grant on all columns. The filter text is not stored with the grant or in the audit entry, so review the grants that came from plans and compare them with the request that led to the plan.

Such a grant has no grant source of its own: it is stored as `CONSENT_REQUEST` without a request id. A consent that was granted again after a failed declarative commit looks the same; the audit entry `GITOPS_CONSENT_APPLY` with the decision `RESTORED` names its id (`ConsentId`), the consent and the request it goes back to. List the active ones (PostgreSQL and SQL Server; on SQL Server write `SYSUTCDATETIME()` for `CURRENT_TIMESTAMP`, see [4.ak](#4ak-individual-grant-expiry-and-clamped-grants)); `column_rules = 0` means all columns:

```sql
SELECT c.id, c.grantee_type, c.grantee_sid, t.source_name, t.schema_name, t.table_name, c.valid_from, c.valid_to, c.renewal_count,
       (SELECT COUNT(*) FROM CONSENT_COLUMN_RULES r WHERE r.consent_id = c.id) AS column_rules
FROM CONSENTS c
JOIN TABLES t ON t.id = c.table_id
WHERE c.grant_source = 'CONSENT_REQUEST' AND c.consent_request_id IS NULL AND c.grant_kind = 'DATA' AND c.effect = 'ALLOW'
  AND c.is_revoked = 0 AND c.valid_to > CURRENT_TIMESTAMP
ORDER BY c.valid_from;
```

Each applied plan also has one audit event. Its `details_json` names the plan (`planId`), the reason and, per principal, the planned columns; `occurred_at` equals `valid_from` of the grants of that plan (a renewed grant starts at its renewal):

```sql
SELECT occurred_at, actor_sid, target_table, details_json
FROM AUDIT_LOG_ENTRIES
WHERE event_type = 'ADMIN_APPLY_ACCESS'
ORDER BY seq;
```

Both queries are read-only. Where the rows should have been restricted, revoke the grant and grant the access again with a row scope. Do not edit the grant rows: revocation writes the ledger record and the audit entry.

### 4.ak7 Unmask grants whose effect changed

Two kinds of unmask grants behave differently since this version. Review both before the upgrade; the queries run on PostgreSQL and SQL Server and are read-only.

**1. The grantee type does not fit the grantee.** An unmask grant applies only to the kind of grantee it names, like a data grant: `GROUP` to the members of the group, `USER` and `SERVICE_PRINCIPAL` to that identity. A grant for a group that was stored as `USER`, or the other way round, no longer shows clear text, and renewing it does not change that. The query finds references that are written like a group or a user of a realm, that belong to a group or user of the identity store, or that another grant names with the other type while the identity store does not know them. A Windows SID of a group that neither the identity store nor another grant knows cannot be recognised; compare the remaining `USER` grants with your directory.

```sql
SELECT u.id, u.grantee_type, u.grantee_sid, t.source_name, t.schema_name, t.table_name, u.target_columns, u.valid_from, u.valid_to
FROM CONSENTS u
JOIN TABLES t ON t.id = u.table_id
WHERE u.grant_kind = 'UNMASK' AND u.effect = 'ALLOW' AND u.is_revoked = 0 AND u.valid_to > CURRENT_TIMESTAMP
  AND ((u.grantee_type IN ('USER', 'SERVICE_PRINCIPAL')
        AND (u.grantee_sid LIKE 'realm:%' OR u.grantee_sid LIKE 'group:%'
             OR EXISTS (SELECT 1 FROM IDENTITY_GROUPS g WHERE g.object_sid = u.grantee_sid)
             OR (EXISTS (SELECT 1 FROM CONSENTS o WHERE o.grantee_type = 'GROUP' AND o.grantee_sid = u.grantee_sid)
                 AND NOT EXISTS (SELECT 1 FROM IDENTITY_USERS i WHERE i.object_sid = u.grantee_sid))))
    OR (u.grantee_type = 'GROUP'
        AND (u.grantee_sid LIKE '%|%'
             OR EXISTS (SELECT 1 FROM IDENTITY_USERS i WHERE i.object_sid = u.grantee_sid)
             OR (EXISTS (SELECT 1 FROM CONSENTS o WHERE o.grantee_type IN ('USER', 'SERVICE_PRINCIPAL') AND o.grantee_sid = u.grantee_sid)
                 AND NOT EXISTS (SELECT 1 FROM IDENTITY_GROUPS g WHERE g.object_sid = u.grantee_sid)))))
ORDER BY t.source_name, t.schema_name, t.table_name, u.grantee_sid;
```

Another grant with the other type is a hint, not a proof: one of the two is stored with the wrong type. Remedy: revoke the grant with the wrong type and request it again with the type of its grantee.

**2. The grant names no columns.** Such a grant covers the whole table. It now shows every column that only a mask override protects, whatever the shape of the data grant; before, only where the data grant named the column. This includes an override that was added after the grant in order to hide the column (`override_after_grant = 1`). Classified columns, denied columns and `CREDENTIALS` behave as before.

```sql
SELECT u.id, u.grantee_type, u.grantee_sid, t.source_name, t.schema_name, t.table_name, tc.column_name, u.valid_from, u.valid_to, p.protected_since,
       CASE WHEN p.protected_since > u.valid_from THEN 1 ELSE 0 END AS override_after_grant
FROM CONSENTS u
JOIN TABLES t ON t.id = u.table_id
JOIN TABLE_COLUMNS tc ON tc.table_id = u.table_id
JOIN (SELECT m.table_column_id, MAX(m.updated_at) AS protected_since FROM COLUMN_MASK_OVERRIDES m WHERE m.code IS NULL GROUP BY m.table_column_id) p
  ON p.table_column_id = tc.id
WHERE u.grant_kind = 'UNMASK' AND u.effect = 'ALLOW' AND u.is_revoked = 0 AND u.valid_to > CURRENT_TIMESTAMP
  AND (u.target_columns IS NULL OR u.target_columns = '[]')
  AND NOT EXISTS (SELECT 1 FROM COLUMN_CLASSIFICATIONS cc WHERE cc.table_column_id = tc.id)
ORDER BY t.source_name, t.schema_name, t.table_name, tc.column_name, u.grantee_sid;
```

`protected_since` is the last edit of the override. Where the column must stay masked for the grantee, revoke the grant and request one that names the intended columns. Do not edit the grant rows: revocation writes the ledger record and the audit entry.

### 4.ak8 Row filter values that do not fit the type of their column

The value of a row filter is compared with the type of the catalog column. A value that does not fit is refused when a grant or a consent manifest is saved. A stored value of that kind denies the table to the callers of the grant, also when other grants of the caller fit. The decision has the reason `ROW_POLICY_VALUE_TYPE`; the log names the table, the column and the grants, never the value.

| Column | Values that fit |
|---|---|
| Date | `yyyy-MM-dd`, `yyyyMMdd`, or a timestamp at midnight |
| Timestamp | an ISO 8601 text; an offset other than zero only for a column that holds an instant (`timestamptz`, `datetimeoffset`, `TIMESTAMP` of Databricks) |
| UUID | the form with four hyphens, without braces |
| Boolean | `true`, `false`, and the numbers 0 and 1 |
| Number | a number, also written as a text with a decimal point |
| Text | a text. A number only with `EQ` or `IN` in an allow grant: it selects the rows that hold exactly its text |

**A number on a text column needs attention before the upgrade.** Up to 3.4.0 the database decided how to compare them. SQL Server, DuckDB and Databricks converted the column, so `GTE 1000` compared numbers and `EQ 5` also found `005`. As a text, `10000` lies between `1000` and `1999`, and a grant that excludes `5` misses `005`. Therefore `LT`, `LTE`, `GT`, `GTE` and `NEQ` with a number, and any number in a deny grant, do not fit a text column. `EQ` and `IN` of an allow grant find only rows with exactly this text. Remedy: write the value as a text and check the result, or filter on a numeric column.

**Before the upgrade**, list the grants whose value does not fit (from version 3.4.0 on). PostgreSQL:

```sql
SELECT DISTINCT c.id, c.effect, t.source_name, t.schema_name, t.table_name, f.column_name, tc.data_type, f.operator, f.value_json
FROM CONSENT_ROW_FILTERS f
JOIN CONSENTS c ON c.id = f.consent_id AND c.is_revoked = 0 AND c.valid_to > CURRENT_TIMESTAMP
JOIN TABLES t ON t.id = c.table_id
JOIN TABLE_COLUMNS tc ON tc.table_id = t.id AND LOWER(tc.column_name) = LOWER(f.column_name)
CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(f.value_json::jsonb) = 'array' THEN f.value_json::jsonb ELSE jsonb_build_array(f.value_json::jsonb) END) AS v(e)
WHERE UPPER(f.value_source) = 'LITERAL' AND f.filter_type = 0 AND UPPER(f.operator) <> 'LIKE' AND jsonb_typeof(e) <> 'null'
  AND ((tc.data_type ~* 'date|timestamp' AND (jsonb_typeof(e) <> 'string'
          OR e #>> '{}' !~ '^(\d{8}|\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d{1,7})?(Z|[+-]\d{2}:\d{2})?)?)?)$'))
    OR (tc.data_type ~* '^date$' AND e #>> '{}' ~ '[T ]\d' AND e #>> '{}' !~ '[T ]00:00(:00(\.0+)?)?(Z|[+-]00:00)?$')
    OR (tc.data_type ~* 'date|timestamp' AND tc.data_type !~* 'offset|timestamptz|timestamp_ltz|with time zone|with local time zone'
          AND NOT (UPPER(t.source_type) = 'DATABRICKS' AND tc.data_type ~* '^timestamp$')
          AND e #>> '{}' ~ '\d[+-]\d{2}:\d{2}$' AND e #>> '{}' !~ '[+-]00:00$')
    OR (tc.data_type ~* 'uuid|uniqueidentifier' AND e #>> '{}' !~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$')
    OR (tc.data_type ~* '^(bit|bool|boolean)$' AND jsonb_typeof(e) = 'string' AND e #>> '{}' !~* '^\s*(true|false)\s*$')
    OR (tc.data_type ~* '^(tinyint|smallint|int|integer|bigint|decimal|numeric|number|money|float|real|double)' AND jsonb_typeof(e) = 'string'
          AND e #>> '{}' !~ '^[+-]?(\d+\.?\d*|\.\d+)$')
    OR (tc.data_type ~* 'char|text|string|clob' AND jsonb_typeof(e) = 'number' AND (UPPER(f.operator) NOT IN ('EQ', 'IN') OR c.effect = 'DENY')))
ORDER BY t.source_name, t.schema_name, t.table_name, f.column_name;
```

SQL Server:

```sql
SELECT DISTINCT c.id, c.effect, t.source_name, t.schema_name, t.table_name, f.column_name, tc.data_type, f.operator, f.value_json
FROM CONSENT_ROW_FILTERS f
JOIN CONSENTS c ON c.id = f.consent_id AND c.is_revoked = 0 AND c.valid_to > CURRENT_TIMESTAMP
JOIN TABLES t ON t.id = c.table_id
JOIN TABLE_COLUMNS tc ON tc.table_id = t.id AND LOWER(tc.column_name) = LOWER(f.column_name)
CROSS APPLY OPENJSON(CASE WHEN LEFT(LTRIM(f.value_json), 1) = '[' THEN f.value_json ELSE CONCAT('[', f.value_json, ']') END) v
WHERE UPPER(f.value_source) = 'LITERAL' AND f.filter_type = 0 AND UPPER(f.operator) <> 'LIKE' AND v.[type] <> 0
  AND (((LOWER(tc.data_type) LIKE '%date%' OR LOWER(tc.data_type) LIKE '%timestamp%') AND (v.[type] <> 1 OR TRY_CONVERT(datetimeoffset, REPLACE(v.[value], ' ', 'T')) IS NULL
          OR (v.[value] NOT LIKE REPLICATE('[0-9]', 8) AND v.[value] NOT LIKE '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
              AND v.[value] NOT LIKE '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ][0-9][0-9]:[0-9][0-9]%')))
    OR (LOWER(tc.data_type) = 'date' AND v.[value] LIKE '%[T ][0-9][0-9]:%' AND CAST(TRY_CONVERT(datetimeoffset, REPLACE(v.[value], ' ', 'T')) AS time) <> '00:00')
    OR ((LOWER(tc.data_type) LIKE '%date%' OR LOWER(tc.data_type) LIKE '%timestamp%') AND LOWER(tc.data_type) NOT LIKE '%offset%' AND LOWER(tc.data_type) NOT LIKE '%timestamptz%'
          AND LOWER(tc.data_type) NOT LIKE '%timestamp[_]ltz%' AND LOWER(tc.data_type) NOT LIKE '%with%time zone%' AND NOT (UPPER(t.source_type) = 'DATABRICKS' AND LOWER(tc.data_type) = 'timestamp')
          AND v.[value] LIKE '%[0-9][+-][0-9][0-9]:[0-9][0-9]' AND v.[value] NOT LIKE '%[+-]00:00')
    OR ((LOWER(tc.data_type) LIKE '%uuid%' OR LOWER(tc.data_type) LIKE '%uniqueidentifier%') AND (LEN(v.[value]) <> 36 OR TRY_CONVERT(uniqueidentifier, v.[value]) IS NULL))
    OR (LOWER(tc.data_type) IN ('bit', 'bool', 'boolean') AND v.[type] = 1 AND LOWER(LTRIM(RTRIM(v.[value]))) NOT IN ('true', 'false'))
    OR ((LOWER(tc.data_type) LIKE '%int' OR LOWER(tc.data_type) LIKE 'int%' OR LOWER(tc.data_type) LIKE 'dec%' OR LOWER(tc.data_type) LIKE 'num%' OR LOWER(tc.data_type) LIKE '%money' OR LOWER(tc.data_type) LIKE 'float%'
          OR LOWER(tc.data_type) LIKE 'real%' OR LOWER(tc.data_type) LIKE 'double%') AND v.[type] = 1 AND (v.[value] LIKE '%[^0-9.+-]%' OR TRY_CONVERT(decimal(38, 10), v.[value]) IS NULL))
    OR ((LOWER(tc.data_type) LIKE '%char%' OR LOWER(tc.data_type) LIKE '%text%' OR LOWER(tc.data_type) LIKE 'string%' OR LOWER(tc.data_type) LIKE '%clob%') AND v.[type] = 2
          AND (UPPER(f.operator) NOT IN ('EQ', 'IN') OR c.effect = 'DENY')))
ORDER BY t.source_name, t.schema_name, t.table_name, f.column_name;
```

Both queries are read-only. They list grants on a named table. They do not cover pattern grants and named row policies, and the PostgreSQL query does not find a date that does not exist (`2024-02-30`). Drop the condition on operator and effect in the last line to list the `EQ` and `IN` filters with a number on a text column too: they stay valid, but can select fewer rows than before.

**After the upgrade**, `GET /api/v1/admin/authz/migration-report` (GatewayAdmin) lists everything that denies a table, in `rowFilterValuesThatDoNotFit`: grants including pattern grants (`GRANT`), row policies that a grant uses with parameters (`GRANT_ROW_POLICY`), row policies of write rules (`WRITE_RULE`) and mandatory row policies (`ROW_POLICY`), each with its id, table and column. `rowFilterValuesTruncated` is true above 1000 entries. Correct a value by saving the grant or the policy again.

### 4.ak9 Reads that only the protection class allows

A table with the effective class `PUBLIC` is readable by every signed-in caller, a table with the class `INTERNAL` by every employee, without a grant ([F-GOV-13](features/f-gov-13-data-classification-and-pii-governance.md)). The gateway names and counts these reads. The access itself does not depend on the counting.

**What counts.** A read counts when the grants of the caller alone would deny it or would give less than the whole table (fewer rows or columns). The audit entry of the read then lists the reference `CLASS:<class>:<kind of caller>` in `grants`, next to the ids of partial grants. The entry of a procedure (`PROCEDURE_EXECUTE`) names the procedure as its target and lists the grants and references per table in `tableGrants`. `GET /api/v1/authz/subjects/{subject}/effective-access` shows the same reference as `allowedByClass`. The usage accounting stores one series per table, reference, channel and day; it holds no person. Reads without a usage record of the table are counted in this series only, so quotas and the other usage figures do not change: related tables of a GraphQL query, tables behind a procedure, aggregations over sources without SQL, stored sample rows, `changes since`, change events and webhooks, tables a write statement reads from, federated types, and accesses that Envoy or the Iceberg catalog let through. The metric `autheris.access.class_reads` has the labels `class`, `caller` and `channel`.

**The report.** `GET /api/v1/admin/authz/migration-report?section=class-reads` answers `GovernanceAdmin`, `GatewayAdmin` and `SecurityAuditor`. `days` sets the period (1 to 366, default 30), `limit` (at most 200) and `cursor` page it. One page looks at `limit` tables of the catalog and leaves out those that the class does not open, so a page can be empty: read on until `nextCursor` is `null`. The database sums the counts per page, but reads all class reads of the period for it: with 4,000 tables a page over 30 days takes well below a second, a page over a full year some seconds.

| Field | Meaning |
|---|---|
| `audience` | Number of employee groups, trusted tenants and trusted applications of the access policy |
| `totals` (first page) | All class reads of the period by kind of caller, also on tables that no longer exist |
| `readsWithoutTable` (first page) | Reads that were counted without their table because a replica held more than `Gateway:UsageAccounting:MaxSeries` series |
| `items[].class`, `container*`, `ownerGroup` | The effective class (the strictest of table and columns), and the governance domain or data product with its owner group. For a data product `containerName` is empty. |
| `items[].readers` | Who reads by the class: kind of caller, channels (`OTHER`: background work and everything without a channel of its own), number of reads, last day (UTC) |
| `countsSince` | The first day with stored counts, `null` before the first one. It is never older than `Gateway:UsageAccounting:RetentionDays`. A period that begins earlier shows nothing for the days before |
| `notCounted` | What the class opens and no count contains: `CATALOG_STATISTICS`, the values in the column statistics of the catalog |
| `items[].employeeGrantCoversCallersSeen` | `true` when all callers counted in the period are members of an employee group and the table has no open point. It speaks only of the callers seen and is no proof that nobody else reads the table |
| `items[].openPoints` | Why not, see below |
| `complete` | `false` for an auditor: the report then holds only the tables the catalog shows to this person, without hidden tables, totals and any note about the others |

| Kind of caller | Who | Reached by a grant to |
|---|---|---|
| `EMPLOYEE_GROUP` | Member of an employee group, also an application or agent that is a member | the employee groups |
| `EMPLOYEE_TENANT` | Employee known only by the tenant of the token | a group that holds these persons, for example a dynamic group of all members |
| `GUEST` | Guest account, also as a member of an employee group | a group for guests, or the person |
| `APPLICATION`, `AGENT` | Service principal; agent identity acting for itself (an agent acting for a user counts as the user) | its service principal or a group |
| `NO_GROUP` | Not an employee and without any directory group, for example a customer | nothing but the caller itself: no group exists |
| `OTHER` | Not an employee, with another group, or a caller whose groups are not known | the group that the audit entry leads to |

| Open point | What to do |
|---|---|
| `OTHER_CALLERS` | Find the callers in the audit log, see below, and decide who needs a grant |
| `HIDDEN_TABLE` | The table is hidden from discovery. Grants on a pattern never cover it; it needs a grant that names it |
| `NO_CONTAINER` | Assign the table to a governance domain, so that it has an owner who can decide |
| `NO_EMPLOYEE_GROUP` | Employees are recognised only by tenant or application. Create a group and add it to `Gateway:Governance:AccessPolicy:Internal:EmployeeGroupSids` |

**The persons.** Only the audit entry names the caller. For one table (PostgreSQL and SQL Server):

```sql
SELECT actor_sid, COUNT(*) AS reads, MAX(occurred_at) AS last_read
FROM AUDIT_LOG_ENTRIES
WHERE LOWER(target_table) = 'crm.public.price_list' AND decision = 'ALLOW'
  AND details_json LIKE '%"CLASS:%' AND details_json NOT LIKE '%"CLASS:%:EMPLOYEE_GROUP"%'
GROUP BY actor_sid
ORDER BY reads DESC;
```

**How to use it.** The report answers who would lose access if only grants opened a table. This version has no such setting: the class opens tables as before, and no step is required. To prepare, let the report cover a period that contains month-end and year-end jobs, clear the open points, and give callers outside the employee groups an ordinary grant where they need one. Grants to all employees are not part of the preparation: a member of a group cannot approve a grant to that group. Reads that a full grant covers no longer count. Lowering a class to `PUBLIC` or `INTERNAL` opens the table at once, whatever the report says.

**What the report cannot show.**

- Reads before `countsSince`, and reads on replicas that still run an older version.
- The values in the column statistics of the catalog (`notCounted`), and requests that the usage accounting does not meter.
- Callers who could read but did not. A table without `readers` is open all the same.
- Counts of the last seconds: every replica stores its counts every `Gateway:UsageAccounting:FlushIntervalSeconds`. A read counts for the container the table has now, not for the one it had then.
- Tables whose class was raised in the period. They are closed for these callers already and only part of `totals`.
- Callers with a grant on a metric of the table count as class reads, although they would keep the metric.

### 4.al Aggregation group-key refusal (AGGREGATE_QUERY details)

A governed aggregation that groups by a column whose type cannot be grouped is refused with the fixed `AGGREGATION_NOT_SUPPORTED` answer. Every refusal writes one Required-tier audit entry with event type `AGGREGATE_QUERY` and decision `DENY`. The details of that entry carry, in this order, `is_allowed`, `reasons`, `group_by`, `filter`, `refusal_reason` and `group_key_type_family`.

- **`refusal_reason`:** the fixed value `GROUP_KEY_TYPE_NOT_GROUPABLE`.
- **`group_key_type_family`:** the family of the first refused group key, one of the closed set below. It is never raw type text and never a column name. Only the first refused key is recorded.
- **`group_by`:** holds the column names exactly as the caller supplied them in the request. It is caller-supplied text, not schema data.
- **Audit only:** the family appears only in this entry. Responses, logs and metrics are identical for every family, so a caller cannot derive the type of a column from a response.
- **Precedence:** a request that also fails an access, mask, aggregate, filter or privacy check is refused with that error and its entry carries no `group_key_type_family`.

| `group_key_type_family` | Meaning |
|---|---|
| `json` | JSON document type |
| `xml` | XML document type |
| `spatial` | Geometry or geography type |
| `binary` | Binary type |
| `lob` | Large-object or legacy long-text type |
| `structured` | Array, map, struct, range or other composite type |
| `unknown` | The type is not on the allow-list and has no named family |

SIEM rule of thumb: alert on a sudden rise of `AGGREGATE_QUERY` DENY entries that carry `group_key_type_family`, per actor and table.

## 6. Pre-Schema-Change Impact Analysis (Downstream Consumers)

### 6.1 Objective
Before making breaking changes (dropping tables, renaming columns, modifying data types), assess the blast radius on dependent PowerBI/Tableau dashboards, Airflow/dbt ETL pipelines, and active API clients.

### 6.2 Procedure
Execute the `tableConsumers` GraphQL query for the target table:
```graphql
query CheckBreakingChangeRisk {
  tableConsumers(domain: "finance", schema: "dbo", tableName: "invoices", timeWindowDays: 30) {
    breakingChangeRisk # CRITICAL, HIGH, MEDIUM, LOW
    totalDownstreamCount
    activeReadersCount
    downstreamConsumers {
      id
      name
      type # Dashboard, Pipeline, ExternalService
      ownerTeam
      ownerEmail
    }
    recommendedMitigations
  }
}
```

Owners and administrators see the exact numbers. Other callers get the day of the last access, and `activeReadersCount: 0` with `suppressedSmallGroups: true` when one or two readers used the table.

### 6.3 Risk Response Matrix
- **`CRITICAL`**: Active dashboards/pipelines + high query volume. **Action:** Enforce minimum 14-day deprecation notice. Coordinate deployment windows with affected data owners. Provide temporary backward-compatibility views.
- **`HIGH`**: Downstream pipelines or dashboards depend on the table, but recent query activity is low. **Action:** Notify team leads of affected downstream systems before release.
- **`MEDIUM`**: Only external services or occasional queries detected. **Action:** Announce release in engineering channel.
- **`LOW`**: No active consumers or downstream dependencies. **Action:** Safe to proceed with schema migration.

---

## 7. Table Access Report (who queried a table)

### 7.1 Objective
Show which callers queried a table through the gateway in a time window, for example as one input for an audit or for the answer to a GDPR Art. 15 request. The report covers only accesses through this gateway. It is not a complete answer to such a request and makes no legal statement. The GraphQL field, the route and the option section keep their names (`gdprDataDisclosureReport`, `/api/v1/governance/gdpr/export-pdf`, `Gateway:GdprReport`).

### 7.2 Procedure
Execute the `gdprDataDisclosureReport` query for the table:
```graphql
query GetTableAccessReport {
  gdprDataDisclosureReport(
    domain: "healthcare"
    schema: "dbo"
    tableName: "patient_records"
    timeWindowDays: 365
  ) {
    targetTable
    totalAccessEvents
    sensitivityCategories
    legalBasisNotice
    disclosedRecipients {
      recipientSid
      recipientCategory # ServicePrincipal, InteractiveUser, DownstreamSystem
      purpose
      firstAccess
      lastAccess
      totalQueries
      accessedColumns
      maskingRuleApplied
    }
  }
}
```
`GET /api/v1/governance/gdpr/export-pdf` returns the same report as PDF.

The report lists the table-level audit entries of the table. SQL reads (WebSQL, Trino, REST data, Arrow, Parquet, async jobs, saved queries, MCP `query_sql`, metrics) write one `TABLE_QUERY` entry per accessed table next to their statement entry; cross-source statements write one source-read entry per table. Statement entries written before table-level entries existed name only their data source: when the evaluated window contains one, the report is marked incomplete (`isComplete: false`) with the reason in `incompletenessReasons`. A caller without authority over the table receives a partial report of their own accesses without sensitivity categories (also marked incomplete). An unknown table and a table the caller may not see answer with the same `NOT_FOUND` error.

---

## 8. Auditing Insecure Configurations in Production

### 8.1 Verification Rule
In production environments, all `danger_*` and `warn_*` flags must be strictly `false`.

### 8.2 Audit Check via CLI / K8s ConfigMap
```bash
# Verify ConfigMap does not contain active insecure flags
kubectl get configmap gql-gateway-config -n data-governance -o yaml | grep -E "(warn_|danger_)"

# Ensure no pods log insecure mode warnings
kubectl logs -l app=gql-gateway -n data-governance | grep -i "INSECURE GETTING-STARTED CONFIGURATION DETECTED"
```
If any pod logs `INSECURE GETTING-STARTED CONFIGURATION DETECTED` (the banner also lists the active bypasses), immediately file a Priority-1 security incident and revert the configuration.

---

## 9. Sizing & Capacity Planning

### 9.1 Before you size a deployment

The project publishes no throughput or latency figures for governed queries. Measure your own workload with the scripts in `benchmarks/load` (method: [Benchmark Protocol](../benchmarks/protocol/README.md)) on the hardware and data sources you will run, and size from that result.

### 9.2 Requirements for more than one replica

More than one replica requires `GovernanceDb:Provider = PostgreSql` (any other provider than PostgreSql or SqlServer fails startup) and, outside Development, `Caching:Redis:Enabled = true` for cluster-wide cache/epoch and token-revocation propagation. The PostgreSQL connection must use TLS with certificate verification (`SSL Mode=VerifyFull` or `VerifyCA`; DEP-7) and a dedicated account; apply the schema with `GovernanceDb:MigrationConnectionString` and give the runtime role only the rights it needs (INSERT/SELECT on `AUDIT_LOG_ENTRIES` plus `USAGE` on its sequence; no UPDATE/DELETE/TRUNCATE).

### 9.3 Runtime & Kestrel Concurrency Configuration

Configure ASP.NET Core Kestrel limits in `appsettings.json` under `Gateway:Hosting`:
```json
"Gateway": {
  "Hosting": {
    "MaxRequestBodySizeBytes": 2097152,
    "MaxConcurrentConnections": 10000,
    "MaxConcurrentUpgradedConnections": 2000,
    "AllowedHosts": [ "gateway.corp.example" ]
  }
}
```
* **Host allow-list (`Gateway:Hosting:AllowedHosts`):** Required outside Development; the gateway refuses to start when the list is empty or contains the bare wildcard `*`. Entries are an exact host (`gateway.corp.example`), `host:port` (that port only) or `*.suffix` (sub-domains only). The `Host` header (the forwarded host when `Gateway:ReverseProxy:Enabled` is true) must match an entry, otherwise the request is answered with `400`. `/health*` is exempt so probes that send the pod IP as `Host` keep working. The CSRF `Origin`/`Referer` check uses the same list (in addition to `Gateway:GraphQL:TrustedOrigins`); `Origin == Host` alone is not trusted. In Development an empty list accepts loopback names only (`localhost`, `127.0.0.1`, `[::1]`, `*.localhost`); other host names such as a compose service name must be listed. Helm: `gateway.allowedHosts` (defaults to the ingress hosts); environment variable form: `Gateway__Hosting__AllowedHosts__0`.
* **Garbage Collection:** Ensure Server GC is enabled in container runtime (`DOTNET_gcServer=1`).
* **Connection Pooling:** Set upstream database `MaxPoolSize` according to pod replica count to avoid exhausting database connection pools (`MaxPoolSize=100` per pod on typical setups); see section 9.5 for the source settings.
* **Redis Sizing:** Maintain an active connection pool with `abortConnect=false` and keep-alive pings enabled.


### 9.4 Sizing for 5,000 Named Users

Reference workload for planning: 5,000 named users (plus about 50 service principals), 10% concurrently active, 1 request per 10 seconds per active user (about 50 rps steady), a peak factor of 10 plus about 100 rps of agents, ETL and MCP, so a design peak of about 600 rps cluster-wide with about 2.5 tables per request; 20 to 50 group SIDs per token; 2,000 to 10,000 governed tables. This is the load to test for, not a measured capacity.

| Resource | Setting |
| :--- | :--- |
| Gateway replicas | At least 2 for availability, 3 to keep capacity during a rolling update. Start the load test with 4 vCPU / 8 GB per replica and adjust to the result. |
| Gateway memory | Keep `Caching:L1MemoryCache:SizeLimitMb` at 512 (it bounds the shared memory cache and the consent decision cache separately); leave headroom for buffered exports. |
| Governance database | PostgreSQL (or SQL Server) with the consent indexes of the baseline ([F-GOV-12](features/f-gov-12-multi-engine-governance-storage.md)). Default pool of 100 connections per replica; verify `replicas × pool ≤ max_connections − headroom`. Audit entries are written in batch commits instead of one round trip per row; measure the ceiling as described in section 4.aj.1. |
| Redis | Standalone or Redis Cluster (epoch reads are single-key and Cluster-safe). The staleness budget of epoch reads saves one round trip per request for non-sensitive tables. Enable AOF persistence (F-OPS-02). |
| Basic-auth clients | Set `Authentication:BasicAuth:MarkerKeyRef` so BI tools pay the password hash once per cluster, not once per replica. |
| Source databases | Size `Max Pool Size` per source as source capacity divided by the replica count; concurrency per node is bounded by the Interactive resource group (50). |
| Async jobs | Per-node limits apply (`MaxConcurrentJobs` etc., section 4.ag); raise them per node size and use a shared scratch volume when exports are common. |

Bounded in-process caches (BitFaster `ConcurrentLru`, eviction only produces a recomputation from the authoritative source):

| Cache | Bound |
| :--- | :--- |
| Mandatory row filter memo (virtual filters) | 50,000 entries; object patterns 10,000 |
| Repository table metadata (all engines) | 20,000 tables |
| Policy shape analysis | 20,000 rules |
| Compiled `sub_rule` delegates | 20,000 expressions |
| Governed SQL stage-1 analyses | 4,096 statements |
| Masking regular expressions | 2,000 patterns |

Validate a deployment with a load test at the design peak before go-live (ramp to 600 rps, then 1.5× for headroom) and watch, in this order: audit write latency, decision cache hit ratio, consent cache misses after epoch bumps, gateway memory, and thread-pool queue length.

### 9.5 Source Connection Tuning

Pool and timeout settings of a SQL data source come from `Gateway:DataSources:Configuration` (`Profiles:<source>`, falling back to `Defaults`) and are added to the source connection string when the connection is opened. **A keyword the connection string already sets always wins**, in any spelling (`Max Pool Size`, `max pool size`, `MaxPoolSize`).

| Setting | SQL Server | PostgreSQL | Oracle | Meaning |
| :--- | :--- | :--- | :--- | :--- |
| `MinPoolSize` | `Min Pool Size` | `Minimum Pool Size` | `Min Pool Size` | Pool minimum. Lowered to an explicit maximum of the connection string. |
| `MaxPoolSize` | `Max Pool Size` | `Maximum Pool Size` | `Max Pool Size` | Pool maximum per replica (driver default 100). Raised to an explicit minimum of the connection string. |
| `CommandTimeoutSeconds` | `Command Timeout` | `Command Timeout` | not applied | Driver default command timeout. Paths that set their own timeout keep it (governed reads use `Gateway:WebSql:ExecutionTimeoutSeconds`). |
| `QueryTimeoutSeconds` | | | | Overall deadline of a governed read, from connection open to the last row written to the client, including slow clients. Default 300, capped by `Ceilings:QueryTimeoutCeilingSeconds`. On expiry the reader is cancelled, the read transaction rolled back, and the caller gets `504 SQL_TIMEOUT` (MCP `QUERY_TIMEOUT`); a response already streaming is aborted. |

SQL Server connections also get `Pool Blocking Period=NeverBlock` unless the connection string sets it. With the driver default (`Auto`), one failed open makes every further open of the pool fail at once for 5 s, doubling up to 60 s, even after the server is back; `NeverBlock` lets the pool recover as soon as the source does.

Size `MaxPoolSize` as the source's connection budget divided by the replica count. Concurrency per replica is already bounded by the Interactive resource group (50) and `MaxConcurrentReadsPerUserAndTable` (4). A profile inherits each pool size it does not set from `Defaults`; startup fails when the resulting minimum of a profile exceeds its maximum (for example `Defaults:MaxPoolSize=10` with `Profiles:sales:MinPoolSize=20`). Every path that opens a source connection, CDC included, gets the profile of its source: the factory finds the source by its configuration entry, or by provider and connection string when the entry comes from a reloaded configuration snapshot; a connection string shared by two sources gets `Defaults`.

**Data source health.** The health report probes every enabled SQL data source (SQL Server, PostgreSQL, Oracle; not Databricks or HTTP sources) with `SELECT 1` through the governed connection factory. One probe is limited to 3 s, a result is reused for 10 s, and probes run single-flight per source, so evaluations never pile up on a hanging source. Data sources are shared by all replicas, so a failing source never fails readiness (see [the degradation model](#4ab-health-probes-and-the-degradation-model)): it is reported as `degraded`, the default data source (`Gateway:WebSql:DefaultDataSourceName`) as unhealthy after 3 consecutive failed probes (about 30 s), and its statements answer `503`. The component (`DataSources`, visible in the admin system health and in `autheris.health.component.healthy`) names the failing sources by their configured name only; host, connection string and driver message are logged (`Readiness probe of data source {DataSource} failed`). A login blocked by the SQL Server login breaker counts as a failed probe; the probe never bypasses the breaker.

**Broken SQL Server sessions.** SqlClient only discards a pooled connection after a fatal error (class 20 or higher). The gateway clears the pool of a SQL Server connection (`SqlConnection.ClearPool`: idle sessions are closed, sessions in use are discarded when they are returned, the next statement opens a new session) on every source path (WebSQL, REST, GraphQL, OData, procedures, Arrow export, CDC, the session pinning at open) when a statement or read fails with a fatal class (20 or higher), a transport or session error (`-1`, `2`, `53`, `64`, `121`, `232`, `233`, `596`, `10053`, `10054`, `10060`, `10061`, an I/O or socket exception) or on a connection that is no longer open. A command that timed out (`-2`), was cancelled (statement deadline, client abort: number 0, class 11 "Operation cancelled by user", or `3980`) or failed with "A severe error occurred on the current command" (number 0, class 11 to 19) on a session that is still open does **not** clear the pool: these are routine, and a cleared pool forces every caller of the source to log in again. Such a session can still be unusable. Every rental of a SQL Server session runs the ANSI pin and its verification first; when they fail (and the caller has not cancelled), the gateway clears the pool and retries the rental once with a fresh session, so a poisoned session is never handed out and the caller does not see the failure. When the retry fails as well, the caller gets the original error. The pool of one data source is cleared at most once every 5 s; a further clear within that interval is skipped (logged at Debug) and counted in `autheris.datasource.connection.evictions.suppressed`, and the next failure after the interval clears the pool again. Each eviction is logged as `SQL Server connection of data source {DataSource} removed from the pool ({Reason})` with error number, class, state, connection state and `ClientConnectionId` (no message, host or connection string) and counted in `autheris.datasource.connection.evictions`. A source with an eviction in the last 60 s is probed again at once and reported by the `DataSources` health component as `degraded: recent connection errors on data sources: <name>`; this never fails readiness on its own. A statement that fails without an eviction (for example a constraint violation) keeps its session pooled. Clearing the pool costs a new login for the idle sessions of that source (with NTLM or Kerberos one handshake each), so a source with a high eviction rate needs its connectivity checked first.

**Provider error diagnostics.** A WebSQL statement that fails with `SQL_PROVIDER_ERROR` (or another sanitized provider code) is logged as `WebSQL provider error on data source {DataSource}` with `ErrorNumber`, `ErrorSeverityClass`, `ErrorState`, `ProviderMessage` (the driver message), `InnerError` (type and message of the inner exception), `ProviderErrors` (SQL Server error list: number, class, state, procedure, line) and `ClientConnectionId`. Every value bound to the statement, quoted literals and echoed data values (`duplicate key value is (...)`, `value = ...`) are replaced by `[value]` in these fields, also when the statement binds a value of the caller (then the exception object itself is still not logged). The log redactor keeps `ProviderMessage` (other fields whose name ends in `Message` are replaced by `[redacted]`), because the value is already redacted; like every string field it is cut at 1024 characters. The client response stays the stable code with its fixed message.

**Login breaker and Kerberos.** After a rejected SQL Server login (a credential error: 18456, 18452, or a managed NTLM credential status) the factory refuses connections of that source for `Connections:<source>:LoginFailureCooldownSeconds` (300 s) without contacting the server. Server, database and transport states never open the breaker, also when the server adds `Login failed for user` to them: shutdown and startup (6005, 6006, 18451), database unavailable or failover (4060, 40613, 40197, 40501), broken connections and timeouts (233, 10053, 10054, 10060, -2, 53, 121) and every error of severity 20 or higher (full list in F-AUTH-04 3.7). A restart of the SQL Server therefore shows as failed probes and 503 responses until the server is back, never as `LoginBlocked`. Error 4060 does not block either: the login authenticated, but cannot open the database (missing, offline, or no user mapping); fix the database or its permissions. The block is lifted early when the credential files change: the Kerberos credential cache (`WindowsAuth:KerberosCachePath`, otherwise a `FILE:` `KRB5CCNAME`), the keytab and the NTLM user file. A sidecar that renews the ticket therefore ends the block at once. An expired ticket that fails before reaching the server (`KerberosNegotiation`) never opens the breaker. Use a keytab (`KerberosKeytabPath`) so the Kerberos library acquires new tickets itself.

*Troubleshooting a `LoginBlocked` source.* The Warning `SQL Server login failed ({Reason}); further connections of this data source are blocked for N s` names the error that opened the breaker (`LoginRejected, SqlNumber=18456`, `NtlmNegotiation, NtlmStatus=InvalidCredentials`). Fix the credentials first: every further attempt with bad credentials counts against the AD account. There is no admin endpoint to clear the block. It ends when the cool-down expires, at once when the data source configuration changes (connection string, `WindowsAuth` settings, `PasswordRef`), on the next open after a credential file changes (NTLM user file, keytab, Kerberos credential cache: rewriting or touching the file is enough), and when the replica restarts (the state is per replica). Once the block has ended, the first successful open clears it for good.

**Data product loads.** A product without `limits.maxRuntimeSeconds` runs at most 300 s per load (an explicit value up to the 900 s cap stays). Loads stop when the host shuts down.

**Writes.** REST row writes, GraphQL mutations and WebSQL DML keep the written rows locked until the commit. The write budget and the required outcome audit before the commit are bounded to 15 s (fixed); so is every wait for the process-wide audit append lock. On expiry the write is rolled back and the caller gets 503: a slow governance database never holds source locks, and no write commits without its audit record.

**Metrics.** Prometheus and OTLP export:

| Metric | Content |
| :--- | :--- |
| `autheris.sqlclient.pool{counter}` | Microsoft.Data.SqlClient pool counters (10 s sample): `active-hard-connections`, `number-of-pooled-connections`, `number-of-free-connections`, `number-of-stasis-connections`, `number-of-active-connection-pools`, `hard-connects` and `hard-disconnects` per interval, and the other pool counters. |
| `autheris.datasource.reachable{data_source}` | 1 when the last health probe of the source succeeded, 0 when it failed. |
| `autheris.health.component.healthy{component}` | 1 when the last periodic health evaluation (every 15 s) found the component healthy, 0 otherwise. See [the degradation model](#4ab-health-probes-and-the-degradation-model). |
| `autheris.datasource.connection.evictions{data_source,reason}` | SQL Server source connections whose pool was cleared after an error that leaves the session unusable; `reason` is `severe_error`, `timeout`, `connection_broken`, `probe_failed` (the session failed the pin and verification of a rental) or `sspi_failed` (managed NTLM could not build the login token, see 9.6). |
| `autheris.datasource.connection.evictions.suppressed{data_source,reason}` | Pool clears skipped because the pool of the source was cleared less than 5 s before. |
| `System.Runtime` meter | GC heap size and collections, GC pause time, thread pool queue length and thread count, lock contention, exceptions. |

The `Npgsql` meter is not exported because its pool name tag defaults to the connection string.

**A source connection hangs.** Before restarting the pod, collect:
1. Logs: `Timeout expired` together with `max pool size`, `ResourceGroupTimeout` / `ResourceGroupQueueFull`, `SQL Server login failed`, `Readiness probe of data source`, `SQL_TIMEOUT`, `The audit store did not accept the record in time`, `removed from the pool`, and `WebSQL provider error` (its `ProviderMessage` and `ProviderErrors` fields).
2. Metrics: `autheris.sqlclient.pool{counter="number-of-free-connections"}` at 0 with `active-hard-connections` at the pool maximum means the pool is exhausted; `autheris.datasource.reachable` per source; thread pool queue length.
3. On SQL Server, for the gateway login: `sys.dm_exec_requests` (`wait_type`, `blocking_session_id`; `ASYNC_NETWORK_IO` means a slow client), `sys.dm_exec_sessions.open_transaction_count`, `sys.dm_tran_locks`. `SESSION_CONTEXT(N'autheris.user_sid')` names the caller of a session.
4. Optional: `dotnet-counters monitor -p 1 System.Runtime Microsoft.Data.SqlClient.EventSource` and `dotnet-dump collect` from an ephemeral debug container.

### 9.6 Managed NTLM failures (`GenClientContext`)

A SQL Server source with `WindowsAuth:Mode = Ntlm` and managed NTLM (log line `authentication path: Integrated-ManagedNtlm`) builds the NTLM tokens in the gateway process (`NegotiateAuthentication`, `System.Net.Security.UseManagedNtlm`). When a token cannot be built, SqlClient fails the open with an SSPI error (`procedure=GenClientContext`, number 0, class 11). This is a client-side failure: the server never judged the login. A wrong password or a locked account returns `18456`, and a missing channel binding under Extended Protection returns `18452`.

SqlClient compares the provider of a pool key by reference, so the gateway uses one provider per source configuration (connection string, domain, user, password, SPN, channel binding setting). All opens of a source share one SqlClient pool, and an idle pooled session is reused without a new NTLM login. A rotated password (or another changed setting) gives a new provider and a new pool; the old pool's idle sessions are closed by SqlClient within 2 to 8 minutes.

**What the log shows.** The readiness probe warning (`Readiness probe of data source ... failed`) and the provider error log (`WebSQL provider error ...`) carry these fields:

| Field | Content |
| :--- | :--- |
| `WindowsAuthFailureCategory` | `NtlmNegotiation` for a managed NTLM token failure (`KerberosNegotiation`, `GssapiUnavailable`, `LoginRejected`, `LoginBlocked` for the other cases). |
| `NtlmStep` | `negotiate` (first token) or `challenge` (answer to the server challenge). |
| `NtlmStatus` | The `NegotiateAuthenticationStatusCode` when the step returned one, for example `InvalidToken`, `UnknownCredentials`, `QopNotSupported`. |
| `NtlmExceptionType` / `NtlmExceptionMessage` | The exception the step threw, and its message: at most 300 characters, scrubbed of secrets. |

**Self-healing.** On such a failure, the pool of the connection is cleared (at most once every 5 s per source). The clear is counted in `autheris.datasource.connection.evictions{reason="sspi_failed"}`, and the `DataSources` health component reports the source as degraded. When this clear ran (it was not skipped by the 5 s interval), the source's provider is dropped as well, so the next open starts with a new provider and a new pool. The login itself is not retried, and the login circuit breaker stays in force.

**Before restarting the pod**, collect:
1. The fields above from several failing probes of every affected source. Note whether the step and status are the same for all sources.
2. A connection from a second process (another pod) with the same account. If it fails too, the cause is outside the gateway process.
3. Optional: channel binding test. Set `DataSources:Connections:<name>:WindowsAuth:DisableChannelBinding=true` on one affected source and restart only that configuration (or roll one replica). If the source works afterwards, channel binding is involved. If the server enforces Extended Protection, the login fails with `18452` instead of `GenClientContext`, which also shows that the token itself can be built. The switch weakens Extended Protection and logs a warning at startup. Use it for diagnosis only and remove it again.
4. Report the fields and the result of steps 2 and 3 in the issue before restarting.

## 10. CDC Webhook Subscriptions: Key Provisioning and Rotation

CDC webhook delivery is enabled by default (`Gateway:Events:CdcWebhooks:Enabled`; changing it requires a restart, the registration-time value is the only one that counts). Subscription signing secrets and custom header values are stored encrypted (AES-256-GCM) with a key-encryption key (KEK):

* **Provisioning:** provide the secret `cdc-webhook-kek` of at least 32 bytes through the configured secret provider (environment variable `CDC_WEBHOOK_KEK`, a mounted `file:` secret or the vault). Without it, outside Development, `POST /api/v1/cdc/subscriptions` answers `503 CDC_SECRET_STORE_UNAVAILABLE` and the gateway logs a startup warning. Subscriptions are also rejected with `400 CDC_SECRET_REQUIRED` unless they carry a signing secret of 32 to 512 characters.
* **Rotation:** v1 ciphertexts carry no key id. Provision the new KEK, restart the gateway, then delete and re-create every subscription (existing ones can no longer be decrypted and their deliveries are dead-lettered). All replicas must use the same KEK.
* **Creator snapshot:** a subscription delivers events as the principal that created it (roles and groups are frozen at creation, `Gateway:Events:CdcWebhooks:CreatorSnapshotMaxAgeDays`, default 90, then delivery stops). Delete and re-create it after the creator's group membership changes.

### 10.1 Datasource Secrets: Key Provisioning and Git-Sync Files

Credentials of HTTP datasources (registration, OpenAPI ingestion, access planning) are stored in the governance database table `datasource_secrets` (`dbo.DATASOURCE_SECRETS` on SQL Server), so they survive restarts and are visible to every replica. Rows hold AES-256-GCM ciphertext only: the stored blob is `nonce[12] | tag[16] | ciphertext`, the key is derived with HKDF-SHA256 from the operator secret below, and the canonical secret reference is the authenticated data, so a row copied to another reference fails authentication. Every row records the id of the key that encrypted it (`kek_id`). The registration paths never overwrite an existing reference; values are replaced only through `PUT /api/v1/catalog/secrets` (below). Database dumps and backups contain ciphertext only.

* **Provisioning the key-encryption key:** provide the secret `datasource-secret-kek` of at least 32 bytes through the configured secret provider (environment variable `DATASOURCE_SECRET_KEK`, a mounted `file:` secret or the vault). Generate it with at least 256 bits of CSPRNG output, for example `openssl rand -base64 48`. Store it outside the governance database and its backups, and never reuse the database password or another secret as key. A low-entropy key can be brute-forced offline from a database dump, so the 32-byte minimum is a floor and not a guarantee.
* **Fail-closed behaviour:** outside Development, without a usable key (missing, shorter than 32 bytes, or neither the primary nor the secondary key names the row's key id) registering or resolving a stored datasource secret fails with a generic "Datasource secret storage is unavailable." error and nothing is written. Decryption only ever tries the key whose id the row names. Looking up a reference that has no row never needs the key. Development without a key keeps secrets process-local and logs one warning.
* **Replacing a secret (#1936):** `PUT /api/v1/catalog/secrets` with `If-Match` replaces the value of an existing reference in place (registration, OpenAPI ingestion, access planning and server-managed plugin secrets; F-API-04 5.4, F-EXT-02 3.4.1). Send it with `?dryRun=true` first to learn the current `etag`. Authorization follows the owner path of the reference: `GovernanceAdmin` (`OpenApiPublish` for OpenAPI-ingestion references) or the owner group of the governance domain named like the reference's domain. The replaced value stays encrypted in `previous_ciphertext` (governance step 0007) for 24 hours; `{"secretRef": "...", "rollback": true}` with `If-Match` restores it. The maintenance job (below) purges expired previous values. Every write is audited (`SECRET_WRITTEN`) fail closed before it happens. Datasource secrets are never created through this route, and their values are never returned.
* **Propagation:** the replacing replica drops its cached value and the OAuth2 tokens acquired with it at once and publishes the reference (never the value) on the event bus channel `autheris:secrets:invalidate`. With Redis every other replica does the same on receipt; a lost message, or a deployment without Redis, is bounded by the per-replica cache lifetime of 30 seconds. A restored Redis connection clears these caches. ETags change with every write and with every re-encryption.
* **Key rotation (#1936):** two read-only keys support a rotation, each at least 32 bytes and provided like the primary key (environment variable, a mounted `file:` secret or the vault). The **secondary** key `datasource-secret-kek-secondary` (`DATASOURCE_SECRET_KEK_SECONDARY`) stages the next key: rows under it are readable but never re-encrypted. The **previous** key `datasource-secret-kek-previous` (`DATASOURCE_SECRET_KEK_PREVIOUS`) is the key being rotated out: rows under it are readable and the maintenance job moves them to the primary key. New values are always encrypted under the primary key. All keys are re-read every 60 seconds, so a rotated mount or vault value takes effect without a restart (an environment variable needs a restart). Because only rows under the previous key move, a replica that still runs with the staged configuration during the swap never moves rows back to the old key. Rotate in this order:
  1. Generate the new key. Configure it as **secondary** on every replica, keeping the old key as primary. Wait until every replica runs with it (rollout finished, plus 60 seconds for mounted keys). Record the id of the old key: `SELECT DISTINCT kek_id FROM datasource_secrets` (`dbo.DATASOURCE_SECRETS` on SQL Server) returns it while no row is under the new key yet.
  2. Swap: configure the new key as **primary**, the old key as **previous** and remove the secondary key on every replica. A replica on the old configuration can still read rows written under the new key, because it has the new key as secondary, and leaves them under the new key.
  3. The maintenance job re-encrypts every row, and every retained previous value, that is under the previous key. It runs every 5 minutes (the first pass 1 minute after start) on one replica under the cluster lease `datasource-secrets:maintenance`; without a reachable cluster state store each replica runs it. Every row change is a compare-and-replace. Watch the log: `DatasourceSecretMaintenance: re-encrypted N secret(s) under the primary key <key id> ...; complete: True` marks the end. Check that `<key id>` is **not** the old key id recorded in step 1: a line naming the old key id comes from a replica that has not been swapped yet. A warning `... are under the secondary key-encryption key and were not moved ...` means a replica still runs with the staged configuration, or the old key was configured as secondary instead of previous. A warning `... are under a key that is neither the primary, the secondary nor the previous ...` lists rows that stay unreadable until their key is configured as previous.
  4. Before removing the previous key, confirm in the database that no row is left under the old key id: `SELECT COUNT(*) FROM datasource_secrets WHERE kek_id = '<old key id>' OR previous_kek_id = '<old key id>'` must return 0 (and there are no unreadable rows). Then remove the previous key. Rows under an unknown key fail closed.

  Do not remove the old key before step 3 has completed for the new key id. Losing both keys makes the rows unreadable; the affected datasources must then be re-registered or their secrets replaced by an administrator. Back up the keys separately from the database.
* **Mounted secret files:** `file:` references and the mounted Git-sync and plugin secrets (`_gitsync`, `_plugin`) are read on every resolution and never cached, so a Kubernetes Secret update (the kubelet swaps the `..data` link atomically, usually within a minute) applies without a restart. Mount the Secret as a volume directory, never with `subPath`: `subPath` mounts are not updated by the kubelet. Other operator keys that a service reads once at start (for example signing and HMAC keys) still need a restart; their rotation is described in their own sections.
* **Git-sync secrets:** references of the form `datasource:{domain}:_gitsync:{source}:{key}` are never stored in the database and cannot be set or bound through the API. They resolve only from files mounted at `/run/secrets/autheris-datasource/{domain}/{source}/{key}`. `{domain}` and `{key}` use `[a-z0-9_-]` (the key must start with a letter or digit), `{source}` is the Git source name and must match `[a-z][a-z0-9_-]{0,62}`: a source name with other characters (for example dots) never resolves. File and directory names must be lowercase. Trailing newlines are trimmed, files over 16 KiB or empty files are rejected, and symlinks must stay inside the mount (Kubernetes projected-volume `..data` links work). In Kubernetes mount a Secret volume at `/run/secrets/autheris-datasource` with `items[].path: acme/weather/api-key`. A confidential `oauth2_password` source needs a second file next to the password: `{key}-client-secret` holds the client secret (for example `acme/crm/idp` and `acme/crm/idp-client-secret`).

* **Plugin secrets (#1935):** HTTP plugin tables reference secrets in two reserved namespaces. Mounted files use
  `datasource:{domain}:_plugin:{source}:{key}` and resolve from `/run/secrets/autheris-datasource/{domain}/_plugin/{source}/{key}` (same
  file rules as Git-sync secrets; in Kubernetes `items[].path: acme/_plugin/weather/api-key`). They are read on every use, so a Secret
  update (atomic `..data` swap) applies without a restart. Server-managed plugin secrets use `datasource:{domain}:_pluginstore:{source}:{key}`
  and are rows of `datasource_secrets` like every datasource secret (same key-encryption key and ciphertext format). Unlike other
  datasource secrets they can be replaced in place: `PUT /api/v1/catalog/secrets` with `If-Match` (F-EXT-02 3.4.1), audited as
  `SECRET_WRITTEN` (`refKind: pluginStore`) before the write. Each replica caches a resolved value for at most 30 seconds. Replacing,
  rollback and key rotation work as for every stored datasource secret (above).

## 11. Usage Accounting Retention, Purge & Erasure

Usage accounting is configured under `Gateway:UsageAccounting` (`Enabled`, `FlushIntervalSeconds`, `MaxBuckets`, `IncludeGroupPrefixes`, `BillingGroups`, `GroupDisplayNames`, `RetentionDays`, `PurgeBatchSize`, `DefaultPageSize`, `MaxReportRangeDays`, `FailOpenOnStoreFailure`).

* **Retention & automated purge:** daily aggregated rows older than `Gateway:UsageAccounting:RetentionDays` are purged in bounded batches (`Gateway:UsageAccounting:PurgeBatchSize`) by the background usage flush worker without holding long table locks.
* **Channels:** every SQL read records one usage fact per accessed table (queries counted once per table; the delivered rows, the admitted cost and the source statistics once per statement, on the first table), unless the calling channel records its own (OData, GraphQL and bulk-stream reads). Quotas on rows, queries and cost therefore apply to REST data, WebSQL, Trino, Arrow, Parquet, async jobs, saved queries, metrics and MCP reads as well. A table or data source id longer than 128 characters is stored shortened with a digest suffix.
* **User erasure (GDPR Art. 17):** `GatewayAdmin` callers can erase a user's stored usage attribution records via `DELETE /api/v1/usage/users/{userSid}`. Every erasure and every administrative report read is fail-closed audited (`USAGE_DATA_ERASED` / `USAGE_REPORT_READ`) before returning `204`/`200` (`503 USAGE_AUDIT_UNAVAILABLE` if the audit sink fails).

## 12. HA Checklist (more than one replica)

The Helm chart refuses to render a release with `replicaCount` above 1 or `autoscaling.enabled=true` unless the items marked "guard" are configured; the guard does not depend on `gateway.production.enforceRequiredSettings`. The messages name the values path only.

* **Redis (guard):** `gateway.redis.enabled=true` with `gateway.redis.existingSecret` and `gateway.redis.configurationSecretKey` set. Shared state, token revocation and rate limits need it; without Redis each replica decides on its own.
* **Async results (guard):** a result is held by the replica that ran the query. Either mount a dedicated ReadWriteMany claim with `highAvailability.sharedScratch.existingClaim` (recommended: it serves API clients that keep no cookies), or keep `highAvailability.sessionAffinity.enabled=true` (the default). Affinity (Service `ClientIP` plus a Secure, HttpOnly sticky cookie `autheris_affinity` on Traefik or nginx) is a performance hint only: it covers cookie-bearing clients, correctness and security never depend on it. Behind a proxy or NAT all clients share one source IP, which can skew load. The shared claim must be dedicated to this release, not shared with other workloads. All gateway pods run as one UID with `fsGroup` 10001, so result separation relies on the job owner check, not on file permissions. The migration job never mounts the claim.
* **Git sync:** the apply lock is per process and the commit order is persisted across instances; a short non-atomic window between two instances is accepted. Run one serialised applier, for example a CI concurrency group.
* **Audit anchor:** the anchor file always lives on a persistent volume claim, which must be ReadWriteMany with more than one replica. Set `gateway.audit.anchor.persistentVolumeClaim.existingClaim`, or set a signer key (`gateway.audit.anchor.signerKey`, recommended) without it and the chart creates the claim `<fullname>-audit-anchor` from `gateway.audit.anchor.persistentVolumeClaim.create` (kept on uninstall). That claim requests ReadWriteMany: set `create.storageClassName` to a storage class that supports it (many cluster default classes only offer ReadWriteOnce, and the claim then stays Pending). A signer never replaces the claim.
* **Datasource secrets:** stored in the governance database (section 10.1), visible to every replica; every replica needs the same `datasource-secret-kek` (and, during a rotation, the same secondary or previous key). A replaced value reaches the other replicas through the Redis channel `autheris:secrets:invalidate` at once, or within the 30-second cache lifetime without Redis or when a message is lost. Key re-encryption runs on one replica under a cluster lease.
* **HTTP plugins:** the plugin DLLs and `Gateway:Plugins:TrustedPluginHashes` must be identical on every pod (image or read-only
  volume); Git-sync plan and apply need the plugin loaded on the replica that applies. Mounted plugin secrets must be mounted on every
  pod; server-managed plugin secrets are shared through the governance database (every replica needs the same `datasource-secret-kek`)
  and a replaced value reaches every replica within 30 seconds (at once with Redis). The plugin bulkhead and `maxConcurrentCalls` count per replica.
* **Per-replica state that stays per replica:** Trino and WebSQL statement sessions (polled through `nextUri`) live in the memory of the replica that started them, and async job queues run per replica (results: see "Async results" above). The shared state holds only statement metadata (state, owner, columns, timing, error), never result rows: status, cancel and polls of a still running statement work on every replica, but a poll of a finished statement with rows on another replica answers a failed statement with `WEBSQL_RESULT_NODE_LOCAL`; clients without affinity re-run the statement. Concurrency limits count per replica: `DataSources:MaxConcurrentReadsPerUserAndTable`, the tier `MaxConcurrentQueries` and `DuckDbOlap:MaxConcurrentQueries` allow up to the configured value on each replica, so the cluster-wide ceiling is the value times the replica count. Size them per replica.

### 12.1 Runtime peer detection

The declared topology (`HighAvailability:Replicas`, `HighAvailability:MultiNodeClusterMode`) only drives the start-up checks above. Independently of it, every replica writes a heartbeat row into the governance database (`cluster_nodes`, governance step 0006) every 10 s and reads the other rows seen within the last 30 s. All times are database time.

* **With Redis** (`Caching:Redis:Enabled=true`) more replicas are expected; the detection only reports the live count.
* **Without Redis** every replica would keep its own token revocation, lockout, rate limits, idempotency keys and leases. A single extra replica is tolerated while it overlaps this one for at most `HighAvailability:TerminationGracePeriodSeconds` + 5 minutes + 30 s: a rolling update (`maxSurge: 1`) runs the old and the new pod side by side until the old one has terminated. Longer overlap is a **topology conflict**, and so is a start next to two or more live replicas.
* **Fail closed:** outside Development a replica that finds a conflict at start evaluates the topology again once per heartbeat for one liveness window (30 s, rows of recently stopped replicas drop out because they are no longer refreshed) and aborts the start only if the conflict persists (`Cluster topology conflict: ...`); the abort therefore comes about 31 s after the start of a real multi-replica conflict. A conflict found later makes every request except `/health/*` and `/metrics` answer `503 CLUSTER_TOPOLOGY_CONFLICT` (`Retry-After: 30`) until the extra replicas are gone; readiness stays unchanged because the condition is not pod-local. In Development the conflict is logged and reported only.
* **Outages:** a heartbeat that fails (governance database unreachable, or the runtime role lacks privileges on `cluster_nodes`: re-run the app role grant script after the migration) keeps the last verdict and marks the `ClusterTopology` component degraded; it never raises or clears a conflict.
* **Signals:** the gauges `autheris_cluster_live_nodes` and `autheris_cluster_topology_conflict` (Prometheus: `autheris_metrics_autheris_cluster_live_nodes`, `autheris_metrics_autheris_cluster_topology_conflict`), the health component `ClusterTopology` (the `AutherisDependencyDegraded` alert fires for it), and a critical log line on the transition. A graceful stop removes the own row; a crashed replica's row expires after 30 s, rows not seen for 10 minutes are deleted.
* **Fix:** enable Redis on every replica (and the shared Data Protection key ring, see 4.ai), or run a single replica.

### 12.2 Cluster-wide background work

Periodic jobs that act on shared data run once per cluster under a fenced lease in the cluster state store (with Redis; without Redis the lease is per process and there is only one replica): product schedules and idle drops, the owner grant reconcile (section 4.ak0), Unity Catalog provisioning, CDC stream retention, CDC producers and custom query pollers (one lease per table or poller), the catalog change indexer (one sweep per trigger, lease `catalog:change-indexer`; it sweeps without the lease when Redis is unreachable because the sweep is idempotent and serialized in the database) and the audit chain verification (section 4.x). The audit retention purge also runs under a fenced lease; grant expiry and the pattern coverage monitor take an unfenced cluster lock per run; the governance retention runs on every replica (idempotent deletes); webhook delivery coordinates through database claims on the outbox. The datasource secret maintenance (key re-encryption and purge of expired previous values, section 10.1) runs under the lease `datasource-secrets:maintenance` and without the lease when the store is unreachable (compare-and-replace per row). The remaining background services are per replica by design (caches, warm-up, health monitoring, flushing the replica's own usage counters).

## 13. Upgrading to the single governance domain

Autheris has one governance domain per deployment: there is no tenant dimension in the governance schema, the API, tokens, cursors or configuration. A release that contains governance schema step `0004` converts an existing deployment. Plan the upgrade as a full stop-and-start: old and new replicas cannot run side by side.

### 13.1 Before the upgrade

1. **Remove the former tenancy keys.** Every key below fails startup in every environment, and the error names the replacement:

   | Removed key | Replacement |
   |---|---|
   | `Gateway:Tenancy:*`, `Gateway:TenantIsolation:*` | none; delete the sections |
   | `Gateway:Authentication:ForwardAuth:{TenantHeader,TrustUpstreamTenant,AllowedTenantIds}` | none; the upstream proxy is the admission authority |
   | `Gateway:Authentication:BasicAuth:Users:*:TenantId` | none |
   | `Authentication:Realms:Realms:*:{FixedTenantId,TenantClaimName,TenantClaimMapping}` | `Authentication:Realms:Realms:*:Admission:{ClaimName,AllowedValues}` where a realm must admit only some directories or customers |
   | `Gateway:Federation:TenantHeaderName` | none; subgraph requests carry no tenant header |
   | `Gateway:DataSources:{RequireTenantColumn,TenantColumnExemptTables}` | none; express row restrictions as per-table row filters (13.4) |
   | `Gateway:DataSources:Connections:*:Databricks:Auth:{Tenants,FallbackToGlobalPrincipal}` | configure the principal on `Databricks:Auth` |
   | `Gateway:WebSql:{TenantDataSourceAllowlist,TenantDataSourceAllowlistMode}` | `Gateway:DataSources:Allowlist` |
   | `Gateway:Webhooks:Subscriptions:*:{TenantId,IsClusterWide}` | `Gateway:Webhooks:Subscriptions:*:IncludePlatformEvents` for platform events |
   | `Gateway:Catalog:SharedTables` | none; every cataloged table is in scope |
   | `Gateway:UsageAccounting:Quotas:*:Tenant`, `Gateway:UsageAccounting:InitialTariffs:*:TenantId` | quota scope `Global`; a tariff applies to the whole domain |
   | `Gateway:CustomQueryPoller:Pollers:*:{TenantColumn,OwnerTenantId}` | none |
   | `Gateway:Telemetry:IncludeTenant`, `Gateway:Telemetry:Metrics:IncludeTenant` | none; telemetry carries no tenant attribute |
   | `Gateway:AsyncJobs:MaxConcurrentJobsPerTenant`, `Gateway:AsyncJobs:MaxQueuedJobsPerTenant` | `Gateway:AsyncJobs:MaxConcurrentJobs`, `Gateway:AsyncJobs:MaxQueuedJobs` |
   | `Gateway:ResourceGroups:{MaxConcurrentPerTenant,MaxConcurrentPerTenantPercent}` | the tier `MaxConcurrency` |
   | `Gateway:ResourceGroups:MaxPersistentConnectionsPerTenant` | `Gateway:ResourceGroups:MaxPersistentConnections` |
   | `Gateway:GraphQL:MaxSubscriptionsPerTenant` | `Gateway:GraphQL:MaxSubscriptions` |
   | `Gateway:DuckDbOlap:MaxConcurrentQueriesPerTenant` | `Gateway:DuckDbOlap:MaxConcurrentQueries` |
   | `Docs:Quota:MaxDocumentsPerTenant`, `Docs:Quota:MaxBytesPerTenant` | `Docs:Quota:MaxDocuments`, `Docs:Quota:MaxBytes` |

   The former per-tenant limits are now global limits for the whole deployment; size them for all callers together. A workforce realm and a customer realm (Entra External ID, Azure AD B2C, Customer) configured together additionally need `Authentication:Realms:AllowMixedAudiences=true`; both then share the one governance domain.
2. **Remap roles in the identity provider.** `GatewayAdmin` replaces `ClusterAdmin` and `TenantAdmin`. The names `TenantAdmin`, `PlatformAdmin` and `ClusterAdmin` stay accepted as aliases of `GatewayAdmin`, so existing app roles keep working, but a former tenant administrator now administers the whole deployment: review who holds these roles. `GatewayAdmin` implies neither `GovernanceAdmin` nor the filter, caller-attribute, data-product, deputy-sync or consent-reviewer roles. Prefixed role values (`<tenant>:Role`) grant nothing; issue `DataProductAdmin`, `DataProductSync`, `DeputySync` and every other role unprefixed. Step `0004` rewrites `ClusterAdmin` and `TenantAdmin` entries of `FUNCTIONAL_RIGHT_MAPPINGS` to `GatewayAdmin`.
3. **Clients.** A request with an `X-Tenant-ID` header is rejected with 400 `TENANT_HEADER_NOT_SUPPORTED` (only the Envoy ext_authz check route forwards the header of the checked request and is exempt). Remove the header from clients and proxies before the upgrade. Page tokens, list, keyset and change cursors, materialization handles and approval tickets issued by the old version carry a former format version and are rejected with the route's invalid or expired cursor error (never read as a position); clients restart their pagination.
4. **Back up the governance database** and, if offline evidence of the audit trail and the grant records is required, export and verify them now: entries written before step `0004` used a layout with a tenant field and cannot be re-verified after the step (section 4.1).

### 13.2 Governance schema step 0004 and its precondition

Step `0004` drops the tenant columns from every governance table, rebuilds the keys without them, gives the former per-tenant singleton tables a constant key, turns tenant-scoped classifications into `local` ones (a tenant definition overrides the global one with the same code) and stores the former tenant id (or `default`) in the new table `governance_domain`. That value is used only to keep identities derived before the upgrade stable (the semantic virtual table schema, webhook secrets encrypted before the upgrade); do not edit it.

Before the first statement a fail-closed precondition runs in the step transaction. The step is refused with `GOVERNANCE_MULTI_TENANT_DATA` and nothing is executed when

- the governance tables hold data of more than one tenant (the reserved platform bucket, `*` and empty values do not count), or
- a key rebuilt without the tenant column would hold duplicates.

The error names the tables, keys and counts and lists at most ten tenant ids. When it fails:

1. The old schema is unchanged; restart the previous release against it if you need service back.
2. Decide per extra tenant: move it to a deployment of its own (restore a copy of the database for it and delete the other tenants' rows there), or export and delete its governance data in this database.
3. For a key collision, remove or rename the duplicate rows listed in the error (for example two access profiles with the same id in different tenants).
4. Rerun `Autheris.Api --migrate-governance` (or start the new build in `Apply` mode). Do not edit `autheris_schema_migrations`.

Two situations that the precondition does not report in these words:

- **One group mapped to both `ClusterAdmin` and `TenantAdmin`.** Both rows become `GatewayAdmin`, which breaks the key of the role mapping, and the step fails with a unique-violation error and rolls back. Before the upgrade, delete one of the two mappings of such a group (the remaining one keeps the same effect).
- **Several Autheris instances in one PostgreSQL database, each with its own schema.** The guards of steps `0002` to `0007` look up tables by name without the schema, so a login that can see the other schema skips a step and the shape check then refuses to start. Run each instance with a login that sees only its own schema until the upgrade has completed.

### 13.3 Redis

Cache keys and token revocation keys no longer contain a tenant. The new version writes its Redis keys (idempotency records, consent decisions, quotas, write budgets, async jobs, subscription slots) and publishes its pub/sub messages (governance changes, CDC events, caller attribute invalidations, async job cancellation) under version-bumped prefixes and channel names, so it ignores entries and messages of the old version instead of misreading them. At startup the new version converts tenant-scoped token revocations into non-admin revocations (which never match a `GatewayAdmin` token); startup fails when Redis cannot be read. Old and new versions must not share one Redis: stop every old replica before the first new replica starts, and do not roll back to the old version against the converted Redis (flush it if you must).

### 13.4 Behaviour that changes for existing data

- **Automatic tenant-column filter removed.** The gateway no longer adds a tenant predicate to reads of customer tables, forces the tenant column on DML or writes a tenant session context value, and `{{tenant}}` in a virtual filter is rejected at validation and compile. There is no replacement setting: every row restriction that relied on the tenant column must be expressed as a per-table row filter (access-profile row scope, consent row scope or virtual filter) before the upgrade, or the rows become visible to every caller with access to the table. Per-table row filters, virtual filters and caller attribute predicates are unchanged.
- **Webhook subscriptions.** A subscription receives every matching event of the deployment. A subscription that had no tenant and was not cluster-wide received no events before; it now receives them. Review and delete such dormant subscriptions before the upgrade. Platform events reach only subscriptions with `IncludePlatformEvents=true`.
- **Payloads.** REST, WebSQL, GraphQL, OData, MCP, audit export, webhook and CloudEvents payloads no longer carry `tenantId` / `tenant` (the CloudEvents `tenantid` extension is gone). Consumers that read these members must be updated.
- **Routes.** `POST /api/v1/admin/tenant-registry/{tenantId}/resolve-collision` and `DELETE /api/v1/docs/tenants/{tenantId}` are removed; `GET /api/v1/usage/tenant` is `GET /api/v1/usage/summary`; `POST /api/v1/products/sync/webhook/{tenant}` is `POST /api/v1/products/sync/webhook` (the old route answers only for the former tenant id stored in `governance_domain`).

## 14. Monitoring: metrics, alerts and dashboards

### 14.1 What `/metrics` exports
`/metrics` (scrape access: 4.ad) is served by the prometheus-net meter adapter. It exports every instrument of an `Autheris.*` meter and of the framework meters `System.Runtime`, `Microsoft.AspNetCore.Hosting` and `Microsoft.AspNetCore.Server.Kestrel`. The prometheus-net default process metrics (`process_*`, `dotnet_*`) are switched off. OTLP exports the same meters plus `System.Net.Http`, which stays off the scrape because its target host tag includes operator-registered webhook and connector hosts. The `Npgsql` meter is never exported (its pool name tag defaults to the connection string).

**Series names.** The exporter names a series `<meter>_<instrument>`, lowercased, with every character other than letters, digits and `_` replaced by `_`. Counters and up-down counters are exported as Prometheus gauges that carry the cumulative value, so `rate()` and `increase()` work on them. Histograms get the usual `_bucket`, `_sum` and `_count` series. Tag names are rendered the same way (`http.response.status_code` becomes the label `http_response_status_code`). Instrument names in code and in OTLP stay unchanged. Examples:

| Instrument (meter) | Prometheus series |
| :--- | :--- |
| `http.server.request.duration` (`Microsoft.AspNetCore.Hosting`) | `microsoft_aspnetcore_hosting_http_server_request_duration_bucket`, `_sum`, `_count` (labels `http_route`, `http_request_method`, `http_response_status_code`, `url_scheme`, `error_type`) |
| `http.server.active_requests` (`Microsoft.AspNetCore.Hosting`) | `microsoft_aspnetcore_hosting_http_server_active_requests` |
| `autheris_cluster_state_connected` (`Autheris.Core`) | `autheris_core_autheris_cluster_state_connected`: 1 while the Redis cluster state store is connected, 0 when it is not. No series on a replica without Redis. |
| `autheris.redis.failures` (`Autheris.Core`) | `autheris_core_autheris_redis_failures` (labels `autheris_redis_component`, `autheris_redis_operation`) |
| `autheris.cache.requests` (`Autheris.Core`) | `autheris_core_autheris_cache_requests` (labels `autheris_cache_name`, `autheris_cache_result`) |
| `autheris.ratelimit.rejections` (`Autheris.Core`) | `autheris_core_autheris_ratelimit_rejections` (labels `tier`, `limit_kind`) |
| `autheris_audit_dead_letter_total` (`Autheris.Metrics`) | `autheris_metrics_autheris_audit_dead_letter_total` |
| `autheris.sqlclient.pool` (`Autheris.Metrics`) | `autheris_metrics_autheris_sqlclient_pool` (label `counter`) |
| `dotnet.process.cpu.time` (`System.Runtime`) | `system_runtime_dotnet_process_cpu_time` (seconds, label `cpu_mode`) |

Metric names elsewhere in this runbook and in the feature documents are instrument names; prefix the meter as shown above for PromQL. Most Autheris instruments are on the meters `Autheris.Metrics` (shared gateway counters) and `Autheris.Core`; the `# HELP` line of a scrape names the instrument type.

**Naming convention.** An instrument name starts with `autheris` and continues with lowercase segments separated by `.` (OpenTelemetry style, preferred for new instruments, unit in the `unit` argument) or `_` (existing counters ending in `_total`). Instruments that implement an OpenTelemetry semantic convention keep its name (`db.client.operation.duration`, `gen_ai.client.*`). No two instruments may render to the same series name. Architecture tests enforce both rules.

### 14.2 Shipped alerts
The Helm chart renders a PrometheusRule when `monitoring.prometheusRule.enabled=true` (`templates/prometheusrule.yaml`):

| Alert | Expression (summary) | Severity |
| :--- | :--- | :--- |
| `AutherisHigh5xxRate` | 5xx share of `microsoft_aspnetcore_hosting_http_server_request_duration_count` above 0.5 % for 1 min | critical |
| `AutherisHighP99Latency` | 99th percentile of `microsoft_aspnetcore_hosting_http_server_request_duration_bucket` above 0.25 s for 3 min; WebSocket sessions (status 101) are excluded | warning |
| `AutherisAuditDeadLetterQueueGrowing` | `increase(autheris_metrics_autheris_audit_dead_letter_total[5m]) > 0` | critical |
| `AutherisRedisClusterDisconnected` | `autheris_core_autheris_cluster_state_connected == 0` for 30 s (see section 3) | critical |

Long-running streaming requests (server-sent events, MCP streams, async result downloads) count with their full duration in the latency histogram. If they dominate the 99th percentile of a deployment, copy the rule and exclude their routes with an `http_route!~"..."` matcher.

### 14.3 Dashboard
`deploy/containers/monitoring/dashboards/autheris-dashboard.json` ("Autheris Gateway", uid `autheris-gateway`) is provisioned by the compose `monitoring` profile and can be imported into any Grafana with a Prometheus data source that scrapes `/metrics`. Panels: request rate by status code, latency percentiles, 5xx share, active requests, consent cache hits and misses, rate limit rejections, forbidden requests, audit dead letters and write failures, Redis cluster state and failures, working set, GC heap, CPU and thread pool queue.

### 14.4 Keeping rules and dashboards valid
The architecture test `MonitoringMetricReferenceTests` collects every instrument the production assemblies create (and the framework meter instruments of a started Kestrel host), runs them through the same exporter and scrape filter as `/metrics`, and fails when an expression in `prometheusrule.yaml` or in a dashboard under `deploy/containers/monitoring/dashboards` selects a series outside that set. When you rename an instrument, update the rule and dashboard in the same change and record the rename in the changelog as breaking for dashboards.
