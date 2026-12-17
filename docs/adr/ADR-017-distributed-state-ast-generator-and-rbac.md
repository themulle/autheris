# ADR-017: Multi-Node State Synchronisation, AST Dialect Generator and Role Check Consolidation

## Status

Accepted. Section 1 is implemented. Section 2 is amended by the single-path compiler decision below and narrowed by ADR-019 (dialect scope). Section 3 is superseded by ADR-020 (unified authorization model).

## Context

Three structural topics remained after the operational security findings of ADR-016:

1. **Cluster HA:** step-up approvals, MCP sessions and token revocation kept their state in process memory (`ConcurrentDictionary`). In horizontally scaled deployments this causes inconsistent step-up tickets and session routing.
2. **Lexer and dialect differentials:** the SQL rewriter manipulated tokens in the Trino token stream, which required denylists and lexer guards for foreign dialects.
3. **Fragmented role checks:** authorization checks were spread over several mechanisms.

## Decision

### 1. Pluggable multi-node cluster state

- `IDistributedClusterStateProvider` has a Redis implementation (`RedisClusterStateProvider`, StackExchange.Redis) and an in-memory implementation (`InMemoryClusterStateProvider`).
- Hybrid caching: a fast local L1 memory check backed by the L2 distributed store, with invalidation through cluster events.
- Fail-closed: on a cluster partition, local security rules apply and administrative actions such as step-up approvals are rejected.
- `HitLStepUpApprovalService`, `McpSessionStore` and `TokenRevocationService` use the cluster state infrastructure.

### 2. AST target dialect generator

Instead of heuristic token rewriting, governed SQL goes through a compiler pipeline: the parse tree becomes a dialect-neutral typed AST (`SqlAstBuilder`), the security visitor (`AstSecurityVisitor`) applies tenant filters, row-level security subqueries and column masks to AST nodes, and a dialect generator emits the SQL. The security properties are named invariants enforced in code and tested by the compiler test suites and the `sql-compiler-gate` evidence gate. They are not claimed to be constructively impossible to violate.

### 3. Unified role evaluation (superseded)

The single role evaluator proposed here is superseded by ADR-020: one grant model with one decision point.

## Amendment: single-path compiler

1. **One code path, no runtime flag.** Every governed SQL statement is compiled by `ISqlEngine.Compile`, bound by a dialect binder and, for DML, executed by the checked DML executor. The token-stream rewriter, the string-returning AST path, the string policy providers, raw SQL expression nodes (`TrustedSqlExpression`), the application plan cache and the shadow dual-run mode are deleted. Setting `WebSql:SqlRewriterEngine` fails the start, so no operator relies on a kill switch that does not exist.
2. **Rollback is a revert.** The cutover was one squash commit. No schema or data migration is involved.
3. **Confidence before merge, not in production.** The pre-merge gate `sql-compiler-gate` (G1-G10) replaces the shadow mode. The legacy outcomes of the differential corpus are frozen as golden results.
4. **All values are bound.** User literals, tenant, policy and mask values reach the database as bind parameters. Only validated structural integers (row limits, ordinals, frame offsets, type parameters) and keywords are emitted inline. Row filters and column masks are typed AST nodes.
5. **Dialect limits come from a capability table** (bind-parameter count, IN-list size, identifier length). A statement over a limit is rejected with a typed error and is never split or truncated. The set of admitted dialects is defined by ADR-019.
6. **DML on the same path.** `INSERT`, `UPDATE`, `DELETE` and `MERGE` are compiled by the same pipeline. The check option, the unfiltered-DML guard, policy-column and masked-column write protection and the forced tenant are enforced by the compiler for every dialect.
7. **Tenant equality is byte-exact** on every dialect. Tenant ids that differ only in case are denied per request (`TENANT_ID_COLLISION`); `Gateway:TenantIsolation:StrictCollisionStartup` additionally refuses the start outside Development.
8. **Structural guards.** Architecture tests keep the deleted types deleted and prove that every governed entry point reaches `Compile` and the binder.
9. Input token guards (`SqlTokenSecurityOptions`) remain as defense in depth.

Reference: [F-DIALECT-02](../features/f-dialect-02-ast-sql-compiler.md).

## Consequences

### Positive

- Multi-node deployment without session affinity.
- One compiler for governed SQL; no policy drift between engines; typed, sanitized errors with stable codes.

### Negative

- Redis (or another cluster store) is an additional infrastructure dependency for multi-node operation.
- Rollback of the compiler cutover needs a release, not a flag.
- Admin-authored row-filter predicates are written in canonical (Trino) syntax.

> **Addendum 2026-12-13 (#1851):** the compiler no longer injects tenant filters or forces a tenant on DML, and `TENANT_ID_COLLISION` and `Gateway:TenantIsolation` are removed (single governance domain).

> **Addendum 2026-12-16 (#1853):** a Redis (cluster store) outage does not fail readiness. Replicas stay in the load balancer; rate limiting and caches fall back to per-node state, and operations that need cluster-wide state fail closed per request as described in Section 1. The `Redis` health component, the gauge `autheris.health.component.healthy{component="Redis"}` and the `AutherisDependencyDegraded` alert report the outage. See the operations runbook (degradation model).

> **Addendum 2026-12-17 (#1863):** Section 1 covers security state (step-up tickets, MCP sessions, token revocation, policy epochs), which is cluster-wide through Redis. "Multi-node deployment without session affinity" holds for that state only. Statement sessions of the Trino and WebSQL protocols, async job execution and node-local job results, per-replica concurrency counters and the login lockout (unless an `IDistributedCache` is registered) stay per replica; ADR-006 (addendum) lists them and the deployment consequences. Section 2 and amendment point 1: governed SQL statements from WebSQL, the Trino protocol, SQL endpoints, async jobs, REST, OData, flat GraphQL fields, analytics, Arrow export, streaming and MCP go through `ISqlEngine.Compile`. Four paths build their statements elsewhere and are separate code paths with their own guards: the GraphQL selection tree (`TreeSqlCompiler`), procedure calls (`ProcedureInvoker`), bounded row writes (`BoundedWriteSqlBuilder`) and OLAP, whose user SQL is analyzed by the engine and runs in DuckDB over rows that were staged through governed reads. Cross-source reads compile each source subtree with the engine and join the results in DuckDB. All of them take their access decision from the same decision point (ADR-020); arc42 §6.3 shows the paths.

> **Addendum 2026-12-17 (#1854):** Section 1 relies on every replica using the cluster store. The gateway now checks this at runtime: a heartbeat table in the governance database (`cluster_nodes`) shows the live replicas, and replicas without Redis that run side by side beyond the rollout grace fail closed (start abort or `503 CLUSTER_TOPOLOGY_CONFLICT`). The duplicated declared-topology checks are one policy (`ClusterTopology`). Background work on shared data runs under fenced leases of the cluster store, including the catalog change indexer and the audit chain verification (one verifying replica per interval, the verdict is shared). The PostgreSQL logical replication service was a stub and is removed; `Gateway:PostgreSqlCdc` fails the start.
