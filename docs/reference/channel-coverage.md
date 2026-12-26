# Channel Coverage Matrix

All data-plane channels authorize through one decision point (`IAccessDecisionPoint`). Masking, row rules, virtual filters and HitL step-up enforcement apply on every channel; step-up applies to every caller on a step-up table, whatever the token scope. How the decision reaches the database differs per path. WebSQL, the Trino protocol, SQL endpoints, async jobs, REST table reads, OData, flat GraphQL fields, analytics, Arrow export, streaming and MCP produce SQL through the AST engine (`ISqlEngine.Compile`), which injects the row-filter, virtual-filter and masking expressions. The following paths build their statements elsewhere and enforce the same decision with their own code: the GraphQL selection tree (`TreeSqlCompiler`, nested relations in one statement), procedure calls (`ProcedureInvoker`, row scope checked after the call), bounded row writes (`BoundedWriteSqlBuilder`), OLAP (`OlapStagingService`: governed reads are staged into DuckDB, where the analyzed user SQL runs) and cross-source relations (`CrossSourcePlanner`: each source table is read through the engine, the join runs in DuckDB). Change detection issues no SQL (it reads change versions), and GraphQL subscriptions filter CDC events in memory per subscriber. Other capabilities and governance controls differ per channel. This page lists the differences; `ChannelCoverageDocTests` checks the matrix shape, the scope-limit row and the paths named here against the code.

Keep this page current: a change that adds, removes or changes a capability or governance control on a channel updates the matrix in the same pull request. The matrix was derived from the channel parity analysis in GitHub issue #1556; the gaps it lists are tracked there.

Legend: **Yes** implemented · **Partial** implemented with restrictions (see note) · **No** missing · **n/a** excluded by design or not applicable · **?** not verified.

## Channels

| Column | Channel |
|---|---|
| REST | Table read `GET /api/v1/data/...` |
| OData | `/odata/v4` |
| GraphQL | Queries, mutations and subscriptions (CDC) |
| WebSQL | `POST /api/v1/sql` (statements and materializations) |
| Trino | Trino wire protocol `/v1/statement` |
| SQL endp. | Declarative SQL endpoints `/api/v1/queries` |
| Proc. | Procedures `/api/v1/procedures` |
| Analytics | `/api/v1/analytics/aggregate` and `/api/v1/analytics/metrics` |
| OLAP | `POST /api/v1/olap/query` |
| Async | Async jobs `/api/v1/jobs` |
| Arrow | Arrow export `POST /api/v1/export/arrow` |
| Stream | Table stream and bulk `POST /api/v1/data/.../stream` and `.../bulk` |
| MCP | MCP tools, resources and prompts (`/mcp`) |

## Governance controls

| Control | REST | OData | GraphQL | WebSQL | Trino | SQL endp. | Proc. | Analytics | OLAP | Async | Arrow | Stream | MCP |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Masking, row rules, virtual filters | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| dbt quarantine (rows of a table with a failed model or test) | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| HitL step-up enforced | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Step-up challenge (`ticketId`) can be completed | Yes | Yes | Yes | Yes | No | Yes | Yes | Yes | ? | No | ? | ? | Partial (not `call_procedure`, `CALL` in `query_sql`) |
| Fixed error messages (no internal text) | Yes | No | Partial | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Truncation signalled | Partial (`hasMore`) | Partial (silent clamp) | Yes | Yes | Partial (last page) | ? | Yes | Yes | No | No | ? | ? | Yes |
| Minimum group size (k-anonymity) | n/a (row level) | n/a | Yes (aggregates) | Partial (metric views) | n/a | n/a | n/a | Yes | n/a (row level) | n/a | n/a | n/a | Yes (metrics) |
| Scope limits (`MaxResultRows`, `MaxConcurrentQueries`, `MaxQueryDurationSeconds`) | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Partial | Yes | Yes | Yes | Yes | Yes |
| Cost quota (bucket) | No | No | Yes | Yes (not `CALL`) | Yes | No | No | No | No | No | No | Own bucket | Partial (`query_sql` only) |
| Agent output guard | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | n/a (refused) | n/a (withheld) | Yes |
| `Mcp:MaxResultRows` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Partial (not `query_graphql`, not `query_metrics`) |

Change detection (`/api/v1/data/.../changes/token` and `.../changes`) applies the per-scope limits. `MaxConcurrentQueries` is counted per replica: with several replicas the effective cluster-wide limit is the configured value times the replica count.

## Capabilities

| Capability | REST | OData | GraphQL | WebSQL | Trino | SQL endp. | Proc. | Analytics | OLAP | Async | Arrow | Stream | MCP |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Filter | Yes | Yes | Yes | Yes | Yes | Partial (parameters) | Partial (parameters) | Yes | Yes | Yes | Partial | Yes | Yes |
| Sort | Yes | Yes | Yes | Yes | Yes | Partial | No | Yes | Yes | Yes | Partial | n/a (key order) | Yes |
| Offset paging | Yes | Yes | Yes | Yes | Yes | ? | No | Partial (limit) | Partial (limit) | n/a | n/a | n/a | Yes |
| Keyset/cursor paging | No | No (`$skiptoken` 501) | Yes (Connection) | Partial (PK order) | No | No | No | n/a | n/a | n/a | n/a | Yes | Partial (`query_sql`) |
| Total count | No | Yes | Yes | Yes | No | No | No | n/a | n/a | n/a | n/a | n/a | Partial (`query_sql`) |
| Aggregation / group-by | No | No (`$apply` 501) | Partial (COUNT only) | Yes | Yes | Partial | n/a | Yes | Yes | Yes | Partial | n/a | Partial (SQL/GraphQL) |
| Relations / joins | No | No (`$expand` 501) | Yes | Yes | Yes | Partial | n/a | No | Yes | Partial (opt-in) | Partial | n/a (rejected) | Yes |
| Semantic metrics | No | No | Yes | Partial (metric views) | ? | No | n/a | Yes | No | No | No | n/a | Yes |
| Procedure invocation | n/a | n/a | Partial (read only) | Yes (`CALL`) | ? | n/a | Yes | n/a | n/a | n/a | n/a | n/a | Yes |
| Writes / DML | No | No | Yes (by primary key) | Yes (`AllowDml`) | ? | Yes | Yes (write procedures) | n/a | n/a | n/a | n/a | n/a | Partial (write procedures) |
| Explain / analyze | Partial (`/governance/queries/analyze`) | No | No | No | No | No | No | n/a | n/a | n/a | n/a | n/a | Yes |
| Sample rows | Yes (catalog) | n/a | Yes | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Yes |
| Lineage | Partial (products only) | No | Yes | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Yes |
| Catalog search/describe | Yes | Partial (`$metadata`) | Yes | Partial | Partial | Yes (list) | Yes (list) | Yes (list) | n/a | n/a | n/a | n/a | Yes |
| Golden queries | No | n/a | No | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Yes |
| Access / consent request | Yes | n/a | Yes | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Yes |
| Async execution | No | No | n/a | Yes | Yes | No | No | No | No | Yes | n/a | n/a | No |
| Result cache | No | No | No | Yes | No | No | n/a (no-store) | Yes (metrics) | No | No | No | No | n/a |
| Change detection / CDC | Yes (pull) | No | Yes (subscription) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | No |
