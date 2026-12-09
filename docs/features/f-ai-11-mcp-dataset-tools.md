# F-AI-11: MCP Dataset Tools (Catalog Discovery and GraphQL Queries for AI Agents)

**Components:** [`McpDatasetCatalog.cs`](../../src/Autheris.Application/Mcp/Services/McpDatasetCatalog.cs), [`McpDatasetTools.cs`](../../src/Autheris.Application/Mcp/Services/McpDatasetTools.cs), [`CatalogGraphQlMap.cs`](../../src/Autheris.GraphQL/Mcp/CatalogGraphQlMap.cs), [`GatewayMcpQueryExecutor.cs`](../../src/Autheris.GraphQL/Mcp/GatewayMcpQueryExecutor.cs)

---

## 1. Overview

An agent connects to `/mcp` and finds everything it may use with a few generic tools instead of one tool per table. **GraphQL is the preferred query path**: the tools point the agent to the GraphQL field of each dataset and run GraphQL queries for it.

1. `search_catalog` – which datasets exist for me (listed page by page without `query`, searched with `query`), and which protocols does the gateway offer?
2. `describe_dataset` – what do they contain, and how do I query them with GraphQL? (`format: "compact"`: the token-efficient schema of one or more datasets)
3. `query_graphql` – run the query.
4. `sample_rows` – a quick look at a few rows.

The `initialize` response carries the same guidance as MCP `instructions`. The tool list stays the same size however large the catalog is.

The dataset description is also available as an MCP resource: the resource template `autheris://datasets/{dataset}` returns the same JSON as `describe_dataset` (and passes the same guardrails). The server runs on the official MCP C# SDK at `/mcp` (Streamable HTTP, current protocol revisions, OAuth protected resource metadata, see [ADR-014](../adr/ADR-014-enterprise-model-context-protocol-and-ai-data-guardrails.md)).

## 2. Tools

| Tool | Arguments | Returns |
| :--- | :--- | :--- |
| `search_catalog` | `query?`, `domain?`, `tag?`, `accessStatus?`, `offset?`, `limit?`, `overview?`, `format?`, `graphQlField?`, `includeJoins?`, `mode?`, `language?` | Without `query`: paginated datasets (default 50, max 100): `id` (`domain.schema.table`), description, sensitivity, number of visible columns and the `graphQlField`. `total` and `truncated` indicate whether further items exist. `guidance` instructs using GraphQL; `endpoints` lists all enabled protocols, GraphQL marked `preferred`. |
| `describe_dataset` | `dataset`, `format?` (`compact` also takes `datasets`) | Accepts the id from `search_catalog`, the short name of a data product (`products.<schema>.<name>`) or semantic model (`semantic.<model>`), or a bare model name; short names resolve in the caller's own tenant, and ids, `sqlName` and access hints name products and models by their short name. Visible columns with database type, GraphQL field and GraphQL type, `sensitive` and `primaryKey`; `primaryKeyOrder` (the primary key columns in key order with their `ASC` / `DESC` direction) and indexes (with `directions` when a column is descending), both only for keys and indexes whose columns are all visible to the caller; table description, sensitivity, `requiresApproval` (four-eyes); `graphQl` with endpoint, query field, filter and sort types, argument syntax, example query and relations to visible datasets (each with `columns`, the ordered join pairs `column` / `targetColumn`, or null when a join column is hidden from the caller: pairs are shown all or none); `otherAccess` (OData, OpenAPI, `sample_rows`, Arrow export; for a `semantic_model` instead WebSQL with `SELECT <dimension>, MEASURE(<metric>) FROM semantic.<model> GROUP BY <dimension>` and MCP `query_metrics`, each only when enabled, and `examples` with a ready statement and `query_metrics` arguments built from a model metric and a dimension the caller can see); `accessStatus` of a semantic model follows the semantic query decision (backing-table read, semantic-object consents, an explicit Deny wins); curated golden queries as `examples` (the same filtered list is served by the REST dataset detail with `?include=examples` and the GraphQL catalog object field `examples`); `warnings` (such as a single-page notice when an unpaged HTTP-backed table has no pagination configuration). |
| `query_graphql` | `query`, `variables?` | The GraphQL response (`data`, or `errors` as an error result). Exactly one query operation per call; mutations and subscriptions are rejected. |
| `sample_rows` | `dataset`, `count?` (1–20, default 5) | Rows read through the governed table path. Works for datasets outside the GraphQL schema too (HTTP and lakehouse sources). |
| `describe_my_access` | `dataset?`, `graphQlField?`, `sqlName?` | With a target: the caller's effective access to that dataset. Without any: `queryLimits`, the effective query limits of this token (concurrent reads per table and the wait for a slot, concurrent queries, query duration, scope result rows, SQL rows with and without `LIMIT`, offset, list values and parameters, SQL timeout, page token lifetime, GraphQL rows, bytes, offset and cost — note that `GraphQL.MaxCostPerQuery` applies to GraphQL only, while HTTP `/api/v1/sql` and MCP `query_sql` share `Gateway:WebSql:Cost:MaxStatementCost` and the shared cost token bucket). Each value carries its `source` (`installation`, `tier` or `scope`); a value without a number is unbounded. Only the caller's own values are returned. The same object is served by `GET /api/v1/me/limits`, and the `autheris://api/docs/query-guide` resource ends with a "Your limits" section for the session caller. |

`endpoints` contains, depending on the configuration: GraphQL, OData v4, OpenAPI, WebSQL (`WebSql:Enabled`), saved SQL queries (`SqlEndpoints:Enabled`), stored procedures (`SqlEndpoints:Procedures:Enabled`), DuckDB OLAP (`DuckDbOlap:Enabled`) and Arrow IPC export (`Arrow:Enabled`).

The agent query guide (`autheris://api/docs/query-guide`) describes the GraphQL dialect for the features enabled on the instance. Its section on stored queries with variables states these rules:

- The whole `where` can be one variable; `null`, `{}` or an omitted variable means no filter.
- A `null` operand on a comparison or string operator matches no row; `null` on `in`, `nin`, `isNull` or a whole column filter is rejected.
- A fixed condition plus an optional filter is `and: [{ ... }, $filter]` with `$filter: <t>_filter! = {}`; a `null` member inside `and` or `or` is rejected.
- `orderBy` can be one variable or only the direction; on a connection only key columns are accepted.
- Paging uses `$first` and `$offset` on the root list, `$first` and `$after` on a connection.
- Aggregate arguments (`groupBy`, `timeBuckets`, `aggregates`, `where`, `orderBy`, `limit`) all take variables; `aggregates` is required.

## 3. Security

- **Visibility** is the same as for the GraphQL `catalog` query and the MCP resources: a table is listed when the caller has an active Allow consent in its tenant and no unconditional Deny; only granted columns are shown, and relations only to datasets the caller can see. `GovernanceAdmin` and `ClusterAdmin` see the whole catalog; anonymous callers see nothing.
- **No enumeration oracle:** a dataset the caller may not see returns the same `NOT_FOUND` error as one that does not exist.
- **Same enforcement as the HTTP APIs:** `query_graphql` runs on the gateway's GraphQL executor, `sample_rows` on the governed table path. Consent, row filters, Virtual Filters ([`F-GOV-09`](f-gov-09-virtual-filters.md)), and column masking apply with the caller's identity exactly as for `POST /graphql` and REST. Over the stdio transport there is no HTTP caller, so GraphQL queries are denied.
- **Guardrails:** like all MCP tools, the calls pass the prompt-injection guardrail, PII scrubbing, the token budget and the audit log.
  - A GraphQL document that is not one query on catalog fields is denied before execution (fail-closed).
  - The `dataset` and `query` arguments must occur exactly once (case-insensitive), so the guardrail always checks what is executed.
  - Truncated results return valid, parseable JSON payloads with `truncated: true`.
- **Four-eyes:** `sample_rows` and `query_graphql` on a four-eyes table need step-up approval ([F-AI-05](f-ai-05-hitl-step-up-approval.md)); `describe_dataset` returns no rows and needs none.
- **Complexity:** GraphQL queries are subject to the gateway's complexity budget; agents should always pass a small `first`.
- **Federated transport opt-in:** dataset queries on virtual (REST or cross-source) tables run under the transport name `Mcp`. Federated queries are rejected for `Mcp` unless `Gateway:WebSql:CrossSource:AllowedTransports` lists it; the default is `WebSql` and `Trino` only, and a configured list replaces the default (see [`F-DATA-02`](f-data-02-governed-websql.md)).

## 4. Example

```json
{ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": { "name": "query_graphql", "arguments": {
    "query": "query Q($type: String) { default_main_cranes(where: { crane_type: { eq: $type } }, orderBy: [{ tonnage: DESC }], first: 10) { serial_number tonnage } }",
    "variables": { "type": "Mobilkran" } } } }
```
