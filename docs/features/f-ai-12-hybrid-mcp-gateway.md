# F-AI-12: Official Hybrid MCP Gateway (Query Tools, Native Resources & Prompts)

## 1. Overview & Business Value

Autheris exposes an **Enterprise Model Context Protocol (MCP)** server built directly upon the official ModelContextProtocol SDK (`/mcp`). It equips autonomous AI agents (Claude Desktop, Cursor, Custom Agent Workflows) with governed tools and resources to safely explore schemas and query enterprise datasets without hallucinating tables or bypassing security policies.

### Hybrid Query Execution:
- **`query_sql`:** High-performance, read-only SQL queries validated by the ANTLR4 AST parser and executed against the Governed WebSQL engine.
- **`query_dataset`:** Structured queries against declared catalog tables with filtering, projection, and pagination.
- **`search_catalog` & `list_datasources`:** Semantic catalog discovery allowing agents to find relevant tables by domain, keyword, or business tag. `search_catalog` returns only datasets and columns the calling principal may see (see the catalog visibility rules in F-API-08). `list_datasources` exposes endpoint base URLs and authentication state and is therefore administrator-only: other callers receive a `Forbidden` answer (the `autheris://catalog/datasources` resource is empty for them, and `invoke_api` answers `403`). A `GovernanceAdmin` without tenant claim in `Gateway:Tenancy:Mode = Multi` is not an administrator and receives a `Forbidden` answer that names the option.
- **Caller class:** MCP resources, tools and `invoke_api` derive the caller class from the principal built from the session (never from the session role strings). A tenant-scoped `GovernanceAdmin` sees only its tenant's datasets, relations and synthetic sample rows; a forward-auth identity claiming `ClusterAdmin` is never a cluster administrator.
- **`get_my_permissions`:** Allows the AI agent to introspect what tables, columns, and rows the calling user is permitted to see before issuing queries.
- **`describe_api` & `invoke_api`:** Introspect and invoke declarative HTTP/REST endpoints with zero-leakage credentials. `invoke_api` composes a subset of the real HTTP routes in-process and names them as the HTTP API does: `GET /api/v1/data/{domain}/{schema}/{table}` (or `/api/v1/data/{datasetId}`), `POST /api/v1/sql`, the catalog routes under `/api/v1/catalog` and `GET /api/v1/governance/me/access`. The former names `/api/v1/statement` and `/api/v1/data/{domain}/{table}` are still accepted but no longer documented. Every SQL route resolves its tables before the guardrail decides them.
- **`submit_query_job`, `get_query_job` & `cancel_query_job`:** Long-running extracts over the async query job engine (F-DATA-07). `submit_query_job` takes a SELECT on the default data source and returns only a job handle (`jobId`, `state`, `statusUrl`, `resultDownloadUrl`), never rows. Its tables are resolved and decided by the guardrail before the job exists (policy, inactive tables, four-eyes, step-up), and the job is submitted through the same job manager as `POST /api/v1/jobs/query` with ingress `Mcp`. The step-up challenge of a submit is bound to the caller and the SQL statement, the same binding the job worker checks. After approval, the agent repeats the submit with the ticket (`approvalTicketId` argument, `_meta.approvalTicketId` or the `X-Autheris-HitL-Ticket` header). The ticket travels with the queued request, never in the stored job, and the worker validates and consumes it for that caller and statement. A ticket for another statement fails the job. For a caller without a restricted token scope, for which the worker does not check step-up, the submit consumes the ticket instead. Status and cancel are owner-only; an unknown, malformed or foreign job id answers `JOB_NOT_FOUND`. A job that failed with `STEP_UP_REQUIRED` reports `errorCode` and its `ticketId` in `get_query_job` to its owner. The result is downloaded over HTTP from `resultDownloadUrl` with the same token; for agent tokens the agent output guard applies to that route (JSON only, up to 16 MiB, sanitized and scrubbed). The tools are hidden when async jobs are switched off.
- **`get_changes`:** Pull-based change detection (F-CDC-02, `POST /api/v1/data/{domain}/{schema}/{table}/changes`). Without `cursor` it returns a baseline cursor; with a cursor it returns `upserted` rows (row filters and masking applied) and `removed` keys since that cursor. At most `Mcp:MaxResultRows` changes (lowered by the scope's `MaxResultRows` and the optional `limit`) are returned per call, cut at the last complete change version (`hasMore`); a single version larger than the cap answers `CHANGE_TRACKING_NOT_SUPPORTED`. Cursor errors answer `CURSOR_EXPIRED` or `CURSOR_INVALID` (also for a cursor issued to another caller).

### Native Resources & Prompts:
- **`autheris://catalog/tables`:** Direct JSON resource of all accessible tables.
- **`autheris://catalog/schema/{domain}/{table}`:** Detailed column definitions, data types, and sensitivity tags.
- **`autheris://governance/effective-permissions`:** Live permission snapshot of the authenticated session.
- **Prompts:** Pre-engineered, security-compliant agent prompts:
  - `explore_dataset`: Guided data discovery template with schema grounding and query safety guardrails.
  - `audit_access_compliance`: Compliance inspection template examining effective consents, delegations, and access logs.

### Federated Query Transport Opt-In (`WebSql:CrossSource:AllowedTransports`)

Federated queries that span several data sources are only available when `Gateway:WebSql:CrossSource:Enabled` is true, and only for transports that are explicitly listed in `Gateway:WebSql:CrossSource:AllowedTransports`. Valid names are the constants of `SqlTransports`: `WebSql`, `Trino`, `Rest`, `Mcp`, `ArrowExport`, `SqlEndpoints` and `AsyncJob`. When nothing is configured, only `WebSql` and `Trino` are allowed. Every other channel is rejected on federated queries (generic "not supported" response) unless its name is listed. MCP query tools use the transport name `Mcp`. An explicitly empty list allows no transport at all (fail-closed). A configured list replaces the default; it is not merged with it.

```json
{
  "Gateway": {
    "WebSql": {
      "CrossSource": {
        "Enabled": true,
        "AllowedTransports": [ "WebSql", "Trino", "Mcp" ]
      }
    }
  }
}
```

## 2. Protocol Integration

- **Transport:** Streamable HTTP with Server-Sent Events (SSE) and stateless request handling at `/mcp`.
- **Discovery Endpoint:** `/.well-known/oauth-protected-resource/mcp`.
- **Native resources:** rendered by `IMcpResourceProvider` (`src/Autheris.Application/Mcp/Services/McpResourceProvider.cs`); `src/Autheris.Api/Mcp/GatewayMcpServer.cs` only maps the result to the MCP SDK types.
- **Implementation:** `src/Autheris.Api/Mcp/GatewayMcpServer.cs` and `src/Autheris.Application/Mcp/Services/McpSemanticTools.cs`.
