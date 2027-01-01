# F-DATA-02: Governed WebSQL Engine & Trino REST Protocol

**Components:** [`WebSqlEndpoints.cs`](../../src/Autheris.Api/Endpoints/WebSqlEndpoints.cs), [`WebSqlStatementManager.cs`](../../src/Autheris.Application/Sql/Services/WebSqlStatementManager.cs), [`GovernedSqlExecutionService.cs`](../../src/Autheris.Application/Sql/Services/GovernedSqlExecutionService.cs), [`TrinoSqlEngine`](../../src/TrinoSqlEngine)

---

## 1. Overview & Problem Statement

Direct database connections over proprietary ports (1433 for MSSQL, 5432 for Postgres) require broad firewall access and expose databases to uncontrolled connection exhaustion. F-DATA-02 introduces a governed HTTP-based WebSQL engine (`POST /api/v1/sql` and `POST /v1/statement`) that parses the Trino SQL grammar and speaks the Trino client protocol.

Ad-hoc SQL queries are compiled by the governed AST compiler ([F-DIALECT-02](f-dialect-02-ast-sql-compiler.md)): parsed with an ANTLR4 parser, checked against AST security rules, secured with typed consent and row filters and column masks, emitted for the target dialect (PostgreSQL, SQL Server, Oracle) with every value bound as a parameter, and executed over standard HTTPS.

---

## 2. Business Value

- **Zero Exposed Database Ports**: Operational databases remain isolated within private subnets; all analytics traffic passes through standard HTTPS (port 443).
- **Trino Client Protocol**: `POST /v1/statement` accepts Trino clients. Section 4.1 lists the tested clients, the supported statements and the known differences from Trino.
- **Synchronous & Asynchronous Long-Polling**:
  - **Synchronous Fast-Path**: a statement that finishes within the wait time (`X-Trino-Wait-Timeout` or `?maxWait=` on `/v1/statement`, `?wait_timeout=` on `/api/v1/sql`) answers HTTP 200 with the state `FINISHED` and the rows.
  - **Asynchronous Continuation**: a statement that needs longer answers with the state `RUNNING` and a `nextUri`, which the client polls.
  - **Cancellation**: `DELETE` on the `nextUri` cancels a running statement.
- **Canonical 3-Part Table Names (`<catalog>.<schema>.<table>`)**:
  - Queries can reference tables as `finance.dbo.invoices` or `schema.table`.
  - The `catalog` part selects or validates against the target data source.
  - The compiler strips the catalog prefix when generating backend SQL (`"dbo"."invoices"` for PostgreSQL, `[dbo].[invoices]` for MSSQL), preventing cross-database collision errors.
- **Deep AST SQL Injection Protection**: Prevents multi-statement attacks, system function execution, and comment-based evasion.
- **Granular Transport Row Limits & Truncation Accuracy**: Configurable row limits per egress transport (`RowLimits:Trino`, `RowLimits:Parquet`, `RowLimits:ArrowExport`) with accurate truncation reporting (only reported as truncated when rows were actually cut by the limit).
- **Cross-Channel Virtual Filters Pushdown**: Seamlessly integrates relation-scoped Virtual Filters ([`F-GOV-09`](f-gov-09-virtual-filters.md)) into the AST compiler along with data-owner consents.
- **Controlled DML Guardrails**: High-risk statements (`INSERT`, `UPDATE`, `DELETE`) require explicit approved write grants (`WriteRules` with operation and column scope), are bounded by max affected row limits and write budgets, and are logged to the hash-chained audit log.

---

## 3. Architecture & Capabilities

```
┌────────────────────────────────────────────────────────┐
│ Client (Trino-CLI / DBeaver / REST / Python)           │
│ Query: SELECT * FROM finance.dbo.invoices LIMIT 10     │
│ Headers:                                               │
│   X-Trino-Catalog: finance                             │
│   X-Trino-Wait-Timeout: 5s                             │
└──────────────────────────┬─────────────────────────────┘
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│ Autheris WebSQL & Trino Protocol Engine                │
│ 1. Trino Headers & Body / Text / JSON parsed           │
│ 2. Catalog mapped & validated (Auto-Inference)         │
│ 3. Statement Manager (wait_timeout sync/async path)    │
│ 4. RLS & Column Masking AST injection                  │
│ 5. Target Dialect Catalog-Stripping                    │
└──────────────────────────┬─────────────────────────────┘
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│ Target DB (PostgreSQL / MSSQL / Oracle)                │
└────────────────────────────────────────────────────────┘
```

- **ANTLR4 AST Parsing**: Strict Trino syntax validation and rewriting.
- **Dynamic Policy Injection**: row filter clauses and column masking applied deterministically per caller identity.
- **Statement ownership**: Statement continuation via statement ID validates that the calling user matches the query creator (fail-closed).
- **Cross-Catalog Queries Only Through the Federated Path**: A query is classified as cross-source when it touches more than one connector id, more than one source label, or any non-SQL table (HTTP, Iceberg, Delta). With `Gateway:WebSql:CrossSource:Enabled = false` (default), such a query is rejected (`Cross-catalog queries across multiple data sources are not supported in WebSQL.`). With `Enabled = true` and an allowed transport, it is routed to the federated path described below instead of the single-source pushdown.

### Federated Query Transport Opt-In (`WebSql:CrossSource:AllowedTransports`)

Federated queries that span several data sources are only available when `Gateway:WebSql:CrossSource:Enabled` is true, and only for transports that are explicitly listed in `Gateway:WebSql:CrossSource:AllowedTransports`. Valid names are the constants of `SqlTransports`: `WebSql`, `Trino`, `Rest`, `Mcp`, `ArrowExport`, `SqlEndpoints`, `AsyncJob` and `Olap`. When nothing is configured, only `WebSql` and `Trino` are allowed. Every other channel is rejected on federated queries (generic "not supported" response) unless its name is listed. WebSQL itself is part of the default list; other channels that run federated queries (`Rest`, `Mcp`, `ArrowExport`, `SqlEndpoints`, `AsyncJob`, `Olap`) must be opted in. An explicitly empty list allows no transport at all (fail-closed). A configured list replaces the default; it is not merged with it.

#### How federated queries read their sources

The federated planner (`CrossSourcePlanner`) pushes eligible work down to the sources before staging the reduced results into embedded DuckDB for final execution:

- **Governed source reads and minimal projection**: Each source read runs through the governed reader with the caller's row filter, column masking and mandatory Virtual Filter arguments. Only columns referenced by the statement are projected and staged; columns denied to the caller are never staged.
- **Single-table predicate pushdown**: `WHERE` conjuncts are split and pushed down to the source when the source is SQL, the referenced column is not masked, the dialect pushability matrix supports the predicate, and the Virtual Filter plan allows it. `IN` lists are bounded by `Gateway:WebSql:CrossSource:PredicatePushdown:MaxInListCount` (default 1,000). A pushed predicate can also satisfy a required filter.
- **One read per table**: every table of a cross-source query is read on its own, with its own access decision, row policy, projection and pushed filters; joins, also joins between tables of the same source, run in DuckDB. Joins of several tables are not pushed down to a source; `MaxTablesPerSubtree` is accepted and has no effect (a startup warning names it). The staging limits (`MaxStagedRowsPerTable`, `MaxTotalStagedRows` and the byte limits) apply to the single tables. Two tables of one source are read by two statements, so they are not from one snapshot: a transaction that commits between the reads can produce a join that never existed in the source, and a data product keeps it until its next load.
- **Names**: a qualifier is resolved by the SQL scope rules. A table with an alias is known by its alias only, an alias may equal the name of another table, and `schema.table.column` or `source.schema.table.column` selects a table without an alias. A qualifier that names two tables of one `FROM` clause and `NATURAL JOIN` are refused with `422` and a hint.
- **Dynamic key-set pushdown**: For equi-joins between two staged tables, of different sources or of one, the planner lets a table with a pushed filter (or one that is itself read by keys, or one with at most a tenth of the expected rows) drive the other one, whatever their order in the statement, and pushes the driving side's keys into the read of the driven table in bounded batches. Keys go to another source only with its `AllowKeySetImport`; keys of the same source need no consent. The reduction never changes the result: it uses equalities of `WHERE` and inner joins only, never restricts a table that an outer join preserves, and is left out for masked keys. The declared types of the two columns decide: whole and decimal numbers with such numbers, variable-length text with such text, and `uniqueidentifier` with `uniqueidentifier` on SQL Server. A table joined on any other or undeclared type (`uuid`, date, time, binary, floating point, fixed-length text) is read without keys. Text keys are used only when all of them fit into one batch, because a collation may treat different texts as equal; the `exact_compare` hint on the column lifts this limit. More keys than the bounds: the table is read without them (`DynamicKeySet:MaxKeySetKeys`, `MaxKeySetBatchSize`, `MaxKeySetBatches`).
- **Query analysis**: a statement whose tables all belong to one source runs there as one statement. The analysis then lists no key sets and no subtrees, and the limits above do not apply. `Subtrees` stays empty for every statement.
- **Join keys bound to an HTTP operation argument**: When the join column of a declarative HTTP table is one of its operation arguments (a declared path or query parameter, for example `JOIN dom.api.lookup s ON s.devices = c.serial_number`), the HTTP table is always the driven side and the distinct, non-null join keys of the driving table are sent as that argument. The keys are taken from the driving table's governed rows (row filters and masks already applied); the driving key column must be `Clear` for the caller, and so must the HTTP column when the argument is also a catalog column, otherwise nothing is bound and a required argument fails with `HTTP_REQUIRED_ARGUMENT_MISSING` before any request. A repeatable argument (OpenAPI `array` or a `[]` wire name) that is also a response column is sent as repeated values in batches of `min(MaxKeySetBatchSize, 100)` keys; every other argument gets one request per key (at most `MaxConcurrentRequests` of the table in parallel). Each request is a governed read. Afterwards each row is attributed to its key: a row without the key column gets the requested key, a row that echoes a key that was not requested is dropped. An argument that is not a column is staged as an additional join column typed like the driving key. More than `MaxKeySetKeys` keys, or more than `MaxKeySetBatches` batches, fail a required argument with `LIMIT_EXCEEDED` before any request (an optional argument falls back to the plain read). The binding does not apply when a literal or bound predicate already supplies the argument, to a table under a Virtual Filter, to a table that an outer join preserves, or to chained bindings; join on the qualified argument column itself (not on an expression of it). The audit record of the read carries `keySetFilter`, `keyCount`, `batchCount` (the upstream requests) and `targetColumn`, never key values.
- **Price of a key binding**: A statement that joins on an HTTP operation argument is priced at its row-limit price plus `requests * QueryCost:CostPerSingleRowLookup`. The request estimate is the largest row hint of the other tables (SQL `expected_rows`, HTTP `expectedRows` or `maxPages * defaultPageSize`), at most `MaxKeySetKeys`, divided into batches for a repeatable column argument; when another table has no row hint, no request term is added (the runtime bounds still apply). The dry-run analysis and the execution admission use the same estimate; `keySetPushdowns[].estimatedBatches` reports it.
- **When pushdown is refused**: Predicates on masked columns, non-SQL sources (HTTP, Iceberg, Delta), expressions unsupported by the target dialect pushability matrix, negative filters and string range comparisons on a text column without the `exact_compare` hint (every dialect compares text with its own collation), or predicates incompatible with Virtual Filters are not pushed; they remain for post-staging evaluation in DuckDB.
- **Staging limits (applied after pushdown)**: Staging is bounded per query by `Gateway:WebSql:CrossSource`: `MaxTableCount` (default 5 tables), `MaxStagedRowsPerTable` (50,000), `MaxTotalStagedRows` (200,000), `MaxStagedBytesPerTable` (32 MiB) and `MaxTotalStagedBytes` (128 MiB). A table above `MaxStagedRowsPerTable` fails the query with `ROW_LIMIT_EXCEEDED`, the total row limit with `TOTAL_ROW_LIMIT_EXCEEDED`; results are never truncated silently. Even with pushdown enabled, a table can still hit `MaxStagedRowsPerTable` whenever its selective filter cannot be pushed — for example, a predicate on a masked column or against a non-SQL source — because all caller-visible rows of that table must then be staged before DuckDB filters them.
- **DuckDB execution, function allowlist and additional options**: Remaining joins, filters, aggregations and functions run in embedded DuckDB with DuckDB semantics (for example case-sensitive string comparison, not the source collation) and are validated against `SqlFunctionAllowlists.DuckDb`. Additional controls under `Gateway:WebSql:CrossSource` include `TimeoutSeconds` (default 30), `AllowNonEquiJoins` (default `false`; cartesian and non-equi cross-source joins are rejected unless enabled), `MaxParallelSourceReads` (1..16; independent source reads of one staging request run in parallel up to this bound), and `AllowedHttpAuthModes` (default `None`, `StaticApiKey`, `ClientCredentials`; `ForwardBearerToken` is never permitted and fails closed with `HTTP_AUTH_MODE_DENIED`). `AllowedPlugins` (default empty) lists the HTTP data source plugins whose declared plugin tables may be joined; see [F-EXT-02](f-ext-02-http-plugin-tables.md#5-cross-source-joins). See [Configuration Reference](../reference/configuration.md#gatewaywebsql) for the full option list.
- Timestamps are written as ISO 8601. A zone-less `timestamp` value (for example the result of `convert_timezone`, which is a wall-clock time in the target zone) is written without a `Z` suffix, for example `2023-06-01T10:30:00`; only values that are instants (`timestamp with time zone`, UTC) carry `Z`. Clients must not read a value without `Z` as UTC.

```json
{
  "Gateway": {
    "WebSql": {
      "CrossSource": {
        "Enabled": true,
        "AllowedTransports": [ "WebSql", "Trino", "Rest" ]
      }
    }
  }
}
```


---

## 4. Usage Examples

### 4.1 Trino Client Protocol (`POST /v1/statement`)

**Tested clients.** `TrinoClientCompatibilityTests` runs these clients against the gateway on every full CI run. Other clients that speak the protocol may work but are not tested.

| Client | Version | Tested |
| :--- | :--- | :--- |
| `trino-python-client` with SQLAlchemy (the dialect Apache Superset uses) | 0.341.0 with SQLAlchemy 2.1.10 | connect, version, catalogs, schemas, tables, views, columns, comments, queries with bound parameters (immediate and prepared), typed values, paging, describe, cancel, errors |
| `trino-jdbc` driver (used by DBeaver) | 484 | connect, `DatabaseMetaData` (catalogs, schemas, tables, columns, keys, procedures, types), queries, `PreparedStatement` with and without `explicitPrepare`, result and parameter metadata, `USE`, paging, cancel, errors |
| Trino CLI | 484 | `SHOW`, `DESCRIBE`, `USE`, `PREPARE`, `EXECUTE`, queries, cancel, errors |

**Connection settings.** Use HTTPS and a login the gateway accepts: a bearer token (`access_token` / `accessToken` / `--access-token`) or, where basic authentication is enabled, user and password.

```python
from sqlalchemy import create_engine, text
engine = create_engine("trino://ada:secret@gateway.corp.example:443/sales/dbo")
with engine.connect() as connection:
    rows = connection.execute(text("SELECT id FROM orders WHERE id = :id"), {"id": 7}).fetchall()
```

**Supported statements.**

- `SELECT` through the governed pipeline: the same grants, row filters, masks, limits, prices and audit records as `POST /api/v1/sql`.
- `PREPARE`, `EXECUTE ... USING`, `EXECUTE IMMEDIATE`, `DEALLOCATE PREPARE`, `DESCRIBE INPUT` and `DESCRIBE OUTPUT`. An `EXECUTE` runs as the statement it stands for. `USING` values must be literals (numbers, text, boolean, `NULL`, `DATE`, `TIME`, `TIMESTAMP` with or without a zone, `DECIMAL`, `UUID`, binary); they are sent to the source as typed bind parameters. The grammar allows no expression after `LIMIT` and `OFFSET`, so a parameter there must be a whole number and is written as that number.
- `USE`, `SHOW CATALOGS`, `SHOW SCHEMAS`, `SHOW TABLES`, `SHOW COLUMNS`, `DESCRIBE`, `SHOW CREATE TABLE`, `SHOW FUNCTIONS`, `SHOW SESSION` (always empty).
- Queries over one relation of `information_schema` (`schemata`, `tables`, `views`, `columns`), `system.jdbc` or `system.metadata.table_comments`, limited to what the tested clients send: columns with aliases, `upper` of a column, constants and `CAST(NULL AS ...)` in the select list; `WHERE` with comparisons, `IN`, `LIKE` and `IS NULL` on columns and constants, joined by `AND`, `OR` and `NOT`; `ORDER BY` columns; `LIMIT`.
- `SELECT` without a table for constants, parameters, `version()`, `current_user`, `current_catalog` and `current_schema`.

**Metadata shows only what the caller may see.** A table that does not exist, a hidden table and a table without a readable column give the same error (`TABLE_NOT_FOUND`) in `DESCRIBE`, `SHOW COLUMNS` and `SHOW CREATE TABLE`; `USE` answers a missing and a hidden schema with the same `SCHEMA_NOT_FOUND`.

**Known differences from Trino.**

- Write statements, DDL, `CALL`, `EXPLAIN`, `SHOW STATS`, `SHOW GRANTS`, `SHOW ROLES` and `SHOW CREATE VIEW` are refused.
- The stop button of Apache Superset has no effect, because Superset cancels with `CALL system.runtime.kill_query(...)`: the statement runs until it ends or reaches its time limit.
- There are no transactions and no session properties: `START TRANSACTION`, `COMMIT`, `ROLLBACK`, `SET SESSION`, `SET ROLE` and `SET TIME ZONE` answer `NOT_SUPPORTED`. Clients must stay in autocommit mode, which is the default of all three clients. The time zone of the client has no effect.
- A query on a missing or forbidden table answers `PERMISSION_DENIED`, never `TABLE_NOT_FOUND`, so the answer does not tell the two apart.
- `USING` accepts no expressions, arrays, maps, rows, `infinity()` or `nan()`. `DESCRIBE INPUT` reports every parameter type as `unknown`. `DESCRIBE OUTPUT` runs the statement with `NULL` parameters and one row at most, and leaves catalog, schema, table and `Aliased` empty. Its audit entry has `describeOutput: true`, and on a table with step-up approval it needs its own approval.
- `DECIMAL` values with more than 28 digits are refused (Trino: 38), and a parameter is not accepted where the grammar needs a literal, for example `INTERVAL ? DAY`.
- A column may repeat the schema of its table (`dbo.orders.id`). It is refused with `AMBIGUOUS_NAME` when another relation of the same query, or of a subquery between the column and the table, has the same last name (`hr.orders`, an alias, a derived table or a common table expression `orders`); use an alias.
- Everything else over metadata relations is refused with `NOT_SUPPORTED`: joins, subqueries, grouping, aggregates, `DISTINCT`, `OFFSET` and other functions and expressions. A metadata statement has at most 65,536 characters (a longer one is refused with a message that names the limit), 32 nested levels of parentheses and `NOT`, 64 select items, 1,000 terms in one chain of `AND` or `OR`, and as many sort keys as the relation has columns. Its result is limited to 64 MiB and its run time to `WebSql:ExecutionTimeoutSeconds`. Metadata filters ignore upper and lower case. `information_schema.tables` does not list the metadata relations themselves, and view definitions are not published.
- `SHOW SCHEMAS`, `SHOW TABLES` and `information_schema` without a session catalog list all visible catalogs instead of failing. `SHOW TABLES` of a missing or hidden schema returns an empty list.
- Character types are reported as `varchar` without a length, and times with three fractional digits.
- `version()` returns the version of the gateway. Results are sent directly; the spooled protocol is not offered. The option `validateConnection` of the `trino-jdbc` driver needs a route the gateway does not have; leave it off. Session defaults are written into the statement before it is compiled, so error positions of semantic errors can be shifted.

```bash
# The protocol without a client library:
curl -X POST http://localhost:8080/v1/statement \
  -H "Authorization: Bearer <user-token>" \
  -H "X-Trino-User: ada" \
  -H "X-Trino-Wait-Timeout: 5s" \
  -H "X-Trino-Catalog: sales" \
  -H "Content-Type: text/plain" \
  -d "SELECT order_id, customer_id, total_amount FROM sales.dbo.orders WHERE order_date >= '2026-01-01' LIMIT 10"

# Synchronous Response (completed within 5s):
# {
#   "id": "20261008_080000_00001_abc123",
#   "infoUri": "/ui/query.html?20261008_080000_00001_abc123",
#   "stats": {
#     "state": "FINISHED",
#     "elapsedTimeMillis": 45
#   },
#   "columns": [
#     { "name": "order_id", "type": "varchar" },
#     { "name": "customer_id", "type": "varchar" },
#     { "name": "total_amount", "type": "varchar" }
#   ],
#   "data": [
#     ["ORD-1001", "CUST-42", 1450.00],
#     ["ORD-1002", "CUST-88", 980.50]
#   ]
# }
```

### 4.2 Asynchronous Continuation (Wait Time Exceeded)

```bash
# Initial request with short timeout (e.g. 50ms):
# Response (HTTP 200 OK):
# {
#   "id": "20261008_080000_00002_def456",
#   "nextUri": "http://localhost:8080/v1/statement/executing/20261008_080000_00002_def456/0",
#   "stats": { "state": "RUNNING", "elapsedTimeMillis": 50 }
# }

# Poll continuation URI:
curl -X GET http://localhost:8080/v1/statement/executing/20261008_080000_00002_def456/0 \
  -H "Authorization: Bearer <user-token>" \
  -H "X-Trino-Wait-Timeout: 5s"

# Cancel running statement:
curl -X DELETE http://localhost:8080/v1/statement/executing/20261008_080000_00002_def456/0 \
  -H "Authorization: Bearer <user-token>"
# Response: HTTP 204 No Content
```

**WebSQL statements (`POST /api/v1/sql` with `wait_timeout`).** The synchronous contract is unchanged: a statement still `QUEUED` or `RUNNING` when the wait ends answers `200` with `nextUri`, and additionally carries `Location: /api/v1/sql/statements/{id}` and `Retry-After: 2`; a poll (`GET /api/v1/sql/statements/{id}`) answers `200`, with `Retry-After: 2` while the statement is still active. A finished or failed statement answers `200` without `Retry-After`. Besides `nextUri`, `stats`, `columns` and `data`, the body carries `kind` (`SQL_STATEMENT`), `state`, `createdAt` and `links` (`self`; `cancel` while active). `DELETE /api/v1/sql/statements/{id}` cancels. The Trino protocol (`/v1/statement`) keeps its own continuation model.

**Failed statements.** A failed Trino statement (`POST /v1/statement` and its `nextUri`) and a failed asynchronous WebSQL statement (`/api/v1/sql/statements/{id}`) answer with state `FAILED`, no `data`, and an `error` object:

- `errorType` and `errorCode` are the Trino category of the failure (`USER_ERROR`, `INSUFFICIENT_RESOURCES`, `INTERNAL_ERROR`).
- `errorName` is the stable code that `POST /api/v1/sql` returns in `code` for the same statement, for example `REQUIRED_FILTER_COLUMN_MISSING`, `QUERY_COST_QUOTA_EXCEEDED`, `SQL_FUNCTION_NOT_PERMITTED` or `STEP_UP_REQUIRED`. Generic failures keep the Trino standard name (`PERMISSION_DENIED`, `SYNTAX_ERROR`, `EXCEEDED_TIME_LIMIT`, `QUERY_QUEUE_FULL`, `NOT_SUPPORTED`); an internal failure is always `GENERIC_INTERNAL_ERROR` (Trino) or `INTERNAL_ERROR` (asynchronous WebSQL).
- `message` is the fixed message of the code. On Trino it is followed by ` Hint: <hint>` when the code has a server hint; the asynchronous WebSQL statement returns the hint in a separate `hint` member.
- A Human-in-the-Loop step-up answers `errorName: STEP_UP_REQUIRED` with a `ticketId` member. On Trino the message also names the ticket, because most Trino clients show only the message. After the ticket is approved, the same caller retries the statement with the `X-Autheris-HitL-Ticket: <ticketId>` header. A statement is bound to the caller who submitted it, so no other caller can read the ticket.

### 4.3 Standard WebSQL JSON Endpoint (`POST /api/v1/sql`)

The example is a stored statement with a list parameter, run with values (demo data set). The statement text stays fixed; only `parameters` change between runs.

```bash
curl -X POST http://localhost:8080/api/v1/sql \
  -H "Authorization: Bearer <user-token>" \
  -H "Content-Type: application/json" \
  -d '{
    "sql": "SELECT id, status, amount, created_at FROM finance.public.invoices WHERE status IN (@statuses) AND amount >= @minAmount ORDER BY id",
    "parameters": { "statuses": ["PAID", "PENDING"], "minAmount": 100 },
    "dataSource": "finance",
    "page": { "size": 50 }
  }'
```

The answer (values are illustrative, `next` is an opaque string):

```json
{
  "columns": [
    { "name": "id", "type": "integer", "nullable": false, "masked": false },
    { "name": "status", "type": "varchar", "nullable": true, "masked": false },
    { "name": "amount", "type": "decimal(12,2)", "nullable": true, "masked": false },
    { "name": "created_at", "type": "timestamp(3) with time zone", "nullable": true, "masked": false }
  ],
  "rows": [
    { "id": 1, "status": "PENDING", "amount": 147.42, "created_at": "2026-03-01T12:00:00Z" },
    { "id": 2, "status": "PAID", "amount": 284.84, "created_at": "2026-03-01T12:05:00Z" }
  ],
  "rowCount": 50,
  "truncated": true,
  "page": { "number": 1, "offset": 0, "size": 50 },
  "next": "<opaque token>"
}
```

For the next page send the same body with `"next": "<value of next>"` instead of `page`.

---

### 4.4 Execution Timeouts

A statement that exceeds `WebSql:ExecutionTimeoutSeconds` is answered with `504 Gateway Timeout` as RFC 9457 problem details (`Content-Type: application/problem+json`):

```json
{
  "type": "urn:autheris:problem:websql-execution-timeout",
  "title": "Gateway Timeout",
  "status": 504,
  "detail": "The SQL statement exceeded the execution time limit. Narrow the query (filter, fewer columns, LIMIT) or contact support with the trace id.",
  "code": "SQL_TIMEOUT",
  "traceId": "0HN..."
}
```

The body is written explicitly and never contains the SQL text, an `instance` with the query, the exception type or a stack trace. `code` is the stable error code.

WebSQL adds no ordering of its own. A user `ORDER BY` on a column without an index sorts the whole table in the source and can hit the timeout on large tables; this is by design. Remedy: add an index on the ordering column in the source, narrow the query, or raise `WebSql:ExecutionTimeoutSeconds`.

### 4.5 WebSQL Reference (`POST /api/v1/sql`)

The same content is served to agents in the query guide (`autheris://api/docs/query-guide`, shown only while `Gateway:WebSql:Enabled` is `true`). The OpenAPI document is `GET /api/v1/sql/openapi.json`; it requires authentication and answers like an unknown route while WebSQL is disabled.

#### 4.5.1 Entry points

- HTTP: `POST /api/v1/sql` with a JSON body `{ "sql", "parameters", "dataSource", "view", "page", "next", "resultCache" }`, or the statement alone as `text/plain` or `application/sql`. Optional `resultCache` accepts `{ "maxAgeSeconds"?: <int >= 0>, "store"?: <bool> }`, `"default"`, or deprecated `"bypass"` (alias for `{ "maxAgeSeconds": 0 }`).
- MCP: `query_sql` takes `query` and optional `limit` and `cursor`; it takes no `parameters` and has no `resultCache`. While `hasMore` is true, call it again with the returned `cursor`. `search_catalog` returns each table's `sqlName` (`<catalog>.<schema>.<table>`).

#### 4.5.2 Dialect and names

- Trino grammar, one statement per request. Only `SELECT` is accepted unless `Gateway:WebSql:AllowDml` is enabled; DML is then governed like reads. DML additionally needs a token with the `Sql.Write` scope (in `scp` or the RFC 9068 `scope` claim), an `Idempotency-Key` header and an approved write rule; see the DML checklist in the configuration guide (section 2.19).
- Use `LIMIT n`, not `TOP n`. Name tables `<dataSource>.<schema>.<table>`, or `<schema>.<table>` in the request's `dataSource` (or the default data source). Physical database- or server-qualified names are refused (`INVALID_IDENTIFIER_QUALIFICATION`).
- For "latest row per key" queries, use `LEFT JOIN LATERAL (SELECT ... FROM <table2> WHERE <table2>.<key> = <table1>.<key> ORDER BY <ts> DESC LIMIT 1) AS latest ON true` (or `CROSS JOIN LATERAL` to drop keys with no match). On SQL Server sources this compiles to `OUTER APPLY` / `CROSS APPLY` with `TOP (n)`; `ON` on `LEFT`/`INNER JOIN LATERAL` must be `ON true`.

#### 4.5.3 Parameters and lists

- Write `@name` in the statement and pass the value in `parameters` under `name` or `@name`. Names ignore case; two spellings of one name are refused (400 `BAD_REQUEST`). Inside a string literal or a quoted identifier, `@name` is text.
- Values are string, number, boolean or null; an object is refused (400). Every `@name` in the statement needs a value.
- A JSON array is a list parameter. It is allowed only as the single item of `IN (@ids)` or `NOT IN (@ids)` (`SQL_LIST_PARAM_POSITION`). All elements have one type: string, number or boolean (`SQL_LIST_PARAM_TYPE`). No element is null (`SQL_LIST_PARAM_NULL`). At most `MaxListParameterValues` distinct values (1000 by default, fewer on some data sources) and `MaxListParameters` lists (8) per request (`SQL_LIST_PARAM_TOO_LARGE`).
- Parameter names starting with `__` or with another gateway-internal prefix are reserved and refused (403 `SQL_POLICY_VIOLATION`).
- `LIMIT`, `OFFSET` and `FETCH` take integer literals only; a parameter in their place is not supported. Use `page.size` to choose the rows per call.

#### 4.5.4 Paging (`page`, `next`)

- Request a page with `"page": { "size": n }` (1 to `MaxAllowedRows`, never above 100000, the largest size a page token carries; else 400 `BAD_REQUEST`). The answer carries `page` (`number`, `offset`, `size`) and, while more rows exist, `next`.
- For the following page send the same `sql`, `parameters` and `dataSource` with `"next": "<token>"` (at most 1024 characters). `page` may be left out; if sent, its `size` must match. The token is signed and bound to the statement, the parameter values, the caller, the data source and the transport, and it expires after `Paging:TokenLifetimeMinutes` (15). Otherwise: 400 `SQL_PAGING_TOKEN_INVALID`.
- A paged statement needs a top-level `ORDER BY` and no `LIMIT` or `OFFSET` of its own. End the `ORDER BY` with a unique column (for example the primary key); the gateway adds no ordering.
- `pagingUnavailable` says why there is no `next`: `order_by_required`, `statement_has_limit` or `federated` (the rows come back unpaged under the normal row limit); `offset_limit` (the next offset would exceed `Paging:MaxOffset`, 10000); `caller_not_bindable` (the caller has no stable identity).
- Paging is refused together with `wait_timeout` and for statements other than `SELECT` (400 `SQL_PAGING_UNSUPPORTED`).
- Agent tokens: the agent output guard inspects at most 262144 characters of text values per answer. A page above that is cut after the last whole row that fits before inspection: `rowCount` is the rows delivered, `truncated` is `true`, and `next` is a token, bound like any other, that continues with the first row not delivered (no `next` when none can be issued). A single row above the budget is withheld as before.

#### 4.5.5 Refusals

- Masked columns come back masked (`columns[].masked: true`). They cannot be used in `WHERE`, `JOIN ... ON` or `ORDER BY` (403 `FILTER_ON_MASKED_COLUMN`), nor grouped or aggregated (403 `AGGREGATION_ON_MASKED_COLUMN`). The option `maskedAggregates` (4.5.14) returns such an aggregate as `NULL` instead.
- Only functions the gateway permits for the data source's dialect are accepted; any other function is refused (403 `SQL_POLICY_VIOLATION`).
- Comments (`--` and `/* */`) are accepted and never sent to the data source; a nested block comment is a syntax error. Optimizer hints are not passed on.

- Every refused `INSERT`, `UPDATE` or `DELETE` writes a `WEBSQL_DML_REJECTED` audit record with a closed `denyCode` (for example `READ_ONLY_TOKEN`, `TABLE_SOURCE_MISMATCH`, `WRITE_DENIED`, `COMPILE_REJECTED`) and, where a policy or compiler rule decided, a `policyReason` rule code. The response keeps its fixed code and message; the record holds no value and no statement text. A refusal after the write-ahead intent record is recorded as `WEBSQL_DML_FAILED`.

#### 4.5.6 Time stamps and time zones

- Date-time values are written in ISO 8601. Values of `timestamp with time zone` columns are converted to UTC and carry a `Z` suffix, for example `2026-03-01T12:00:00Z`; values without a zone are written as stored, without `Z`.
- `convert_timezone(from_zone, to_zone, ts)` and `convert_timezone(to_zone, zoned_ts)` return the wall-clock time in `to_zone` as a `timestamp` without zone. Zones are IANA names (`Europe/Berlin`), given as string literals or scalar parameters. At most 8 calls per statement, nested at most 3 deep.
- The two-argument form accepts every value that is known to have a time zone: a column with zone, `CURRENT_TIMESTAMP`, `MIN` or `MAX` of these, and a column of a CTE or derived table that comes from them in every branch of a set operation. The three-argument form accepts a column without zone (also through a CTE or derived table), a `TIMESTAMP` literal, a `CAST(... AS timestamp)`, and `date_add` of these. A value whose origin is not certain, and a value that reads a masked column anywhere, is refused.
- `CAST(<value with time zone> AS timestamp)` drops the zone and is not a conversion: SQL Server keeps the wall-clock time of the stored offset, PostgreSQL uses the zone of the session. On these sources `convert_timezone` refuses such a cast; pass the value itself to the two-argument form. The gateway runs its own DuckDB sessions in UTC, so in a statement over several sources the cast gives UTC.
- Now in local time: `convert_timezone('Europe/Berlin', CURRENT_TIMESTAMP)`. `current_date` and `LOCALTIMESTAMP` follow the database server (SQL Server) or the session (PostgreSQL), and UTC in a statement over several sources.
- One local day, with the limits converted and the column left alone:

```sql
WHERE e.ts >= convert_timezone('Europe/Berlin', 'UTC', CAST(@day AS timestamp))
  AND e.ts <  convert_timezone('Europe/Berlin', 'UTC', date_add('day', 1, CAST(@day AS timestamp)))
```

  The limits are UTC values without zone. SQL Server compares them with a `datetimeoffset` column as UTC. PostgreSQL compares them with a `timestamptz` column in the zone of the session; if that is not UTC, compare `convert_timezone('Europe/Berlin', e.ts)` with the local limits. On a table with a row policy the cast of a parameter is refused (`ROW_POLICY_EXPRESSION_NOT_ALLOWED`); write the day as a literal, `TIMESTAMP '2026-03-29 00:00:00'`.
- Errors: `SQL_TIMEZONE_INVALID` (400), `SQL_TIMEZONE_ARGUMENT` (422), `SQL_FUNCTION_UNSUPPORTED_DIALECT` (422). `SQL_TIMEZONE_ARGUMENT` has a `hint` that names the call by its number in the statement and the permitted form, and the `line` and `column` of the call when known.

#### 4.5.7 Limits and response fields

- Statements up to `MaxQueryLength` characters (64000 by default); request bodies up to 2 MB. Execution stops after `ExecutionTimeoutSeconds` (30 by default; 504 `SQL_TIMEOUT`).
- Without `LIMIT` at most `DefaultMaxRows` rows (1000 by default); a `LIMIT` above `MaxAllowedRows` (10000 by default) is capped. `truncated: true` (and the header `X-Autheris-Truncated: true`) means that more rows existed.
- `staleAsOf` (and the header `X-Autheris-Stale-As-Of`) is present when the result contains rows of a data product that could not be refreshed: the UTC load time of the oldest of them ([configuration guide](../configuration-guide.md)).
- A single cell is limited to 64 MiB (UTF-16 bytes for text, bytes for binary), the same per-value limit as buffered results. Text and binary cells are read through the provider's text reader or stream, which PostgreSQL and SQL Server stream, so a larger cell fails as soon as it passes the limit (providers without a stream are read whole and then checked). The request then fails with 422 `SQL_LIMIT_EXCEEDED` (`ResultBytes`); if part of the response was already sent, the response ends early and is not valid JSON. The limit also applies to the Parquet export.
- Response: `columns` (`name`, `type` as a Trino type name, `nullable`, `masked`), `rows` (objects by column name; arrays in column order with `?format=arrays`), `rowCount`, `truncated`, and when present `page`, `next`, `pagingUnavailable`, `resultCache` (`{ "status": "hit" | "miss" | "store" | "bypass" | "ineligible", "ageSeconds"?: <int>, "reason"?: <string> }`, see section 4.5.12) and `indexHints`. `indexHints` lists tables read without a usable index and the columns an index would help with: `reason: NO_USABLE_INDEX` when the declared indexes do not fit, `INDEXES_UNKNOWN` when the catalog declares no index beyond the key.

#### 4.5.8 Errors

Errors are RFC 9457 problem details (`Content-Type: application/problem+json`) with the members `type` (`urn:autheris:error:<CODE>`), `title`, `status`, `detail`, `code`, `traceId`, `correlationId` and `instance`; some also carry the optional members `line`, `column`, `limit`, `hint`, `retryAfterSeconds`, or `estimatedCost` and `maxAllowedCost` (numbers: the statement's cost estimate and the caller's cost ceiling, on `QUERY_COST_QUOTA_EXCEEDED`). Branch on `code`, never on `detail`.

```json
{
  "type": "urn:autheris:error:SQL_PAGING_TOKEN_INVALID",
  "title": "Bad Request",
  "status": 400,
  "detail": "The paging token is not valid for this request.",
  "code": "SQL_PAGING_TOKEN_INVALID",
  "traceId": "0HN..."
}
```

| Status | Codes |
|---|---|
| 400 | `SQL_SYNTAX_ERROR`, `SQL_PARAMETER_MISSING`, `SQL_LIST_PARAM_*`, `SQL_PAGING_TOKEN_INVALID`, `SQL_PAGING_UNSUPPORTED`, `SQL_VIEW_INVALID`, `SEMANTIC_VIEW_GROUPING_NOT_SUPPORTED`, `QUERY_COST_QUOTA_EXCEEDED` (with `estimatedCost` and `maxAllowedCost`), `BAD_REQUEST` |
| 403 | `SQL_POLICY_DENIED`, `SQL_POLICY_VIOLATION`, `FILTER_ON_MASKED_COLUMN`, `AGGREGATION_ON_MASKED_COLUMN`, `SQL_VIEW_NOT_ALLOWED` |
| 422 | `SQL_CONSTRUCT_NOT_SUPPORTED`, `SQL_LIMIT_EXCEEDED`, `SQL_TIMEZONE_ARGUMENT`, `SQL_NUMERIC_NOT_REPRESENTABLE` (a numeric value outside the range or precision the gateway returns; an Oracle `NUMBER` with more than 28 digits is rounded to 28 digits; a value outside the range of decimal, a PostgreSQL `numeric` with more than 28 digits, or a numeric paging, join or authorized-key value with 28 or more digits is refused; cast the value, for example `CAST(x AS numeric(28,10))` or to text) |
| 429 | `RATE_LIMIT_EXCEEDED` (with `Retry-After` and `retryAfterSeconds`) |
| 504 | `SQL_TIMEOUT` |

Fixed `hint` texts (never statement text or object names): `SQL_SYNTAX_ERROR` carries one when a parameter stands in `LIMIT`, `OFFSET` or `FETCH` (use `page.size`, or rank with `ROW_NUMBER()` and filter `rank <= @n`) or when a keyword is used as an unquoted name. Every `SQL_POLICY_DENIED` carries the same hint on quoting names with upper-case letters or keywords (names are case-sensitive; unquoted names are folded to lower case), identical for a missing and a denied table or column. `SQL_CONSTRUCT_NOT_SUPPORTED` with `construct: "parenthesized query"` (for example a recursive anchor `(SELECT ... ORDER BY ... LIMIT 1)`) names the derived-table form `SELECT x.* FROM (SELECT ... ORDER BY ... LIMIT 1) AS x`.

#### 4.5.9 Structured view (`view`, for data grids)

A client that keeps the statement fixed (an app version, a saved report) can send the filter, sort and total count of a data grid as an optional `view` object instead of building SQL. The view is not SQL. It only narrows and sorts the result of the fixed statement and never reads more than the statement: the gateway wraps the statement as a derived table (`SELECT * FROM (<statement>) AS v WHERE ... ORDER BY ...`) and runs the wrapped text through the same governed pipeline, so row rules, consent, masks, the cost gate and the audit apply to the statement exactly as without a view. Every value is a bound parameter; the audited text holds bind names only.

```json
{
  "sql": "SELECT auftrag, kunde, werk, betrag, datum FROM erp.sales.auftraege WHERE datum >= @ab",
  "parameters": { "ab": "2026-01-01" },
  "view": {
    "filter": { "and": [
      { "column": "werk",   "op": "in",       "values": ["Ehingen", "Nenzing"] },
      { "column": "kunde",  "op": "contains", "value": "bau" },
      { "column": "betrag", "op": "gte",      "value": 10000 } ] },
    "orderBy": [ { "column": "betrag", "direction": "desc" }, { "column": "auftrag" } ],
    "totalCount": true },
  "page": { "size": 1000 }
}
```

- `view.filter`: one condition or a group `and`, `or` (non-empty arrays) or `not`. A condition is `{ column, op, value, caseInsensitive? }` (`eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `contains`, `startsWith`, `endsWith`), `{ column, op, values }` (`in`, `notIn`, `between` with exactly two values) or `{ column, op }` (`isNull`, `isNotNull`). Values are string, number or boolean; a null, object or array value is refused (use `isNull`). `contains`, `startsWith` and `endsWith` match literally (wildcards in the value are escaped). Letter case follows the data source collation by default; setting `"caseInsensitive": true` on `contains`, `startsWith` or `endsWith` compares case-insensitively on every dialect (`LOWER(column) LIKE @p ESCAPE '!'` with the escaped pattern bound in lowercase; rejected on other operators). Null ordering follows the source.
- `view.groupBy`: up to 8 unique output column names of the stored statement.
- `view.aggregates`: up to 16 `{ fn, column?, as }` entries (`fn` is `sum`, `avg`, `min`, `max`, or `count`; `column` is required for `sum`/`avg`/`min`/`max` and optional for `count` -> `COUNT(*)`; `as` is a unique plain identifier up to 64 characters that must not collide with any output column of the stored statement).
- `view.orderBy`: up to 8 `{ column, direction }` entries (`asc` default, or `desc`). When `groupBy` or `aggregates` is used, `orderBy` may reference `groupBy` columns or aggregate `as` aliases. The gateway adds no tie-break column; end the list with a unique column for stable paging.
- `view.totalCount: true` adds `totalCount` (rows of the view — or number of groups when `groupBy` is set — before paging) to the response. It is a second governed statement over the same fixed statement and filter, JSON only (not with `wait_timeout`, Parquet, or ungrouped aggregates).
- Columns are resolved against the output columns the stored statement names, or against the active catalog columns when the statement is `SELECT *` / `SELECT t.*` over a single governed base table. Every expression must be aliased, output column names must be unique, the statement must be a single `SELECT`, and it must not have an `ORDER BY` without `LIMIT`. Otherwise the view is refused with 400 `SQL_VIEW_INVALID`, as is an unknown or non-output column, an unknown member or op, a colliding aggregate alias, or a limit exceeded: filter depth 15, 64 conditions, 1000 list values, 1024 characters per string, 8 groupBy columns, 16 aggregates, 8 sort columns.
- Per-scope disable: token scopes listed in `Gateway:GraphQL:TableRootsOnlyScopes` cannot send `view` over `POST /api/v1/sql` or MCP `query_sql` and receive 403 `SQL_VIEW_NOT_ALLOWED` before view composition; plain fixed statements without `view` remain allowed.
- A masked output column in `filter` or `orderBy` is refused (403 `FILTER_ON_MASKED_COLUMN`), and in `groupBy` or `aggregates` is refused (403 `AGGREGATION_ON_MASKED_COLUMN`) for every value and operator. Metric view inner statements keep their minimum group size and negated-filter rules; base tables keep their row read grant requirement.
- Paging works as in 4.5.4. A `view` request may also pass `page.offset` (0 up to `Paging:MaxOffset`, requiring `view.orderBy` when greater than 0 and not combinable with `next`) to jump directly to a grid row window without walking the `next` chain; the returned `next` token is still bound to the wrapped statement and to the view values, so it does not continue under another filter. For a single-table statement with a declared primary key, paged views with `view.orderBy` automatically append any missing projected primary-key columns as `ASC` tie-breakers and continue beyond `Paging:MaxOffset` via NULL-safe keyset paging (honouring per-dialect `NULLS FIRST`/`NULLS LAST` placement across PostgreSQL, SQL Server, Oracle, DuckDB and Databricks).
- A view on a statement that reads more than one data source (cross-source) is refused.
- MCP: `query_sql` takes the same `view` object as an optional argument, and returns `totalCount` when asked.

### 4.5.10 Result Materialization in DuckDB (`POST /api/v1/sql/materializations`)

For interactive filter/sort/group/page follow-up queries (for example AG-Grid server-side row models) over slow sources such as Databricks, a governed WebSQL statement can be materialized once into a node-local, identity-isolated in-memory DuckDB copy:

- **Opt-in & budgets**: Reuses per-source `DataSources:Connections:<name>:ResultCacheTtlSeconds > 0` (ceiling 1 h, `AutherisEnforced` only; delegated sources and per-user credential sources are refused) and `Gateway:WebSql:ResultCacheMaxMegabytes > 0`. Per-copy caps follow `CrossSource:MaxStagedRowsPerTable` (default 50,000 rows) and `CrossSource:MaxStagedBytesPerTable` (default 32 MiB); per-user and global memory caps use LRU eviction.
- **Materialize**: `POST /api/v1/sql/materializations` (or `POST /api/v1/sql` with `"materialize": true`) executes the governed statement once (applying RLS, column masking and denied-column checks), captures authoritative governance and table epochs, and returns `{ handle, kind: "MATERIALIZATION", expiresAt, rowCount, truncated, nodeId, columns, links: { self } }` with `Cache-Control: no-store`. `POST /api/v1/sql/materializations` accepts the optional `Idempotency-Key` header: a retry with the same key and body replays the first answer (same handle) instead of materializing again. Lifetimes enforce both an idle TTL (15 min) and the absolute TTL ceiling (up to 1 h).
- **Follow-up queries**: Reference the opaque signed handle in `POST /api/v1/sql` via `SELECT ... FROM materialized."<handle>" WHERE ... ORDER BY ... LIMIT ...`. Follow-up statements are read-only `SELECT` queries executed in a sandboxed DuckDB session (`enable_external_access=false`, `SqlFunctionAllowlists.DuckDb`, no DML/DDL) and audited with `served_from=materialization`, `materialization_id`, and `source_statement_digest`.
- **Status probe**: `GET /api/v1/sql/materializations/{handle}` validates caller binding, TTL, live governance epochs and the current access decision of the tables without returning row data (`200` with `{ kind, expiresAt, rowCount, truncated, nodeId, links: { self } }`, or `410`).
- **Missing or invalid handles (`410 MATERIALIZATION_EXPIRED`)**: Any expired, evicted, governance-invalidated, unknown, tampered, or foreign handle returns `410 Gone` with `{ status: 410, code: "MATERIALIZATION_EXPIRED", reason: "ttl | evicted | governance_changed | unavailable", title: "..." }` and `Cache-Control: no-store` (audited). Foreign, tampered, or unknown handles always receive the same `reason: "unavailable"` response so handle existence cannot be probed across identities.
- **Client pattern**: On `410 MATERIALIZATION_EXPIRED`, re-materialize the source query **once** and retry the follow-up query **once**; never loop.

### 4.5.11 Semantic Layer Surface (`semantic.metrics`)

When a dbt semantic manifest (`semantic_manifest.json`, including dbt 1.12 manifests written by `dbt parse`) is imported via `POST /api/v1/integrations/dbt/semantic-manifest`, clients can query governed metrics directly over WebSQL (`POST /api/v1/sql`) and MCP (`query_sql`) against `semantic.metrics` (or `semantic.<model_name>`). The catalog form `semantic.<domain schema>.<model_name>` is accepted only with the deployment's own domain schema; any other schema is answered like an unknown model. Data products are queried by their short name `products.<schema>.<name>` (the full catalog form with the domain schema stays accepted); the domain schema is added by the server and never appears in client-visible names.

```json
{
  "sql": "SELECT region, total_revenue, completed_revenue_share, variance_pct FROM semantic.metrics WHERE (@region IS NULL OR region = @region) GROUP BY region ORDER BY total_revenue DESC",
  "parameters": { "region": "EU" }
}
```

- **Aggregate-only surface**: Every statement must select at least one registered metric (or `MEASURE(<metric>)`); `SELECT *` and raw row reads without metrics are refused with the same indistinguishable access-denied error (`403 SQL_POLICY_DENIED`).
- **dbt 1.12 manifest semantics**:
  - **Metric filters**: Supports both dbt 1.12 object form (`{"where_filters": [{"where_sql_template": "..."}]}`) and string templates using `Dimension('entity__dim')`, `TimeDimension('entity__dim', 'grain')` (the column is compared truncated to the grain, as `date_trunc('grain', column)`; the grains are second, minute, hour, day, week, month, quarter and year), and `Entity('entity')`, including dimensions on related semantic models reachable via non-fan-out entity joins.
  - **Simple metrics**: Supports both measure-backed metrics and dbt 1.12 measure-less metrics (`type_params.metric_aggregation_params` with `semantic_model`, `agg`, `expr`, and `agg_time_dimension`).
  - **Ratio and derived metrics**: Ratios evaluate `numerator` / `denominator` as independent metric units preserving their own filters; derived metrics evaluate `type_params.expr` over `type_params.metrics` aliases and per-input filters with arithmetic, comparisons, boolean logic (`AND`, `OR`, `NOT`, `IS NULL`, `IS NOT NULL`), `CASE ... WHEN ... THEN ... ELSE ... END`, `coalesce`, `nullif`, `abs`, and `round`. Unsupported expression constructs or time offsets fail explicitly with a validation error code at import rather than returning `null`.
  - **Entity and dimension `expr`**: Joins, `GROUP BY`, `SELECT`, and `WHERE` resolve each entity and dimension to its declared `expr` (falling back to `name` when `expr` is absent).
- **Per-metric filter isolation and fan-out protection**: Metrics with distinct filters are evaluated per filter set and merged by group key so filters never leak across sibling metrics or ratio/derived inputs. Joins follow declared `primary`/`unique` entity relationships; one-to-many joins from a primary/unique entity to a foreign entity that would duplicate measure rows are refused.
- **Certification, post-processing, and `view`**: Direct metric and dimension projections are reported as `certified: true`; ad-hoc arithmetic and post-processing window functions (`RANK`, `DENSE_RANK`, `ROW_NUMBER`, `SUM(...) OVER (...)`) are marked `certified: false` with `uncertifiedColumns`. The post-processor computes only what it can compute exactly, and refuses the rest when the statement is parsed (`400 SEMANTIC_EXPRESSION_NOT_SUPPORTED`): `GROUP BY` takes dimension names (no positions or expressions); window functions are `ROW_NUMBER`, `RANK`, `DENSE_RANK` and `SUM`, `AVG`, `COUNT` over the whole partition (without `ORDER BY` or a frame inside `OVER`); scalar functions are `measure`, `coalesce`, `nullif`, `round` and `abs`; `CAST` is not supported; `HAVING` may reference only selected columns or aliases; `ORDER BY` takes names, not positions. Structured `view.filter`, `view.orderBy`, and ungrouped `view.totalCount` work over `semantic.*`; `view.groupBy` and `view.aggregates` are refused with `400 SEMANTIC_VIEW_GROUPING_NOT_SUPPORTED` (specify the desired grain directly in the semantic query's `GROUP BY`).
- **Names and time conditions**: Every `GROUP BY`, `ORDER BY` and filter name of a semantic query (and of the metric query endpoints) is resolved to a declared dimension, entity, time dimension with a standard grain (or `metric_time`), or, in filters, a column of the queried base tables; any other name is refused with `400`, and a name from a request is always planned as one quoted identifier, never as a SQL expression. A time condition is applied to the rows in the SQL of the backend. Only with cumulative or offset metrics is it applied to the finished groups, and then only if it uses the grouped time dimension at the same or a coarser grain (otherwise `400`). A cumulative metric must aggregate with `sum` or `count` (a manifest with another aggregation is rejected with `CUMULATIVE_NON_ADDITIVE`), and a window or grain-to-date needs a time dimension in `GROUP BY` and must be made of whole periods of the requested grain. Measures of one model that declare different `agg_time_dimension` values are queried in separate legs when `metric_time` is used, and the legs are merged by group key.
- **Governance**: Every involved backing model enforces table or metric-scoped consent, caller RLS row filters, masked-column aggregation refusal (`403 AGGREGATION_ON_MASKED_COLUMN`), minimum group size suppression, and audit logging. An explicit Deny on an input metric of a ratio or derived metric denies that metric as well. REST (`/api/v1/analytics/metrics/query`), GraphQL, OData and MCP `query_metrics` use the same metric query and access evaluation, so a caller reaches the same metrics on every surface.
- **Bound parameters**: `@name` parameters work in `WHERE` (including the optional-filter form `(@p IS NULL OR col = @p)`), `HAVING`, and the outer `view` filter. A parameter value in `WHERE` is never written into the SQL sent to the source: it is bound as a parameter of the planned read, so row filters and masking apply exactly as for the same statement with a literal. `LIMIT @n`, `OFFSET @o` and `FETCH FIRST @n ROWS ONLY` take a non-negative integer (any other value answers `400 SQL_SYNTAX_ERROR`). A list value (JSON array) has no position on the semantic surface (`400 SQL_LIST_PARAM_POSITION`), and an omitted parameter answers `400 SQL_PARAMETER_MISSING`.

### 4.5.12 Result Cache (`resultCache`)

When the gateway result cache (`Gateway:WebSql:ResultCacheMaxMegabytes > 0`) and the target data source (`DataSources:Connections:<name>:ResultCacheTtlSeconds > 0`, hard max 3600 s) are both enabled, plain JSON and Parquet requests on `POST /api/v1/sql` participate in the node-local result cache. Every cached hit still executes authentication, SQL AST rewriting, row-filter and column-masking governance, cost admission, rate limiting, and a fail-closed `ALLOW` audit log before the first row; only source execution is skipped.

- **Client options (`resultCache`):**
  - Omitted, `null`, `"default"`, or `{}`: default behavior (`store: true`, source TTL ceiling). Serves an unexpired, same-epoch entry and stores a complete result on a miss.
  - `{ "maxAgeSeconds": <int >= 0>, "store": <bool> }`: both fields are optional. `maxAgeSeconds` caps the maximum age of an entry the caller accepts; `store` (default `true`) controls whether a fresh result may be stored.
  - `"bypass"` (deprecated alias): equivalent to `{ "maxAgeSeconds": 0 }` (`store: true`). Kept for backward compatibility; prefer `{ "maxAgeSeconds": 0 }` (or `{ "maxAgeSeconds": 0, "store": false }` when refreshing without storing).
  - **Validation:** Negative, floating-point, overflowing, `null`, or non-numeric `maxAgeSeconds`, non-boolean `store`, unknown object properties, duplicate property names, unrecognized strings, or non-string/non-object JSON values answer `400 BAD_REQUEST` without echoing the supplied value.
- **Clamping by source TTL:** The effective maximum age is `min(maxAgeSeconds, source TTL)`. A request can shorten the maximum freshness window for its own read, never extend it. A `maxAgeSeconds` above the source TTL is clamped to the source TTL (never rejected) and never serves an entry past its TTL or across a governance/table epoch change.
- **Age check and single-flight:**
  - An existing valid entry is served as a `hit` only when its age (`now - storedAt`) is at most the effective maximum age. When an existing entry is older than `maxAgeSeconds` (while still within the source TTL), it is left untouched on `miss` (`reason: "max_age"`), the statement re-executes, and a fresh complete result replaces the entry when `store: true`.
  - `maxAgeSeconds: 0` never serves from the cache and never joins a running single-flight fill. For `maxAgeSeconds > 0`, a request joins an in-flight fill only when that fill started within `now - maxAgeSeconds`.
- **`store: false`:** Never reserves memory, never registers a single-flight fill, never commits an entry, and never writes a too-large tombstone. Lookup still honours `maxAgeSeconds` (`{ "store": false }` alone may serve a young entry without touching the global or per-user LRU; `{ "maxAgeSeconds": 0, "store": false }` neither reads nor writes, leaving the caller's entries and caps untouched).
- **Paged requests:** `maxAgeSeconds` applies to the cached full result from which pages are sliced. With `store: false`, a hit cuts the requested page window from the cached full result, while a miss executes only the requested page uncached without collecting the full result. Keyset `next` pages remain outside the cache. A first page (offset 0) whose statement cannot take a page (`pagingUnavailable`: `statement_has_limit` or `order_by_required`) runs like the unpaged statement and uses the same cache entry as the request without `page`; the response keeps `pagingUnavailable` and has no `next` on hit and miss.
- **Response `resultCache` object:** Present only on JSON responses when the cache is enabled and participated:
  - `status`: `"hit"`, `"miss"`, `"store"`, `"bypass"`, or `"ineligible"`.
  - `ageSeconds`: present on `"hit"` so clients can display data freshness.
  - `reason`: fixed code when nothing was served/stored, including `"max_age"` (existing entry exceeded `maxAgeSeconds`), `"store_disabled"` (`store: false` and no entry stored), `"too_large"`, `"incomplete"`, `"source_disabled"`, `"volatile_function"`, `"governance_changed"`, and `"keyset_page"`.
- **MCP `query_sql`:** Keeps having no `resultCache` parameter.

### 4.5.13 Dry run (`dryRun`)

`"dryRun": true` analyzes the statement for the caller without executing it. The analysis is the one of `POST /api/v1/governance/queries/analyze` and MCP `analyze_query` (syntax, catalog, consent and mandatory filters, permitted functions, cost estimate), so the verdict is the same as theirs for the same caller and statement. Nothing is compiled for execution, no data source is contacted, and no rows, `next` token or statement handle are returned.

```json
POST /api/v1/sql
{ "sql": "SELECT id, total FROM sales.dbo.orders WHERE status = @s", "parameters": { "s": "OPEN" }, "dryRun": true }

200 OK
{
  "dryRun": true,
  "verdict": "ALLOWED",
  "errorCode": null,
  "message": null,
  "costEstimate": { "estimatedCost": 12, "maxAllowedCost": 100, "isWithinCostLimit": true, "rowsPerRequest": 50, "requests": 1 },
  "maskedColumns": null,
  "indexHints": null,
  "diagnostics": null
}
```

- The access levels are those of the decision that the execution makes for the same caller, scope and table: grants and their conditions, unmask grants, owner grants, protection classes, access profiles and restricted scopes count as they do there. A role never replaces a grant: an administrator or an approver without read access gets `DENIED`. A statement that the execution answers with masked output columns gets `ALLOWED`, and `maskedColumns` lists the masked columns (`dataset`, `column`). Columns that a common table expression or a subquery selects are listed by their names in the catalog, also when the outer block renames or drops them. For an allowed statement `null` means that every column is clear; a denied statement always has `null`. MCP `analyze_query` answers the same and leaves the member out instead of `null`. In the full analysis clear access to them stays listed in `maskedColumnExceptions` with `isRequired: false`, because it can be requested but the statement runs without it. A statement that the execution refuses because it filters, joins, groups or aggregates by a masked column gets `DENIED` with the code of the execution.
- A denied statement is still `200` with `verdict: "DENIED"`, the code and fixed message of the first blocking diagnostic in `errorCode`/`message` (`SQL_POLICY_DENIED` when no diagnostic names the reason) and the `diagnostics` list (`code`, `message`, `location`, `function`, `construct`, `hint`). Hidden tables are never named.
- `dryRun` cannot be combined with a `CALL` statement, `view`, `next` or `materialize` (400 `INVALID_QUERY`). Without an analysis service the answer is 501 `NOT_IMPLEMENTED`.
- **Semantic statements** (`semantic.metrics`, `semantic.<model>`, `MEASURE()`, see 4.5.11) are planned on their execution path with the request `parameters`: metric resolution, consent, column access and masking of the grouped, measured and filtered columns, the negated-filter guard and backend routing. No source, result cache or time spine is read and no step-up ticket is opened. A refusal answers `verdict: "DENIED"` with the code and fixed message the execution of the same statement answers (for example `SQL_POLICY_DENIED`, `AGGREGATION_ON_MASKED_COLUMN`, `SQL_PARAMETER_MISSING`) and one `diagnostics` entry; a failure that is not a refusal (throttling, an unavailable service) is answered as by the execution. An admitted statement answers `ALLOWED` with `costEstimate.estimatedCost` priced like a governed aggregation (base weight, plus one weight per grouping dimension and per metric; `maxAllowedCost` is the installation statement ceiling) and a `semantic` object (`certified`, `backend`, `enforcement`, `uncertifiedColumns`, `minimumGroupSize`, `manifestVersion`).
- The request is audited as a WebSQL request with the detail `dry_run`.

---

### 4.5.14 Masked aggregates as NULL (`maskedAggregates`)

By default a statement that aggregates a masked column is refused (403 `AGGREGATION_ON_MASKED_COLUMN`). With `"maskedAggregates": "null"` the select item is returned as a typed `NULL` instead, so a caller who may not see the values can still check the shape of a result: columns, types, groups and row count.

```json
{
  "sql": "SELECT region, order_month, SUM(net_amount) AS amount, COUNT(*) AS n FROM demo.main.orders GROUP BY region, order_month ORDER BY region, order_month",
  "maskedAggregates": "null"
}
```

```json
{
  "columns": [
    { "name": "region", "type": "varchar", "nullable": true, "masked": false },
    { "name": "order_month", "type": "integer", "nullable": true, "masked": false },
    { "name": "amount", "type": "decimal(38,2)", "nullable": true, "masked": true },
    { "name": "n", "type": "bigint", "nullable": true, "masked": false }
  ],
  "rows": [ { "region": "North", "order_month": 1, "amount": null, "n": 17 } ],
  "rowCount": 1,
  "truncated": false
}
```

- **Value.** The value is the string `"null"`. Leaving the option out or sending the JSON literal `null` keeps the default; any other value is refused (400 `BAD_REQUEST`). MCP `query_sql` and `analyze_query` take the same option (another value is `INVALID_PARAMS`).
- **What is replaced.** The whole item, when an aggregate or window function in it reads a masked column in its arguments: `SUM(m)`, `COALESCE(SUM(m), 0)`, `SUM(m) / NULLIF(SUM(b), 0)`, `SUM(m) OVER (PARTITION BY region)`. The aggregate is not sent to the source. Without `GROUP BY` the statement still returns exactly one row. A column that is masked only for some rows is `NULL` for all rows, never a partial aggregate.
- **What stays refused.** A masked column in `WHERE`, `JOIN`, `GROUP BY`, `HAVING`, `ORDER BY`, `FILTER (WHERE ...)` or `OVER (PARTITION BY / ORDER BY ...)`, also through an alias, an ordinal, a CTE or a subquery; `GROUP BY ALL`; items inside a `WITH RECURSIVE` definition; metric views; an item whose alias is used in a part of the block that stays.
- **Type.** A direct aggregate of a column has the type the source reports, arithmetic the right family. When the type cannot be derived the refusal carries the `hint` "Wrap the item in CAST(... AS type) or leave it out."
- **Names.** An item without an alias is named `_col{position}`; use an alias. In a join, qualify every column and give every item its own alias: a clear column that has the same name as a masked column of another joined table is treated as masked, so its aggregate is `NULL` too.
- **Values computed from the item.** An outer query sees `NULL`: `COALESCE(a, 0)` over such a column of a CTE returns 0. Every such column is reported with `masked: true`. `DISTINCT` and `UNION`, `INTERSECT` and `EXCEPT` work on the masked output, so they can return fewer rows than for a caller who sees the column.
- **Errors inside the item.** The source never sees a replaced item, so an error in it (for example an ungrouped clear column) appears only for a caller who sees the column.
- **Paging and dry run.** Send the option again with every `next` request; without it the token is refused (400 `SQL_PAGING_TOKEN_INVALID`). `dryRun`, `analyze_query` and `POST /api/v1/governance/queries/analyze` (`queries[].maskedAggregates`) judge the statement with the option. Clear access to a masked output column stays listed in `maskedColumnExceptions` with `isRequired: false`, and `outputColumns` and `maskedColumns` name the column.
- **Not supported.** Together with `CALL`, `materialize`, a query on a materialized result or Parquet output: 400 `BAD_REQUEST`, because these outputs lose the `masked` flag. Data modification, cross-source and semantic statements: 422 `SQL_CONSTRUCT_NOT_SUPPORTED` with `construct: "maskedAggregates"`. The other surfaces (Trino protocol, Arrow, async jobs, saved endpoints, OLAP) do not have the option.
- **Audit and approvals.** The `WEBSQL_QUERY` record and the denied record carry `maskedAggregates: "null"`. A step-up approval covers the statement with exactly this option.

## 5. Configuration Example

```json
{
  "Gateway": {
    "WebSql": {
      "Enabled": true,
      "DefaultDataSourceName": "default",
      "DefaultMaxRows": 1000,
      "MaxAllowedRows": 10000,
      "MaxQueryLength": 64000,
      "MaxListParameterValues": 1000,
      "MaxListParameters": 8,
      "AllowDml": false,
      "MaxAffectedRows": 1000,
      "ExecutionTimeoutSeconds": 30,
      "Paging": { "MaxOffset": 10000, "TokenLifetimeMinutes": 15 }
    },
    "RowLimits": {
      "Trino": { "DefaultMaxRows": 5000, "MaxAllowedRows": 25000 },
      "Parquet": { "DefaultMaxRows": 50000, "MaxAllowedRows": 100000 },
      "SqlEndpoints": { "DefaultMaxRows": 5000, "MaxAllowedRows": 20000 },
      "ArrowExport": { "DefaultMaxRows": 25000, "MaxAllowedRows": 100000 }
    }
  }
}
```
