# F-DATA-06: Governed REST Data API & System Virtual Tables

## 1. Overview & Business Value

The **Governed REST Data API** (`GET /api/v1/data/{domain}/{schema}/{table}`) provides a lightweight, performant, and fully governed RESTful query interface over heterogeneous enterprise datasets. It bridges the gap between complex GraphQL queries, analytical WebSQL commands, and citizen developer / REST-centric enterprise applications.

Crucially, all REST requests pass through the exact same Zero-Trust Policy Decision Point (PDP) as GraphQL and WebSQL:
- **Zero-Trust Consent Enforcement:** Access is validated against data-owner consents and ReBAC (Zanzibar) policies.
- **Pre-Storage Dynamic Data Masking:** Column masking (HMAC pseudonymization, partial masking, nullification) is applied natively before serializing results.
- **Row-Level Security (RLS) Pushdown:** SQL predicates are pushed directly to the underlying SQL engines or evaluated in-memory for HTTP/REST sources.
- **Protocol Symmetry:** a dataset answers the same governed decision on the REST Data API, WebSQL, GraphQL and OData.

## 2. API Specifications

### 2.1 Table Query Endpoints

```http
GET /api/v1/data/{domain}/{schema}/{table}?limit=50&offset=0&select=id,name,status&filter=status eq 'ACTIVE'&orderBy=name
GET /api/v1/data/{domain}/{schema}/{table}/{id}
GET /api/v1/data/{datasetId}            (e.g. /api/v1/data/sales.dbo.customers)
Host: autheris.company.internal
Authorization: Bearer <jwt-or-api-key>
Accept: application/json
```

`GET /api/v1/data/{domain}/{schema}/{table}/{id}` addresses one record by the table's declared single-column primary key, with the same key resolution as `PATCH` and `DELETE` on `{key}`: an integer column type compares `{id}` as a 64-bit integer, every other type as text. The answer is the page envelope with at most one row (`limit` 1); an `{id}` that is not an integer for an integer key reads no row. A table without a declared single-column primary key answers `400 PRIMARY_KEY_REQUIRED`, but only after the read was authorized: an unknown or denied table answers the fixed `403` instead.

#### Query Parameters:
- `limit` (int, default 50): Number of rows to return (capped at 1000).
- `offset` (int, default 0): Number of rows to skip.
- `select` (string): Comma-separated list of projected columns.
- `filter` (string): Filter expression translated to AST predicates.
- `orderBy` (string): Ordering expression. Ordering on masked or denied columns is rejected.
- `count` (`true`/`false`, default `false`): Opt-in total row count, returned as `totalCount` (see [Total count](#total-count)).
- `after` (string): Keyset cursor, the `nextCursor` of the previous page (see [Keyset paging](#keyset-paging)).
- `Accept` Header: Supports `application/json`, `application/vnd.apache.parquet`, or `application/vnd.apache.arrow.stream`.

The response envelope contains `offset`, `limit`, `hasMore`, `truncated`, `columns` and `data`; `count` is the number of rows on the page. `totalCount` is present only with `count=true`, and `nextCursor` only when a keyset cursor is issued. `limit` is the effective page size: a requested `limit` above 1000 or above the scope's `MaxResultRows` is lowered. When that lowering cut rows that exist, `truncated` is `true` and the response carries `X-Autheris-Truncated: true`; `hasMore` alone means the next page exists.

#### Pagination:
**Single-source SQL tables** push the page down to the database. The service emits the Trino form `OFFSET n ROWS LIMIT m` (with `m = limit + 1`; the extra row populates `hasMore`) through the governed compile path, and each dialect generator emits its native pagination (`LIMIT/OFFSET`, `OFFSET .. ROWS FETCH NEXT .. ROWS ONLY`, and so on). No rows are skipped in the gateway, so a deep page costs O(limit) in the gateway. Row-level security is part of the compiled WHERE clause, so the offset applies after it.
- `offset` must not exceed `Analytics:DatasetApi:MaxOffset` (default `100000`, valid range `0` to `10000000`, validated at startup).
- `limit + 1` must not exceed the effective cap, the smaller of `10000` and `WebSql.MaxAllowedRows` (when greater than 0).
- Default ordering without an explicit `orderBy` follows [F-GOV-21](f-gov-21-declared-table-keys-and-read-ordering.md#52-default-read-ordering): declared primary key, declared unique index, column `Meta` marker key, the `(client_id, ts)` convention, then all columns that are readable in clear text and have an orderable type, in catalog order. A key or index with any column that is not readable in clear text for the caller is skipped as a whole. An explicit `orderBy` gets the default ordering columns it does not name as ascending tiebreaker. When no orderable clear column exists, a positive `offset` is rejected with `400`, and a first page is rejected with the same `400` when more rows exist; the message names no column. Catalogs do not invent a key: a table has no primary key unless one is declared.

**Cross-source tables** (lakehouse, HTTP declarative and HTTP plugin sources, served through federation) cannot take a pushed-down offset. A request reads `offset + limit + 1` rows with a plain `LIMIT` and the first `offset` rows are skipped in the gateway. `offset + limit` is therefore bounded by the smallest of `10000`, `WebSql.MaxAllowedRows` (when greater than 0) and `DuckDbOlap.MaxResultRows`.

Violations of these bounds are answered with `400 Bad Request`. If the SQL layer truncates the result before the requested rows are complete, the request fails closed with `400` instead of returning a short page with `hasMore=false`.

#### Total count:
With `count=true` the service runs the governed count statement of the shared table-read planner (`SELECT COUNT(*)` over the same table, access decision and client `filter`, the path GraphQL `totalCount` and OData `$count` use) through the governed compile path, which applies the caller's row policy to it exactly as to the page. `totalCount` is therefore the number of rows the caller could page through, never a count of rows hidden by the row policy, and it ignores `limit`, `offset` and `after`. Required filter columns apply to the count as to the page. Cross-source tables (lakehouse and HTTP-backed sources, and statements the router sends to the federated engine) cannot be counted on the governed path: the request is answered with `501 NOT_IMPLEMENTED` (`The total row count cannot be determined for this data source.`), never with the number of rows on the page. For lakehouse and HTTP-backed tables this happens before any row is read. A filter on a column that is masked or denied for the caller is rejected for the count as for the page.

#### Keyset paging:
A page is continued by key instead of by offset when the table's keyset key is usable for the caller: the declared primary key (else the first declared unique index), every column readable in clear text, and equal to the caller's default read ordering ([F-GOV-21](f-gov-21-declared-table-keys-and-read-ordering.md#52-default-read-ordering)), so the order of existing requests does not change. Then a page without `orderBy` that has more rows carries `nextCursor`, provided the projection (`select`) contains the key columns. The next page is requested with `after=<nextCursor>` and the same `select` and `filter`; the service adds a seek predicate (`key > cursor value`, `<` for a descending key column, lexicographic over composite keys) as parameters, so rows inserted or deleted before the cursor do not shift later pages.

- The cursor is opaque and signed with `RestApi:BulkStream:SigningKey` (the bulk-stream cursor key; Development uses an instance-local key when unset). It is bound to the caller, the table, the key columns and their directions, and the request shape (the `filter` text and the projection), and it expires after 24 hours. A cursor of another caller, table, filter or projection, a GraphQL or bulk-stream cursor, an expired or modified cursor is answered with `400 INVALID_CURSOR` (`The supplied cursor is invalid.`) without reading rows.
- `after` cannot be combined with `offset > 0` or `orderBy` (`400 INVALID_QUERY`). A table without a usable key, a cross-source table, or a key column that is masked or denied for the caller is answered with `400 KEYSET_STREAMING_UNAVAILABLE`.
- The seek predicate never satisfies a required filter column; the client `filter` must do that as on every page.
- `count`, `after` and the projection are part of the step-up payload, so an approved step-up ticket covers exactly the page it was issued for.

```http
GET /api/v1/data/sales/dbo/orders?limit=100&count=true
-> { "count": 100, "hasMore": true, "totalCount": 1832, "nextCursor": "v2|...", ... }
GET /api/v1/data/sales/dbo/orders?limit=100&after=v2%7C...
```

#### Cross-Source Transport:
REST reads of federated sources use the transport name `Rest`. Federation is only permitted for transports listed in `WebSql.CrossSource.AllowedTransports` (default: `WebSql`, `Trino`); `Rest` must be added explicitly to enable REST federation. A request without a transport is rejected. Policy denials are returned as a generic `403` that does not disclose the federation policy or the table.

### 2.2 Row Writes

```http
POST   /api/v1/data/{domain}/{schema}/{table}            insert (with ?upsert=true: upsert)
PATCH  /api/v1/data/{domain}/{schema}/{table}/{key}      update by primary key
DELETE /api/v1/data/{domain}/{schema}/{table}/{key}      delete by primary key
Content-Type: application/json
Idempotency-Key: <client key, at most 256 characters>
```

The row routes are the REST form of the GraphQL row mutations (`insertDatasetRow`, `upsertDatasetRow`, `updateDatasetRowByPk`, `deleteDatasetRowByPk`) and run through the same bounded row write service: active table write policy, write grants and write rules, column checks, server-stamped columns, the caller's SELECT row policy (checked before execution for inserts and upserts, part of the `WHERE` clause for updates, upserts and deletes), the data source transport allowlist, the dedicated `WriteConnectionString`, a transactional data source (every write runs in a transaction; a Databricks target is refused with `403 DML_NOT_SUPPORTED_FOR_SOURCE` and audited as `WEBSQL_DML_REJECTED`, before any connection), write budgets, idempotency and the fail-closed DML audit (`WEBSQL_DML_EXECUTED` with `transport: "REST"`). The access decision point evaluates them with the `Rest` transport; like GraphQL, a REST write is denied unless the table has an explicit table write policy.

- **Availability:** the routes are mapped only when `Gateway:WebSql:AllowDml` is `true` and the REST data family (`Gateway:RestApi:DataEndpoint:Enabled`) is on. With the defaults (`AllowDml = false`) they do not exist.
- **Body:** a flat JSON object of column names and scalar values (`POST`: the row, `PATCH`: the changed columns). Strings, integers (64-bit), other numbers (double), booleans and `null` map to the same values as the GraphQL `RowFieldInput`. Nested objects or arrays, a column named twice (case-insensitive) and a body that is not an object are rejected with `400 VALIDATION_ERROR`. `Content-Type` must be `application/json` (`415` otherwise, so HTML forms and `text/plain` cross-site requests never reach a write); the body is limited to 256 KiB (`413`).
- **Key:** `{key}` addresses a table with a single-column primary key (integer column types are parsed as 64-bit integers, all others are passed as text). Tables with a composite key are written through the GraphQL `updateDatasetRowByPk` / `deleteDatasetRowByPk` mutations. A key of a row the caller may not write (outside the row policy) changes nothing and is answered like a missing row (`affectedRows: 0`).
- **Idempotency:** `Idempotency-Key` is required (`400 IDEMPOTENCY_KEY_REQUIRED`). The key is scoped to caller, table and operation and kept for 24 hours; a repeated request with the same payload returns the stored result with `replayed: true` without a second write, a different payload under the same key is answered with `409 IDEMPOTENCY_CONFLICT`. GraphQL row mutations and REST routes share the key space.
- **Response:** `200 {"dataset", "operation", "affectedRows", "replayed", "idempotencyKey"}` (the GraphQL `RowWritePayload`).
- **Errors** (problem details with a fixed text per code, never the internal reason): `401 UNAUTHORIZED`; `403 READ_ONLY_TOKEN`, `ACCESS_DENIED`, `TARGET_NOT_WRITABLE`, `REQUIRED_ROW_FILTER_MISSING`, `ROW_CHECK_VIOLATION`, `ROW_POLICY_EXPRESSION_NOT_ALLOWED`, `DML_WRITE_CONNECTION_MISSING`, `DML_NOT_SUPPORTED_FOR_SOURCE`, `TRANSPORT_NOT_ALLOWED`; `404 TARGET_NOT_FOUND`; `400 VALIDATION_ERROR`, `INVALID_COLUMNS`, `PRIMARY_KEY_REQUIRED`, `SERVER_STAMPED_COLUMN_REJECTED`, `IDEMPOTENCY_KEY_REQUIRED`, `WRITE_POLICY_INVALID`; `409 IDEMPOTENCY_CONFLICT`, `IDEMPOTENCY_IN_PROGRESS`; `429 WRITE_BUDGET_EXHAUSTED` (`Retry-After: 60`); `501 NOT_IMPLEMENTED`; `503 UNAVAILABLE`.
- **Callers:** a token that carries scopes (`scp` or `scope` claim, also an empty one) needs the scope `Sql.Write`. Callers without a scope claim write with their grants: Kerberos, ForwardAuth, Basic and its cookie session, realm tokens without a scope claim, Entra application tokens with `AppOnlyTokens=ReadWrite` and agent identities with `AccessMode=ReadWrite`. Everything else, and every token marked read-only (including read-only agent tokens), is refused with `403 READ_ONLY_TOKEN`; the refusal for a missing scope is audited as `WEBSQL_DML_REJECTED`. Whether a realm or AD FS leaves the scope claim out of a token is decided there: the scope limits row writes only when the provider always sends the claim. DML in client SQL needs the scope from every caller. Browser callers with ambient credentials must send a custom header (`X-Requested-With` or `X-CSRF-Token`) from a trusted origin, as for every state-changing REST request. The MCP `invoke_api` tool stays read-only on `/api/v1/data`.

### 2.3 System Virtual Tables

The gateway registers four catalog entries under the reserved source `governance` and schema `system`: `governance.system.datasources`, `governance.system.policies`, `governance.system.virtual_filters` and `governance.system.audit_trail`. They are catalog metadata only (name, description, columns, primary key `id`). No channel serves rows for them: a read on any channel answers exactly like a dataset of a source that is not usable (`403 ACCESS_DENIED` with the fixed text on REST).

The source name `governance` is reserved for these entries. The start fails when `DataSources:Connections` has an entry named `governance` or `WebSql:DataSourceMappings` maps `governance` to a connection, so the `governance.system.*` names can never reach a real database.

## 3. Architecture & Implementation

- **Service:** `GovernedDataQueryService` in `src/Autheris.Application/DataSources/Services/GovernedDataQueryService.cs`
- **Hosted Registry:** `VirtualSystemTablesHostedService` registers system tables into `ITableMetadataRepository` during application startup.
- **Endpoints:** Registered in `src/Autheris.Api/Endpoints/DatasetDataEndpoints.cs` (reads) and `src/Autheris.Api/Endpoints/DatasetRowWriteEndpoints.cs` (row writes over `BoundedRowWriteService` in `src/Autheris.Application/Governance/Writes/`).
