# F-SQL-02: Governed Stored Procedures & Multi-DB TVFs

Autheris enables enterprise organizations to securely expose version-controlled, mission-critical SQL Server stored procedures and table-valued functions (TVFs) as governed REST endpoints (`/api/v1/procedures/{name}`) and auto-generated OpenAPI 3.0 specifications.

Unlike traditional direct database execution or unmanaged API wrappers, all procedure executions pass through Autheris's central **Zero-Trust Data-Owner-Consent** engine, enforcing caller context binding, caller role verification, source-entity consent resolution, dynamic column-level masking, and fail-closed result pruning.

Architecture and design rationale are specified in [ADR-018: Governed Stored Procedures](../adr/ADR-018-governed-stored-procedures.md).

---

## 🏛️ Architecture Overview

```
                                      +---------------------------------------------+
                                      | CLIENT REQUEST (GET/POST /api/v1/procedures)|
                                      +---------------------------------------------+
                                                             │
                                                             ▼
                                      +---------------------------------------------+
                                      | 1. HTTP Ingress & Protocol Arbitration      |
                                      |    - Role validation (@roles)               |
                                      |    - Request parameter binding & validation |
                                      |    - Non-tamperable context injection       |
                                      +---------------------------------------------+
                                                             │
                                                             ▼
                                      +---------------------------------------------+
                                      | 2. Consent & ABAC Pre-Execution Check       |
                                      |    - Source table & column consent check    |
                                      |    - Deny / Mask / Clear policy resolution  |
                                      +---------------------------------------------+
                                                             │
                                                             ▼
                                      +---------------------------------------------+
                                      | 3. Governed Database Execution              |
                                      |    - Technical connection (autheris_proc)   |
                                      |    - Zero-Trust SESSION_CONTEXT injection   |
                                      |    - Streaming ADO.NET execution (1st set)  |
                                      +---------------------------------------------+
                                                             │
                                                             ▼
                                      +---------------------------------------------+
                                      | 4. Zero-Trust Post-Processing Pipeline      |
                                      |    - Fail-Closed Column Pruning (undeclared)|
                                      |    - Column-Level Masking (HMAC / Redaction)|
                                      |    - Secondary Row Scope Filtering (RLS key)|
                                      |    - Immutable HMAC-SHA256 WORM Audit Log   |
                                      +---------------------------------------------+
                                                             │
                                                             ▼
                                      +---------------------------------------------+
                                      | JSON Payload ({ columns, rows, rowCount })  |
                                      +---------------------------------------------+
```

---

## ⚙️ Configuration (`appsettings.json`)

Enable and configure stored procedure endpoints in the `Gateway` options block:

```json
{
  "Gateway": {
    "SqlEndpoints": {
      "Procedures": {
        "Enabled": true,
        "Directory": "procedures",
        "ConnectionName": "procedures",
        "AllowedSchemas": [ "api", "reports" ],
        "RevalidationIntervalMinutes": 15,
        "LockTimeoutMs": 5000,
        "MaxRows": 5000,
        "MaxStringParameterLength": 4000,
        "MaxTimeoutSeconds": 60,
        "EnableHotReload": true,
        "AllowDeclaredValidation": true
      }
    },
    "DataSources": {
      "Connections": {
        "procedures": {
          "Provider": "SqlServer",
          "ConnectionString": "Server=sql.internal;Database=EnterpriseDB;User Id=autheris_proc;Password=...;TrustServerCertificate=True;"
        }
      }
    }
  }
}
```

### Configuration Options Reference

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `Enabled` | `bool` | `false` | Master switch enabling the stored procedure endpoint subsystem. |
| `Directory` | `string` | `"procedures"` | Directory containing `.proc.yaml` and `.proc.sql` declarations. Monitored via hot-reload. |
| `ConnectionName` | `string` | `"procedures"` | Data source connection name in `DataSources:Connections` used for execution. |
| `AllowedSchemas` | `List<string>` | `[]` | Allowed database schemas for procedures (e.g. `["api", "reports"]`). Procedures in undeclared schemas fail validation. |
| `RevalidationIntervalMinutes` | `int` | `15` | Periodic background revalidation interval against database catalogs. |
| `LockTimeoutMs` | `int` | `5000` | Database lock timeout (`SET LOCK_TIMEOUT`) in milliseconds to prevent catalog lock contention. |
| `MaxRows` | `int` | `5000` | Hard cap on the maximum rows returned per execution (`0` = unlimited). Results exceeding this are truncated with `truncated: true`. |
| `MaxStringParameterLength` | `int` | `4000` | Maximum character length accepted for string parameters to prevent memory exhaustion attacks. |
| `MaxTimeoutSeconds` | `int` | `60` | Upper bound for `@timeout` values declared in procedure definitions. |
| `EnableHotReload` | `bool` | `true` | Enables `FileSystemWatcher` for zero-downtime hot-reloading of procedure definitions upon disk modification. |
| `AllowDeclaredValidation` | `bool` | `false` | Permits `validation: declared` mode in non-Development environments for zero-privilege production execution. |

### Required Declaration Keys per Mode

| Key | `mode: read` (default) | `mode: write` |
| :--- | :--- | :--- |
| `procedure` | required | required |
| `referenced_tables` (or `tables`) | required | required |
| `result_table` | required | optional (checked against the catalog when declared) |
| `outputs` | required (at least one) | optional; a write procedure returns no rows |
| `schema`, `product_owner` | optional (exposes the procedure as a data product) | **required** |

> [!IMPORTANT]
> `mode: write` requires `schema` and `product_owner`. Every write procedure is a data product (`products.<domain schema>.<schema>__<name>`) and runs only with an `ExecuteWrite` grant on that product; a write declaration without both keys is rejected when it is loaded (`Write procedures must be bound to a data product: declare 'schema' and 'product_owner'.`). This applies to every dialect.

> **Limits of the `ExecuteWrite` grant.** A row cap (`MaxRowsPerStatement`) caps the rows the whole call affects. On SQL Server the capped call runs in a transaction opened by Autheris (the procedure's own `BEGIN TRANSACTION`/`COMMIT` nest inside it); it is committed only when the affected-row count reported by the driver is within the cap. A larger count, or no count at all (for example `SET NOCOUNT ON` in the procedure), rolls the call back and refuses it (`403 ACCESS_DENIED`, audit `PROCEDURE_WRITE_OUTCOME` with `outcome = "rolled-back"` and `reason = "write-row-cap-exceeded"`). A procedure that commits a capped write must therefore report its counts (`NOCOUNT OFF`) and must not roll back the outer transaction itself. The strictest cap of all matching grants applies; a call without a cap runs without the Autheris transaction. PostgreSQL write procedures are not admitted (see ADR-018); Databricks refuses a capped call before any database access (see below). A procedure is opaque on every dialect, so Autheris cannot limit which rows it touches: an `ExecuteWrite` rule that carries a row filter, or an `OwnRows` rule on a grant with row filters or row scope entries, never authorizes the call (the call answers the uniform `404`, decision reason `write_grant_row_scope_unenforceable`). An `OwnRows` rule without such a restriction authorizes the call; the procedure receives the caller identity through the context bindings.

### Validation States and Pending Reasons

A loaded declaration starts as `Pending`, becomes `Active` once its contract validates, and is `Disabled` when a hard rule fails (for example `ROW_SCOPE_REQUIRED`). The background validation retries `Pending` declarations every round (10 seconds). A declaration stays `Pending` with one of these reasons:

| Reason code | Detail | Meaning |
| :--- | :--- | :--- |
| `DECLARED_CONTRACT_INCOMPLETE` | `missing <keys>` (e.g. `missing result_table, outputs`) | A required key of the mode is missing (see the table above). |
| `TABLE_NOT_REGISTERED` | the table key (e.g. `sales.orders`) | A declared table is not registered in the catalog with columns (see *Table Resolution*). |

Every transition to `Pending` is logged at `Warning` (`Procedure endpoint '<name>' is pending: <code> <detail>`), once per declaration and reason; a declaration that stays pending for the same reason is not logged again in later rounds. The reason is also listed by `GET /api/v1/procedures` for administrators (see *Discover Active Endpoints*). Pending transitions write no audit event.

### Table Resolution

`referenced_tables` and `result_table` are `schema.table` keys. They resolve in the catalog under the procedure's `data_source` (the `Gateway:DataSources:Connections` key; `default` when none is declared). When a declared table is not registered there, Autheris also tries every catalog source name that maps to that same data source:

- a `Gateway:Dbt:DatabaseMappings` key whose target is the data source (dbt-synced tables are registered under the dbt database name), and
- a `Gateway:WebSql:DataSourceMappings` key whose target is the data source.

The first name under which **all** declared tables of the procedure are registered wins (the data source itself first, then the mapped names in ordinal order); consents, product base objects and row scope then use the tables under that name. A dbt-registered table therefore needs no duplicate catalog entry under the connection name. A mapping to any other data source never counts: a table registered only under a source that does not map to the procedure's data source stays `TABLE_NOT_REGISTERED`.

```json
{
  "Gateway": {
    "Dbt": { "DatabaseMappings": { "lwe_dap_dev": "lake" } }
  }
}
```

With this mapping, a procedure with `data_source: lake` and `referenced_tables: [controlling.iud_write_test]` resolves the dbt table `lwe_dap_dev.controlling.iud_write_test`.

---

## 📜 Declarative Definition Formats

Autheris supports two formats for defining stored procedure endpoints:
1. **Contract-First Pure YAML (`*.proc.yaml`)** — *Recommended for production and zero-privilege deployment.*
2. **SQL Comment Header (`*.proc.sql`)** — *Recommended for rapid prototyping and catalog-backed development.*

### Format 1: Contract-First Pure YAML (`procedures/get_customer_orders.proc.yaml`)

```yaml
name: get_customer_orders
procedure: api.usp_GetCustomerOrders
mode: read
kind: stored_procedure
summary: Retrieves order history for a customer with source column governance
validation: declared

integrity:
  ddl_hash: "sha256:7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"

parameters:
  - name: customer_id
    type: int
    required: true
    description: Unique customer identifier
  - name: order_status
    type: nvarchar(20)
    required: false
    description: Optional status filter (e.g. 'SHIPPED', 'PENDING')

context:
  user_sid: "@ActorSid"

outputs:
  - name: order_id
    type: int
    source_table: sales.orders
    source_column: order_id
  - name: customer_id
    type: int
    source_table: sales.orders
    source_column: customer_id
  - name: order_total
    type: decimal(18,2)
    source_table: sales.orders
    source_column: total_amount
  - name: internal_margin
    type: decimal(18,2)
    source_table: sales.orders
    source_column: margin_amount
  - name: order_date
    type: datetime2
    source_table: sales.orders
    source_column: created_at

referenced_tables:
  - sales.orders

row_scope_key: order_id
roles:
  - order-reader
  - sales-analyst
timeout: 30
```

### Format 2: SQL Header Annotation (`procedures/get_orders.proc.sql`)

```sql
-- @name get_orders
-- @procedure api.usp_GetOrders
-- @mode read
-- @summary Retrieves orders for a given customer
-- @param customer_id int required Customer number
-- @param note nvarchar(40) optional Search note
-- @context user_sid  -> @ActorSid
-- @result-table sales.orders
-- @result-column order_id clear
-- @row-scope-key order_id
-- @roles order-reader
-- @timeout 30
```

---

## 🔒 Security Invariants & Zero-Privilege Runtime

### 1. Dual Validation Modes: Catalog vs. Declared

Autheris provides two validation modes to suit different enterprise security profiles:

| Mode | Database Privileges Required | Source Mapping | Verification Mechanism |
| :--- | :--- | :--- | :--- |
| **`catalog`** | `EXECUTE`, `VIEW DEFINITION`, `VIEW DATABASE STATE` | Discovered dynamically via `sys.dm_exec_describe_first_result_set_for_object` in browse mode (`browse = 1`). | Database catalog inspection of `sys.sql_modules`, `sys.parameters`, and object permissions. |
| **`declared` (Pure YAML)** | **`GRANT EXECUTE` ONLY (Zero Metadata Privileges)** | Statically declared in YAML via `source_table` and `source_column`. | Contract-first validation: Result schema, source entities, and parameter types are taken directly from the YAML contract. |

> [!IMPORTANT]
> **Zero-Privilege Runtime Principle:**
> In `validation: declared` mode, the technical database user `autheris_proc` requires **zero metadata permissions** (`NO VIEW DEFINITION`, `NO VIEW DATABASE STATE`, `NO SELECT` on tables). It only requires `GRANT EXECUTE ON SCHEMA::api TO autheris_proc`.

### 2. Source Entity & Column-Level Governance (Review D-2)

Stored procedures often project columns using custom aliases (e.g. `SELECT total_amount AS invoice_val, ssn AS taxpayer_id FROM ...`). Traditional gateways either bypass column masking or break because the alias doesn't match the database catalog.

Autheris solves this via **Source Column Mapping**:
- Every output column is linked to its underlying source entity (`source_table: sales.orders`, `source_column: ssn`).
- Before returning data, Autheris asks the access decision point (grants, column rules, virtual filters) for `sales.orders.ssn`.
- If the column is marked **`Mask`**, Autheris applies deterministic zero-allocation format-preserving masking or HMAC-SHA256 pseudonymization.
- If marked **`Deny`**, the column is automatically stripped from the response payload.
- Computed columns or aggregates with no source table are stripped unless explicitly marked with `clear: true` or `@result-column <name> clear`.

### 3. Fail-Closed Result Pruning

If a DBA or developer modifies a stored procedure on the database to return additional sensitive columns (e.g. `SELECT *, salary, password_hash FROM ...`), Autheris enforces **fail-closed column pruning**:
- Any column returned by the database at runtime that was **not explicitly declared** in `outputs` is automatically dropped from the JSON response before leaving the gateway.

### 4. Cryptographic DDL Integrity Verification

To detect out-of-band modifications or unauthorized procedure updates on the database:
- Procedure declarations support `integrity.ddl_hash: "sha256:..."`.
- During validation, Autheris computes the SHA-256 hash of the procedure's source definition in `sys.sql_modules`.
- If the computed hash differs from the declared hash, the endpoint is immediately disabled (`ProcedureState.Disabled`) with an integrity mismatch error.

### 5. Context Binding (Non-Tamperable Caller State)

Parameters marked with `@context` or under the `context:` block are resolved directly from the authenticated caller's security claims and cannot be supplied or overridden by the HTTP client:

- `user_sid -> @ActorSid`: The caller's canonical Windows SID or Entra ID `oid`.
- `purpose -> @Purpose`: The declared data processing purpose.

These parameters are omitted from the public OpenAPI specification to prevent confusion and tampering.

### 6. Post-Execution Row Scope Filtering & Virtual Filters (`row_scope_key`)

Because stored procedures encapsulate their own SQL queries, database Row-Level Security (RLS) filters cannot be directly rewritten into the procedure's internal `WHERE` clauses.

To enforce row-level security and cross-channel policy parity on procedure outputs:
1. The declaration defines a unique key: `row_scope_key: order_id` (or composite `[client_id, order_id]`) pointing to the primary key or unique index of `result_table`.
2. The key columns are verified against database unique indexes (`sys.indexes` or declared contract).
3. **Data-Owner Consents & Virtual Filters ([`F-GOV-09`](f-gov-09-virtual-filters.md))**:
   - `GovernedProcedureExecutionService` evaluates active data-owner row filters as well as `AccessProfile` virtual filter bindings for `FilterObjectKinds.ProcedureResult`.
   - If the procedure result table is in a profile's scope with `UncoveredPolicy.Deny` and no virtual filter binding covers it, execution is rejected immediately (fail-closed).
4. After the procedure executes, Autheris extracts the distinct key values from the result rows.
5. Autheris issues an authoritative secondary verification query against the data source combining consent RLS and effective virtual filter predicates:
   ```sql
   SELECT order_id FROM sales.orders AS autheris_target
   WHERE (<Data-Owner Consent RLS Predicate>)
     AND (<Virtual Filter Predicates>)
     AND order_id IN (@k0, @k1, ...)
   ```
6. Result rows whose keys do not appear in the authoritative filtered set are stripped from the response. Any applied virtual filters are logged to the cryptographic WORM audit trail.

### 7. Uniform Not-Found Answer and Cost (No Existence Oracle)

An unknown name, a refused write procedure, a non-Active procedure and an existing procedure the caller holds no grant on all answer the same `404` (REST, WebSQL `CALL`, MCP, GraphQL). They also cost the same: a name the caller may not learn about runs the visibility stage against an internal placeholder that is never visible and never executable. The placeholder reads catalog metadata for a reserved identifier and evaluates the access decision point (consents, grants, policies) on a fixed descriptor, exactly like a table without a grant, so response time does not reveal whether a procedure exists. The placeholder writes no audit row of its own; the denial is audited as before.

Residual differences: data-product procedures evaluate product visibility instead of table consent, a procedure with several governed tables can evaluate more tables than the single-table placeholder, and the MCP AI guardrail resolves the tables of an existing procedure in memory.

---

## 🧱 Databricks Stored Procedures

Databricks SQL stored procedures (Unity Catalog, `CREATE PROCEDURE ... BEGIN ... END`) are admitted as read and write procedure endpoints next to SQL Server and PostgreSQL. The data source is a regular Databricks data source (`Gateway:DataSources:Connections:<name>` with `Provider: Databricks` and its `Databricks` section); no new option exists.

| Aspect | Behaviour on Databricks |
| --- | --- |
| Admitted kinds | `kind: procedure` only (read and `mode: write`). `kind: tvf` is refused with a fixed text. |
| Call | One statement `CALL `<catalog>`.`<schema>`.`<procedure>`(arg => :arg, ...)` with `CommandType.Text`. The catalog is the configured `Databricks:Catalog` of the data source, schema and procedure come from the registered `procedure: schema.name`. Every segment must be a plain identifier (`[A-Za-z_][A-Za-z0-9_]*`) and is quoted; the catalog `system` is refused. Caller input never reaches the statement text. |
| Arguments | Named notation: every value (client parameter or context binding) is a bound, typed statement parameter named like its argument. An omitted optional argument is left out, so the procedure default applies. |
| Parameter types | `int`, `bigint`, `bit`, `decimal`/`numeric`, `float`, `(n)varchar`/`(n)char`, `date`, `datetime`, `datetime2`, `datetimeoffset`. `smallint`, `tinyint`, `real` and `uniqueidentifier` have no Databricks statement parameter mapping and are refused when the definition is admitted. |
| Session and transaction | None. Databricks has no SESSION_CONTEXT equivalent and Autheris opens no transaction; the call is a single statement. |
| Caller identity | With `rls: session-context` (the default) the definition must bind `user_sid` to a procedure parameter; `purpose` is passed only when the definition binds it. A definition without the `user_sid` binding is refused, so the identity the SQL Server path writes into SESSION_CONTEXT is never dropped silently. Authorization (consents, `ExecuteWrite` grant, deny consents) is decided by Autheris before the call, exactly as for the other dialects. |
| Atomicity | The procedure owns its atomicity; Autheris cannot roll back the call. |
| Affected-row cap | Not enforceable on Databricks, because Autheris cannot roll the call back (SQL Server enforces it, see *Limits of the `ExecuteWrite` grant*). A call whose `ExecuteWrite` grant carries `MaxRowsPerStatement` is refused before any database access (`403 ACCESS_DENIED`, audit `PROCEDURE_DENIED` with `reason = "write-row-cap-unenforceable"`). Grant `ExecuteWrite` without a row cap for Databricks write procedures. |
| Business errors | Errors raised by the procedure are reported as a failed call (`PROCEDURE_WRITE_OUTCOME` / `PROCEDURE_FAILED`); the `error_codes` map applies to SQL Server numbers and PostgreSQL SQLSTATEs only. |
| Row scope | `row_scope_key` filtering needs a SQL Server or PostgreSQL source; on Databricks a call that would need it fails closed. |

The rejection texts are checked wherever a definition is admitted (host start for the data source, the procedures directory, Git product sync with `reason: PROCEDURE_POLICY_REJECTED`, restart reconcile) and again by the connection provider at call time. Raw DML against Databricks (WebSQL, REST row writes, GraphQL row mutations) stays refused with `DML_NOT_SUPPORTED_FOR_SOURCE`; write procedures are the governed write path for Databricks.

Example (`procedures/post_status.proc.yaml` on a Databricks data source `lake`; `ops` is listed in `AllowedSchemas` and `lake` in `AllowedDataSources`):

```yaml
name: post_status
procedure: ops.set_order_status
data_source: lake
mode: write
schema: sales                  # required for mode: write
product_owner: S-1-5-21-1001   # required for mode: write
integrity:
  ddl_hash: "sha256:<hash of the procedure DDL>"   # required outside Development
parameters:
  - name: order_id
    type: bigint
  - name: new_status
    type: nvarchar(20)
  - name: actor_sid
    context: user_sid
referenced_tables:
  - ops.orders                 # the table the procedure writes; must be registered in the catalog
```

A write procedure declares no `result_table` and no `outputs`; the call answers with empty `columns` and `rows` (`rowCount` is the affected-row count the driver reports, `0` when it reports none). The table `ops.orders` must be registered in the catalog under `lake` or under a name mapped to `lake` (see *Table Resolution*), and the caller needs an `ExecuteWrite` grant on the product `sales__post_status`.

```sql
-- Databricks: owner rights via SQL SECURITY DEFINER; the service principal of the data source needs EXECUTE only.
CREATE PROCEDURE main.ops.set_order_status(order_id BIGINT, new_status STRING, actor_sid STRING)
  LANGUAGE SQL SQL SECURITY DEFINER
AS BEGIN
  UPDATE main.ops.orders SET status = new_status, changed_by = actor_sid WHERE id = order_id;
END;
GRANT EXECUTE ON PROCEDURE main.ops.set_order_status TO `autheris-sp`;
```

---

## 🛠️ Offline CI/CD Generator Tool (`IProcedureYamlGenerator`)

To generate contract-first `.proc.yaml` declarations automatically during CI/CD builds or against staging databases, Autheris includes the `IProcedureYamlGenerator` service:

### C# API Usage

```csharp
using Autheris.Application.Procedures.Tools;

IProcedureYamlGenerator generator = serviceProvider.GetRequiredService<IProcedureYamlGenerator>();

ProcedureYamlSpec spec = new()
{
    EndpointName = "get_customer_orders",
    ProcedureName = "api.usp_GetCustomerOrders",
    Summary = "Retrieves customer order history",
    ValidationMode = "declared",
    ResultTable = "sales.orders",
    RowScopeKey = "order_id",
    AllowedRoles = new[] { "order-reader" },
    ContextBindings = new Dictionary<string, string>
    {
        ["user_sid"] = "@ActorSid"
    }
};

using var dbConnection = new SqlConnection("Server=staging-sql;Database=EnterpriseDB;...");
await dbConnection.OpenAsync();

// Inspects staging metadata and outputs valid .proc.yaml
string yamlOutput = await generator.GenerateYamlAsync(spec, dbConnection);
await File.WriteAllTextAsync("procedures/get_customer_orders.proc.yaml", yamlOutput);
```

The generator inspects `sys.sql_modules`, `sys.parameters`, and `sys.dm_exec_describe_first_result_set_for_object`, calculates the SHA-256 DDL hash, infers source column mappings, and produces compliant YAML files.

---

## 🌐 HTTP Endpoints & API Contract

### 1. Execute Procedure

`GET` / `POST /api/v1/procedures/{name}`

**Request Body (for POST, optional for GET via query params):**
```json
{
  "customer_id": 1042,
  "order_status": "SHIPPED"
}
```

**Response (`200 OK`, `Cache-Control: no-store`):**
```json
{
  "columns": [
    { "name": "order_id", "type": "int" },
    { "name": "customer_id", "type": "int" },
    { "name": "order_total", "type": "decimal" },
    { "name": "internal_margin", "type": "decimal" },
    { "name": "order_date", "type": "datetime2" }
  ],
  "rows": [
    [1001, 1042, 149.99, "***MASKED***", "2026-10-01T14:20:00Z"],
    [1002, 1042, 89.50, "***MASKED***", "2026-10-03T09:15:00Z"]
  ],
  "rowCount": 2,
  "truncated": false
}
```

### 2. Discover Active Endpoints

`GET /api/v1/procedures`

Returns a list of all active procedure endpoints visible to the caller's assigned roles.

Callers with the `GovernanceAdmin` or `GatewayAdmin` role additionally get every declaration that is not active, with its state and reason:

```json
{
  "name": "post_status",
  "summary": "",
  "mode": "write",
  "parameters": [ { "name": "order_id", "type": "bigint", "required": true, "description": null } ],
  "state": "PENDING",
  "reasonCode": "TABLE_NOT_REGISTERED",
  "reasonDetail": "ops.orders"
}
```

`state` is `PENDING` or `DISABLED`; `reasonCode`/`reasonDetail` follow *Validation States and Pending Reasons*. For every other caller the list is unchanged (active, visible procedures only).

### 3. OpenAPI 3.0 Documentation

`GET /api/v1/procedures/openapi.json`

Dynamically generates OpenAPI 3.0 specifications for all active procedure endpoints for interactive exploration in Swagger UI.

### HTTP Error Codes

| Status Code | Reason | Description |
| :--- | :--- | :--- |
| `400 Bad Request` | Invalid Parameter | Missing required parameter, type coercion failure, or length exceeded. |
| `403 Forbidden` | Access Denied | Caller lacks required `@roles` or data-owner consent is missing/denied. |
| `404 Not Found` | Unknown Endpoint | Endpoint name does not exist or caller lacks visibility. |
| `422 Unprocessable` | Business Exception | Stored procedure invoked `THROW 50000..59999` with an intentional domain error message. |
| `503 Service Unavailable` | Endpoint Disabled | Procedure failed catalog/integrity validation or database connection is offline. |

---

## 🔑 Database Setup & Least-Privilege Permissions

### Staging / CI Environment (`catalog` mode & generator)

```sql
-- Login and user for catalog discovery and generator tool
CREATE LOGIN autheris_ci WITH PASSWORD = '<GENERATE_STRONG_SECRET>'; -- openssl rand -base64 32
CREATE USER autheris_ci FOR LOGIN autheris_ci;

GRANT EXECUTE ON SCHEMA::api TO autheris_ci;
GRANT VIEW DEFINITION ON SCHEMA::api TO autheris_ci;
GRANT VIEW DATABASE STATE TO autheris_ci;
```

### Production Environment (`declared` mode - Zero-Privilege)

```sql
-- Production technical login with ZERO metadata permissions
CREATE LOGIN autheris_proc WITH PASSWORD = '<GENERATE_STRONG_SECRET>'; -- openssl rand -base64 32
CREATE USER autheris_proc FOR LOGIN autheris_proc;

-- Grant EXECUTE only
GRANT EXECUTE ON SCHEMA::api TO autheris_proc;

-- DENY metadata views (defense-in-depth verification)
-- Autheris requires NO VIEW DEFINITION, NO VIEW DATABASE STATE, and NO SELECT on tables.
```

---

## 🧪 Verification & Testing

The stored procedure governance engine is verified by comprehensive test suites in `tests/Autheris.Tests.Unit`:

- [`ProcedureEndpointTests.cs`](../../tests/Autheris.Tests.Unit/Procedures/ProcedureEndpointTests.cs): Parsing, context binding, execution timeouts, role checks, and error code mappings.
- [`PureYamlProcedureGovernanceTests.cs`](../../tests/Autheris.Tests.Unit/Procedures/PureYamlProcedureGovernanceTests.cs): Zero-privilege pure-YAML declarations, source column masking, fail-closed column pruning, and generator round-trip.
- [`ArchitectureAndCleanCodeTests.cs`](../../tests/Autheris.Tests.Unit/Procedures/ArchitectureAndCleanCodeTests.cs): DDL hash verification, parameter sanitization, and DI registration.
