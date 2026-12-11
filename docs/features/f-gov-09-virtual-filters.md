# F-GOV-09: Virtual Filters (Relation-Scoped Cross-Channel Mandatory Row Filtering)

**Components:** [`VirtualFilterEndpoints.cs`](../../src/Autheris.Api/Endpoints/VirtualFilterEndpoints.cs), [`EffectiveFilterInspector.cs`](../../src/Autheris.Application/VirtualFilters/EffectiveFilterInspector.cs), [`MandatoryRowFilterResolver.cs`](../../src/Autheris.Application/VirtualFilters/MandatoryRowFilterResolver.cs), [`StructuredFilterSqlBuilder.cs`](../../src/Autheris.Application/VirtualFilters/StructuredFilterSqlBuilder.cs), [`SqlFilterCompiler.cs`](../../src/Autheris.Application/VirtualFilters/SqlFilterCompiler.cs), [`VirtualFilterAdministrationService.cs`](../../src/Autheris.Application/VirtualFilters/VirtualFilterAdministrationService.cs), [`VirtualFilterSnapshotProvider.cs`](../../src/Autheris.Application/VirtualFilters/VirtualFilterSnapshotProvider.cs), [`TableAccessPolicy.cs`](../../src/Autheris.Application/Policy/TableAccessPolicy.cs)

---

## 1. Overview & Problem Statement

In enterprise data access, traditional Row-Level Security (RLS) policies are frequently defined and bound directly to individual tables or rely on disparate per-table consent grants. When business entities span multiple related tables, views, and stored procedure outputs, maintaining independent row filters per object leads to policy drift, high administrative overhead, and potential data leakage when new tables or endpoints are introduced.

**F-GOV-09: Virtual Filters** introduces a declarative, relation-scoped mandatory row filtering subsystem that applies universally across all data access channels:
- Ad-hoc WebSQL (`/api/v1/sql`, `/v1/statement`)
- GraphQL table and selection tree queries (`/graphql`)
- OData v4 endpoints (`/odata/v4/*`)
- Arrow IPC over HTTP & binary export (`/api/v1/export/arrow`)
- Governed Stored Procedures (`/api/v1/procedures/*`)
- Embedded DuckDB OLAP queries (`/api/v1/olap/query`)

Virtual filters define reusable filter predicates independently of target tables, yielding key values or predicates that protected objects must satisfy. Virtual filters **never grant access**; they act strictly as mandatory constraints combined via logical conjunction (`AND`) with data-owner consents.

---

## 2. Business Value

- **Universal Cross-Channel Parity**: Exactly identical row filtering semantics are enforced regardless of whether an analyst accesses data through Power BI (OData), Python (Arrow IPC), WebSQL, or web applications (GraphQL).
- **Zero-Drift Access Profiles**: Grantees (Users, Groups, Service Principals) are assigned `AccessProfile`s governing broad object patterns (`sales.*.*`). Any new table matching the pattern inherits the mandatory filter immediately.
- **Fail-Closed Uncovered Object Governance**: If a table within a profile's scope is not covered by any binding, the profile explicitly dictates whether access is denied (`UncoveredPolicy.Deny` - fail closed) or left to explicit consents alone (`UncoveredPolicy.Skip`).
- **Auditability & Explainability**: The `/api/v1/governance/effective-filters` endpoint allows compliance officers and auditors to simulate and explain exactly which virtual filters apply to a given user and table, showing generated target dialect SQL.
- **Low-Latency In-Memory Resolution**: Snapshots are cached in-memory and synchronized atomically across cluster nodes via monotonic generation counters.

---

## 3. Architecture & Capabilities

```
┌────────────────────────────────────────────────────────────────────────┐
│ Incoming Query (WebSQL / GraphQL / OData / Arrow / Stored Procedures)  │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│ TableAccessPolicy.DecideAsync                                          │
│ 1. Resolve Data-Owner Consents (Allow/Deny, Column Masking)            │
│ 2. Evaluate grants, deny consents and access profiles                  │
│ 3. Resolve Virtual Filters via MandatoryRowFilterResolver:             │
│    - Identify active AccessProfiles for caller (User, Groups)          │
│    - Match target against profile Scope and FilterBinding patterns     │
│    - Apply Supersedes replacements                                     │
│    - Render Structured or SQL Predicates for target Dialect (target)   │
│    - Evaluate Uncovered Policy if no binding applies                   │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│ Combined Predicate: (Consent_RLS) AND (VirtualFilter_1 AND ...)        │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
       ┌────────────────────────────┴─────────────────────────────┐
       ▼                                                          ▼
┌──────────────────────────────────┐               ┌──────────────────────────────────┐
│ Relational SQL Backends          │               │ Non-Relational / External Sources│
│ (PostgreSQL, MSSQL, ...)         │               │ (In-Memory, Lakehouse raw, Mesh) │
│ Predicate pushed down into WHERE │               │ Fail-closed: 403 Forbidden       │
└──────────────────────────────────┘               └──────────────────────────────────┘
```

### 3.1 Virtual Filter Definitions

A `VirtualFilter` is scoped to a catalog data source and specifies either:
1. **Structured Definition**: Starting table (`from`), join chain (`joins`), and equality/null conditions (`where`).
2. **SQL Predicate**: Trino SQL expression referencing the protected entity as `target` (e.g. `EXISTS (SELECT 1 FROM finance.dbo.accounts a WHERE a.id = target.account_id AND a.is_active = true)`).
   - SQL definitions automatically translate Trino date/time functions (`date_add`, `date_diff`, `now()`, etc.) into target database dialect functions (MSSQL `DATEADD`, PostgreSQL `+ INTERVAL`).
   - Length capped at 4,000 characters to prevent denial-of-service.

### 3.2 Access Profiles & Binding Matching

An `AccessProfile` binds virtual filters to a specific grantee:
- **Grantee**: User SID, Group SID, or Service Principal SID. Role grantees were removed in 1.9.0 (migration step 0029 refuses to run while an active role grantee exists); assign the profile to the group that carries the role instead.
- **Scope**: 3-segment pattern `source.schema.object` (e.g. `sales.dbo.*`).
- **Uncovered Policy**: `Deny` (caller denied on any table in scope lacking a matching filter binding) or `Skip` (table remains governed by consent alone).
- **Bindings**: Specific filter bindings with optional target pattern overrides, object kinds (`Relation`, `ProcedureResult`), time window columns (`TimeColumn`), and column remappings (`ColumnMap`).

### 3.3 Fail-Closed Transport Enforcement

- **Relational Databases**: Filters compile into target dialect SQL subqueries or joins and push directly into the database engine.
- **In-Memory & External Transports**: Data sources that evaluate filters in memory (or lack relational pushdown capabilities) fail closed with `403 Forbidden` if a virtual filter applies, preventing accidental unfiltered data exposure.
- **Envoy Mesh Integration (`ext_authz`)**: Service-to-service calls authenticated via Envoy `ext_authz` are denied access if the caller identity is restricted by virtual filters.
- **CDC Streaming & Lakehouse REST Catalog**: Realtime subscriptions and raw Iceberg REST access reject requests for objects restricted by virtual filters.

---

## 4. REST Administration & Explanation APIs

All endpoints require authentication under `/api/v1/governance` and enforce tenant boundaries:

### 4.1 List Filters & Profiles

```http
GET /api/v1/governance/virtual-filters
Authorization: Bearer <token>
```

**Response:**
```json
{
  "generation": 42,
  "filters": [
    {
      "name": "active_client_only",
      "source": "sales",
      "keyColumns": ["client.id"],
      "supersedes": []
    }
  ],
  "profiles": [
    {
      "name": "analyst_emea_sales",
      "grantee": { "type": "GROUP", "sid": "S-1-5-21-1004336348-1177238915-682003330-5120" },
      "scope": "sales.dbo.*",
      "uncovered": "deny",
      "bindings": [
        {
          "filterName": "active_client_only",
          "targetPattern": "sales.dbo.orders",
          "objectKinds": ["Relation", "ProcedureResult"]
        }
      ]
    }
  ]
}
```

### 4.2 Create or Update a Virtual Filter

```http
PUT /api/v1/governance/virtual-filters/active_client_only
Content-Type: application/json
Authorization: Bearer <token>

{
  "source": "sales",
  "sql": "EXISTS (SELECT 1 FROM sales.dbo.clients c WHERE c.id = target.client_id AND c.status = 'ACTIVE')"
}
```

### 4.3 Create or Update an Access Profile

```http
PUT /api/v1/governance/access-profiles/analyst_emea_sales
Content-Type: application/json
Authorization: Bearer <token>

{
  "grantee": { "type": "group", "sid": "S-1-5-21-1004336348-1177238915-682003330-5120" },
  "scope": "sales.dbo.*",
  "uncovered": "deny",
  "bindings": [
    {
      "filterName": "active_client_only",
      "targetPattern": "sales.dbo.*",
      "objectKinds": ["Relation", "ProcedureResult"]
    }
  ]
}
```

The `uncovered` policy is `deny` or `skip`; its value is matched case-insensitively (`Deny` is accepted), and any other value is rejected with `400 VF_BINDING_INVALID`. The binding fields `strategy`, `pushdown_format` and `max_pushdown_keys` are matched strictly.

### 4.4 Declarative Sync & Safety Thresholds

For GitOps pipelines (Talos), Autheris provides one atomic sync endpoint:
- `POST /api/v1/governance/virtual-filters/sync/apply?dryRun=true`: Pre-calculates changes without applying them.
- `POST /api/v1/governance/virtual-filters/sync/apply`: Applies changes in a single database transaction.

> [!WARNING]
> If a sync operation attempts to delete more bindings than `VirtualFilters:MaxRemovals` (default: 10), or attempts to delete all bindings, the sync is rejected unless submitted with `?force=true` (not combinable with `dryRun=true`) by a caller holding the `FilterAdmin` role.

### 4.5 Explain Effective Filters

Auditors and security engineers can inspect effective filters for any user:

```http
GET /api/v1/governance/effective-filters?user=S-1-5-21-12345678-500&groups=S-1-5-21-12345678-1201&table=sales.dbo.orders
Authorization: Bearer <token>
```

**Response (single table, abbreviated):**
```json
{
  "user": "S-1-5-21-12345678-500",
  "table": "sales.dbo.orders",
  "dialect": "SQL_SERVER",
  "generation": 42,
  "decision": "allow",
  "reason": null,
  "sql": "EXISTS (SELECT 1 FROM sales.dbo.clients c WHERE c.id = autheris_target.client_id AND c.status = 'ACTIVE')",
  "applied_filters": [ "active_client_only" ],
  "profiles": [
    { "profile": "sales-reps", "scope": "...", "in_scope": true, "uncovered": null, "bindings": [ { "filter": "active_client_only", "pattern": "sales.dbo.*", "applies": true, "reason": null, "missing_columns": [], "superseded_by": null } ] }
  ]
}
```

- `decision` is `allow` (no or applying filters), `deny` (an evaluation error) or `unmatched-deny` (the object is not covered by an in-scope profile).
- Query parameters: `user` (SID, required), `groups` and `roles` (comma-separated), `table` (`domain.schema.table`). The inspection runs in the request tenant; a canonical `ClusterAdmin` selects it with the `X-Tenant-ID` header (required for a ClusterAdmin). Without `table` the endpoint lists the catalog tables in identifier order, paged with `cursor` and `limit` (default 50, at most 200), and answers `{ user, items: [ { table, decision, applied_filters, reason } ], nextCursor }`; `nextCursor` is signed and bound to the caller, the tenant and the query.
- The endpoint delegates authorization, audit and resolution to `IEffectiveFilterInspector` (Application layer). It requires `FilterAdmin`, `GovernanceAdmin` or `SecurityAuditor`; a missing role is audited as `VIRTUAL_FILTER_ADMIN_DENIED` and answered with `403`. Every successful inspection is audited as `VIRTUAL_FILTER_EFFECTIVE_INSPECTED`. Both records are required: an unavailable audit store fails the request closed (`503`). An architecture test forbids repository dependencies in `VirtualFilterEndpoints`.

---

## 5. Configuration Example (`appsettings.json`)

```json
{
  "Gateway": {
    "VirtualFilters": {
      "MaxRemovals": 10,
      "GenerationCheckSeconds": 5
    }
  }
}
```

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `MaxRemovals` | `int` | `10` | Maximum number of bindings that a sync may remove without `force=true`. Removing bindings widens access; setting to `0` disables the limit. |
| `GenerationCheckSeconds` | `int` | `5` | Polling interval in seconds to detect generation increments from other cluster nodes. `0` verifies generation on every request. |

---

## 6. Verification & Automated Test Suites

The Virtual Filter subsystem is validated by comprehensive unit, integration, and cross-channel parity tests:
- `CrossChannelVirtualFilterParityTests.cs`: Proves that WebSQL, GraphQL, OData, and stored procedures return identical rows under virtual filters.
- `VirtualFilterAdministrationTests.cs`: Validates CRUD, GitOps atomic sync, `MaxRemovals` safeguards, and input validation.
- `VirtualFilterResolutionPerformanceTests.cs`: Benchmarks resolution overhead.
- `VirtualFilterProcedureParityTests.cs`: Verifies row-scope and virtual filter enforcement on stored procedure outputs.

## Tenant binding of source tables

The predicate that a virtual filter injects into WebSQL, REST and OData restricts every tenanted source table to the caller's tenant, like the federation key query.

- **Structured filters** need no change: for every FROM/JOIN table with a tenant column (resolved through `TableMetadata.RequireTenantColumnOrThrow`, honouring `DataSources:RequireTenantColumn` and `DataSources:TenantColumnExemptTables`), the gateway adds `alias.<tenant column> = <caller tenant>` (a bound parameter in the typed form, an escaped literal in the text form). The tenant comes from the resolved principal, never from filter text.
- **SQL-defined filters** must compare the tenant column of every tenanted source table with the reserved value `'{{tenant}}'` in a conjunctive WHERE position, for example `client.tenant_id = '{{tenant}}'`. The gateway replaces the reserved value with the caller's tenant. A mere reference to the column, a literal, another column or a disjunction does not satisfy the rule and is rejected at validation. The tenant column is resolved from the catalog (not only a column literally named `tenant_id`).
- **Existing stored SQL-defined filters** that do not meet the rule are reported by the policy predicate lint (`VIRTUAL_FILTER_REJECTED`) and are denied at compile time (fail closed, never skipped). Rewrite them to use the reserved value before rollout.
- A tenanted table that cannot be resolved in the catalog, or a table without a tenant column while `RequireTenantColumn` is on and the table is not exempt, denies the request.
