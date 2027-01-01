# F-DATA-08: Governed Aggregations & Minimum Group Size (k-Anonymity Guard)

**Feature-ID:** F-DATA-08  
**Category:** Data Access & Privacy Governance  
**Components:**
- Domain: [`AnalyticsOptions.cs`](../../src/Autheris.Domain/Options/AnalyticsOptions.cs), [`TableModels.cs`](../../src/Autheris.Domain/Model/TableModels.cs)
- Application: [`IGovernedAggregationService.cs`](../../src/Autheris.Application/Analytics/IGovernedAggregationService.cs), [`GovernedAggregationService.cs`](../../src/Autheris.Application/Analytics/GovernedAggregationService.cs), [`AggregationCostCalculator.cs`](../../src/Autheris.Application/Analytics/AggregationCostCalculator.cs), [`GovernedTableReadPlanner.cs`](../../src/Autheris.Application/DataSources/Services/GovernedTableReadPlanner.cs)
- API: [`AnalyticsEndpoints.cs`](../../src/Autheris.Api/Endpoints/AnalyticsEndpoints.cs)

---

## 1. Executive Summary & Problem Statement

### 1.1 The Challenge
Analytical consumers, dashboards, and AI agents frequently require summary metrics (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`) grouped by business dimensions rather than raw table rows. Without server-side governed aggregations:
1. Clients must page through thousands of raw rows and aggregate them client-side, increasing network egress and latency.
2. Aggregating over masked columns or small groups ($< k$ records) can leak sensitive values or allow an attacker to isolate a single individual's attribute through narrow filter predicates or differencing against grand totals.

### 1.2 The Solution
Autheris provides a transport-neutral **Governed Aggregation Engine** (`IGovernedAggregationService`) with built-in **$k$-Anonymity Minimum Group Size Protection**:
- **Row-Level Security Before Aggregation:** Caller RLS predicates and mandatory virtual filters are applied to the base rows *before* grouping and aggregation, ensuring only authorized rows contribute to aggregate results.
- **Fail-Closed Masked Column Rejection:** Any attempt to group by, filter on, order by, or aggregate (`SUM`, `AVG`, `MIN`, `MAX`) a column with `ColumnAccessLevel.Mask` is rejected fail-closed with stable error code `AGGREGATION_ON_MASKED_COLUMN`.
- **Minimum Group Size ($k$-Anonymity Guard):** Groups whose post-RLS row count falls below the effective minimum group size $k$ are either suppressed (`SmallGroupStrategy.Suppress`) or folded into an `"OTHER"` bucket (`SmallGroupStrategy.MergeIntoOther`).
- **Complementary Suppression (all paths):** whenever a group is hidden, at least one more group is hidden with it (the smallest surviving group, or all survivors when at most one remains), so a hidden group is never recoverable by subtracting the visible groups from a total. This holds for the single-table aggregation and for the joined, time-grain and metric-view semantic results alike. A result can therefore be empty although some groups reach the minimum; `Suppressed` is true and the suppressed group count (when exposed) includes the withheld surviving group. `MergeIntoOther` merges only when the small groups together reach the minimum (`MergedIntoOther` is true only then); otherwise it behaves like `Suppress`.
- **Differencing-Safe Totals:** Whenever any group is suppressed, grand totals are computed strictly over the surviving non-suppressed groups so that $\text{Total} - \sum(\text{visible groups})$ never reveals suppressed values.

---

## 2. Architecture & Request Lifecycle

```mermaid
flowchart LR
    Client["REST / MCP Client"] --> Endpoint["AnalyticsEndpoints"]
    GqlClient["GraphQL Client"] --> GqlField["&lt;table&gt;_aggregate<br/>(count only)"]
    Endpoint --> Service["GovernedAggregationService"]
    GqlField --> Service
    Service --> Policy["ITableAccessPolicy<br/>(Consent, RLS, Column Masks)"]
    Service --> Cost["AggregationCostCalculator"]
    Service --> Planner["GovernedTableReadPlanner.PlanAggregate"]
    Planner --> Sql["IGovernedSqlExecutionService"]
    Sql --> Guard["K-Anonymity & Differencing Guard"]
    Guard --> Audit["IAuditLogRepository / IAuditWriter"]
```

---

## 3. Configuration & Options

Configure aggregation limits and privacy thresholds under the `Analytics` configuration section in `appsettings.json`:

```json
{
  "Analytics": {
    "Aggregation": {
      "Enabled": true,
      "MaxGroupByColumns": 4,
      "MaxAggregates": 16,
      "MaxGroups": 1000,
      "AggregateFieldCostWeight": 25.0
    },
    "Privacy": {
      "DefaultMinGroupSize": 5,
      "AllowDisabled": false,
      "SuppressionMode": "Suppress",
      "RestrictNegatedFilters": true,
      "ExposeSuppressedGroupsCount": true,
      "Datasets": {
        "hr.public.employees": {
          "MinGroupSize": 10,
          "SuppressionMode": "MergeIntoOther"
        }
      }
    }
  }
}
```

---

## 4. Usage Examples & Endpoints

### 4.1 REST Governed Aggregation (`POST /api/v1/analytics/aggregate`)

```http
POST /api/v1/analytics/aggregate HTTP/1.1
Content-Type: application/json
Authorization: Bearer <token>

{
  "dataset": "sales.public.orders",
  "groupBy": ["region", "status"],
  "aggregates": [
    { "function": "Count", "alias": "order_count" },
    { "function": "Sum", "column": "amount", "alias": "total_amount" },
    { "function": "Avg", "column": "amount", "alias": "avg_amount" }
  ],
  "limit": 100
}
```

**Response:**

```json
{
  "table": { "domain": "sales", "schema": "public", "tableName": "orders" },
  "groups": [
    {
      "groupKey": { "region": "EU", "status": "open" },
      "count": 12,
      "aggregates": { "order_count": 12, "total_amount": 4820.50, "avg_amount": 401.71 },
      "isMergedOther": false
    }
  ],
  "totals": {
    "groupKey": {},
    "count": 12,
    "aggregates": { "order_count": 12, "total_amount": 4820.50, "avg_amount": 401.71 }
  },
  "metadata": {
    "minimumGroupSize": 5,
    "strategy": "Suppress",
    "suppressed": true,
    "suppressedGroupsCount": 1,
    "suppressedRowsCount": 3,
    "mergedIntoOther": false,
    "truncated": false
  }
}
```

### 4.2 GraphQL Aggregate Field (`<table>_aggregate`) - Scope

The catalog-based GraphQL schema exposes `<table>_aggregate` for every table. It uses the same `GovernedAggregationService`, so row-level security, masked column rejection, the k-anonymity guard and the privacy budget apply identically. Its capabilities are deliberately narrower than the REST endpoint:

- **Aggregate function:** only `COUNT`. `SUM`, `AVG`, `MIN`, `MAX` and `COUNT DISTINCT` are not available through GraphQL.
- **Arguments:** `groupBy` (list of column names), `where` (a SQL-style filter expression passed as a string, not the typed `<table>_filter` input) and `limit` (default 100).
- **Result type `AutherisAggregationResult`:** `count` (grand total), the guard metadata (`suppressed`, `suppressedGroupsCount`, `suppressedRowsCount`, `minimumGroupSize`, `mergedIntoOther`, `truncated`, `noiseApplied`) and `groupsJson`, a list of strings in which each group is serialized as a JSON document.

Full aggregation (multiple aggregate functions, ordering, typed filters, structured group rows) is available only through `POST /api/v1/analytics/aggregate` (section 4.1).

---

## 5. Security, Zero-Trust & Fail-Closed Behavior

- **Operator Floor Is a Minimum:** The effective minimum group size is the maximum of `Privacy.DefaultMinGroupSize`, `TableMinimumGroupSizes`, the dataset override, the table's `MinGroupSize` and any caller- or manifest-supplied value. A manifest metric/measure `min_group_size` or a request override can only raise $k$, never lower it. In the same way a request or manifest `SmallGroupStrategyOverride` cannot weaken the configured strategy: when the configured strategy is `Suppress`, the override is ignored.
- **Fixed Denial Message:** A denied table answers with the fixed message `Access denied.` (`FORBIDDEN`); the table name and the denial reasons are written to the audit entry only. The merged `OTHER` row keeps `null` for `COUNT_DISTINCT` and `AVG` also when noise is enabled.
- **Uniform Column Errors (`AGGREGATION_COLUMN_UNAVAILABLE`):** A column that does not exist and a column the caller may not read (`Deny`) are rejected with the same exception type, error code, message and audit reason, in `groupBy`, aggregate arguments, `where` and `orderBy`. REST answers `403`, GraphQL and MCP carry the code `AGGREGATION_COLUMN_UNAVAILABLE`. The message never contains the requested name, so the response is no existence oracle. Masked columns keep their own code `AGGREGATION_ON_MASKED_COLUMN`.
- **Complete Filter Column Check:** The `where` clause is checked against deny and mask rules for every identifier of its text, in addition to the column set that travels with the clause. This also holds when a clause is combined with a semantic metric filter.
- **Time-Bucket Limit (`AGGREGATION_TIME_BUCKET_LIMIT_EXCEEDED`):** A typed GraphQL aggregate with `timeBuckets` accepts a `limit` of at most 1000 groups (`AggregationOptions.MaxTimeBucketedLimit`). A larger value is refused before any SQL is generated, with its own code and a fixed message that names the bound (never the requested value); the cost analyzer's `QUERY_TOO_COMPLEX` is not used for it.
- **Row Cap Fails Closed (`AGGREGATION_ROW_CAP_EXCEEDED`):** The in-memory aggregation branches read at most 100,000 rows. A read that reaches that number is rejected (REST `400`) instead of returning an aggregate over a truncated prefix. Narrow the filter or aggregate through a smaller dataset.
- **Merged `OTHER` Row Withholds Non-Mergeable Values:** The merged `OTHER` row and, when an `OTHER` row is present, the totals row return `null` for `MIN`, `MAX`, `COUNT_DISTINCT` and `AVG`. The extreme of a union of small groups can be the value of one suppressed row. `COUNT` and `SUM` stay available.
- **`suppressedRowsCount` Gating:** `metadata.suppressedRowsCount` is `0` unless `Privacy.ExposeSuppressedGroupsCount` is `true` and noise is disabled; with one suppressed group it would otherwise be that group's exact size. The audit entry always keeps the true values.
- **Differential Privacy Noise Rules (`Privacy.Noise.Enabled = true`):** Two aggregates with the same function over the same column in one call are rejected, `MIN` and `MAX` are rejected (they are not noised). An aggregate over `SUM` or `AVG` of a column without configured `MeasureBounds` is rejected as well. All three causes answer with the same code `AGGREGATION_PRIVACY_RESTRICTED` (REST `400`, GraphQL error code) and the same fixed message; the message names no column, alias or bound. The refusal happens before any data is read and before the budget is charged. The budget is charged `Epsilon x (number of noised column aggregates + 1)` per call (the `+ 1` is the row count). Noise is applied before ordering and the `limit` cut, so order and cut follow the noised values.
- **Groupable Column Types (`AGGREGATION_NOT_SUPPORTED`):** `groupBy` accepts a per-dialect allow-list of column types: numeric, boolean, date/time, GUID and character types, plus `varchar(max)` and `nvarchar(max)` on SQL Server and `text` on PostgreSQL and Databricks. Binary, XML, JSON, spatial, structured and legacy LOB types (`text`/`ntext`/`image`, `CLOB`/`NCLOB`) are refused, and so is a blank or unknown type. The refusal is checked after the unknown, masked and access checks, so a hidden column never reveals its type; it answers with `AGGREGATION_NOT_SUPPORTED` and one fixed message that names neither column nor type. The SQL groups by the column itself (no cast or truncation of the key). The string cells of a planned aggregation are read under a fixed byte budget (16 KiB per value, 32 MiB per result, counted as UTF-16 bytes); a longer key fails closed with `AGGREGATION_ROW_CAP_EXCEEDED` without buffering the full value. Min-group-size and suppression apply to such keys like to any other.
- **Translation Limits (`AGGREGATION_NOT_SUPPORTED`):** When the governed compiler cannot translate an aggregation for the dataset (an unsupported construct, statement class or dialect function), the call answers with the single code `AGGREGATION_NOT_SUPPORTED` (REST `422`, GraphQL error code) and one fixed message; the cause, the dialect and the SQL are not disclosed. Invalid caller arguments keep `AGGREGATION_ARGUMENT_INVALID` (`400`). `AGG_NEGATED_FILTER_REJECTED` (`400`) is returned on REST and GraphQL alike.
- **Masked Column Protection (`AGGREGATION_ON_MASKED_COLUMN`):** Columns subject to dynamic masking cannot be aggregated or grouped on, preventing statistical reconstruction of masked PII or financial fields.
- **Post-Filter Cardinality Enforcement:** Group sizes are always evaluated after caller RLS filters, mandatory virtual filters, and user-supplied `where` clauses. Narrowing a query with a specific filter that reduces a bucket below $k$ rows suppresses the bucket.
- **Merge-Into-Other Secondary Floor:** Under `SmallGroupStrategy.MergeIntoOther`, if the combined `"OTHER"` bucket itself contains fewer than $k$ rows, the `"OTHER"` bucket is also suppressed so single-group remainders cannot be inferred.

---

## 6. Scope: Which Channels Are k-Anonymous

The minimum group size, the differencing guard (negated-filter restriction), noise and the privacy budget protect callers who receive **aggregates without row access**. They apply to these channels:

| Channel | Minimum group size | Negated-filter restriction |
|---|---|---|
| REST `POST /api/v1/analytics/aggregate` | Yes | Yes (`AGG_NEGATED_FILTER_REJECTED`) |
| GraphQL `<table>_aggregate` (also over MCP `query_graphql`) | Yes | Yes |
| Semantic metrics (`queryMetrics`) | Yes | Yes |
| Metric views, including over WebSQL (`POST /api/v1/sql`) | Yes | Yes (refused with `SQL_POLICY_VIOLATION`) |
| WebSQL over base tables | **No** | **No** |

**WebSQL over base tables is row-level access.** A WebSQL statement over a base table asks the policy decision point for the same `Read` permission as a row read and is subject to the same row rules, column masks, deny rules and consent. A caller who can run `SELECT … GROUP BY` over a table can therefore also read that table's rows, so WebSQL `GROUP BY`, `COUNT(*)`, window functions and similar constructs over base tables return groups of any size. Enforcing a minimum group size there would not protect anything. Masked columns still cannot be grouped, aggregated, filtered or ordered in WebSQL. A metric-scoped consent (`metric:<name>`) applies only to semantic metrics and does not grant WebSQL access to the underlying table.

**Metric views over WebSQL** are the aggregate-only WebSQL channel and follow the governed aggregation rules:

- The effective minimum group size is resolved like a governed aggregation: the maximum of `Privacy.DefaultMinGroupSize`, `TableMinimumGroupSizes`, the `Privacy.Datasets` override and the view's own `MinGroupSize`, with the same catalog-lowering rules. Catalog lowering is refused when no protection snapshot is available.
- When the effective minimum group size is above 1, the view must declare an exposed, non-masked count measure (`MetricViewCountMeasure`); otherwise the statement is refused. Groups whose count is below the minimum are suppressed (`MergeIntoOther` is not applied to metric-view measures). When there is such a group, the smallest of the other groups is withheld too, so that no total gives the suppressed one away; among groups of the same size the values of the group key decide, in the same order as in the semantic layer, and never `ORDER BY` or `LIMIT`. When only one other group is left, it is withheld as well. Both rules are part of the statement in Databricks and apply before `HAVING`, `ORDER BY` and `LIMIT`.
- With an effective minimum group size above 1, window functions (`... OVER (...)`) are refused, because they would read the withheld groups. Compute them on the result.
- The minimum group size protects a single result. It does not prevent a caller from combining several statements with different filters or keys; where that matters, do not grant the measure at this level of detail.
- With `Privacy.RestrictNegatedFilters` enabled (default), negated predicates in `WHERE` on dimensions that are not grouped as bare columns are refused, and every dimension referenced in `HAVING` must be grouped. Refusals use the fixed metric-view message without SQL, column names or the group size.
- The WebSQL result cache stores the already filtered result and keys on the effective minimum group size.

To offer aggregate-only access to data, expose it through governed aggregations, semantic metrics or a metric view, and do not grant `Read` on the underlying base table.
