# F-API-03: Dual-Access Exposure (OData v4 & Dynamic OpenAPI 3.1)

**Components:** [`ODataEndpoints.cs`](../../src/Autheris.Api/Endpoints/ODataEndpoints.cs), [`IODataHandler.cs`](../../src/Autheris.Application/OData/IODataHandler.cs), [`ODataCsdlGenerator.cs`](../../src/Autheris.Application/OData/ODataCsdlGenerator.cs), [`DynamicOpenApiGenerator.cs`](../../src/Autheris.Application/OData/Services/DynamicOpenApiGenerator.cs)

---

## 1. Overview & Problem Statement

Modern frontend web applications demand GraphQL, whereas enterprise BI tools (such as Microsoft Power BI, Excel, SAP Analytics Cloud, and Tableau) and legacy B2B partners natively rely on OData v4 and REST. F-API-03 exposes every governed table through standardized OData v4 endpoints (`/odata/v4/{domain}/{schema}/{table}`) complete with dynamic CSDL `$metadata` and auto-generated OpenAPI 3.1 Swagger specifications (`/odata/v4/$openapi`), all governed by the same Zero-Trust consent and RLS engine.

---

## 2. Business Value

- **Zero-Code Enterprise BI Integration**: Direct, seamless import into Power BI, Excel, and SAP without requiring custom drivers or separate data marts.
- **Unified Single Source of Truth**: Eliminates disparate governance rules between GraphQL apps and BI spreadsheets; column masking and RLS apply identically across all protocols.
- **Broad Developer Ecosystem**: Allows legacy REST clients to integrate via OpenAPI 3.1 definitions while modern clients use GraphQL.

---

## 3. Architecture & Capabilities

- Dynamic generation of OData v4 CSDL XML metadata (`$metadata`) reflecting live governance schemas.
  - Entity `<Key>`: the row identity of the columns visible to the caller (declared primary key, else the smallest declared unique index, else a column `Meta` marker key, else `(client_id, ts)`), always complete; without one, all visible properties form a composite key. No `id` key is guessed, and a key that touches a hidden column is never emitted, not even partially (see [F-GOV-21](f-gov-21-declared-table-keys-and-read-ordering.md#51-row-identity-for-catalog-consumers)).
  - Character entity escaping (`&#10;`, `&#13;`, `&#9;`) for multi-line and tabbed descriptions to guarantee compatibility with strict XML parsers such as Microsoft Excel's OData connector.
  - EntityType/EntitySet names: `{domain}_{schema}_{table}`. Because the parts may contain `_`, two tables can share that name (`sales_eu.public.orders` and `sales.eu_public.orders`); each table of such a collision gets a stable suffix `_{8 hex digits}` derived from its full identifier (case-insensitive, independent of catalog order). Collisions are detected within the caller's authorized table set only, so a table the caller cannot see never changes a visible name. The service document uses the same names, and the flat route `/odata/v4/{entitySetName}` resolves exactly these names (case-insensitive) through the caller's cached authorized set; any other name answers the fixed `403 ACCESS_DENIED` (`404` in Development). The `@odata.context` of a query response (`$metadata#{entitySetName}`) names the same entity set as `$metadata` does for the caller, on both the structured and the flat route. Only tables that share a candidate name with another catalog table need a per-query check (the caller's visibility of those few tables); the grouping comes from a caller-independent index built once per catalog version, so queries do not read the whole catalog.
- Full support for standard OData query options:
  - `$select`: Projects requested columns while strictly enforcing column masking rules.
  - `$filter`: SQL-level pushdown supporting equality, inequality, comparison, logical conjunctions, substring/string functions, and collection operators.
  - `$orderby`: Multi-column sorting (`?$orderby=orderDate desc, totalAmount asc`).
  - `$top` and `$skip`: Server-side pagination. Without `$top` a page holds `Gateway:RowLimits:OData:DefaultMaxRows` rows (default 100); `$top` is bounded by `Gateway:RowLimits:OData:MaxAllowedRows` (default 1000, a value of 0 or less keeps 1000) and by the scope's `MaxResultRows`; `$skip` by `MaxSkip` (100,000). When such a cap lowers the requested `$top` and more rows exist, the response carries `X-Autheris-Truncated: true` (the payload stays standard OData; `@odata.nextLink` continues the read).
  - Default ordering and `$orderby` tiebreaker follow [F-GOV-21](f-gov-21-declared-table-keys-and-read-ordering.md#52-default-read-ordering). Without any orderable column readable in clear text, `$skip > 0` (or a first page with more rows) is answered with `400 InvalidQueryOption` instead of an unstable page.
  - `@odata.nextLink` is emitted whenever more rows exist, for keyed and unkeyed tables; its path segments are URI-escaped and it carries only the client's own query options.
  - `$count`: Total matching row count projection (`?$count=true` returning `@odata.count`, or `/table/$count` scalar endpoint).
  - `$format`: Content negotiation supporting JSON and Apache Parquet.
- Unsupported system query options: `$expand`, `$apply`, `$skiptoken`, `$search`, `$compute`, `$deltatoken`, `$levels`, `$index`, `$schemaversion` and `$id` are answered with `501 NotImplemented` (`The query option '<name>' is not supported by this service.`); they are never ignored, because a client would otherwise treat an unexpanded, ungrouped or differently paged result as the answer to its request. Any other unknown `$` option is `400 InvalidQueryOption`. In practice:
  - **`$expand`**: related entities are not inlined. Read the related entity set with its own request (`$filter` on the foreign key), or use the GraphQL API, which follows declared relations.
  - **`$apply`**: there is no free-form grouping or aggregation over table entity sets. Use the metric entity sets (`metric__{metric}`), the governed aggregation of the analytics API or GraphQL `aggregate` fields, which keep the minimum group size checks.
  - **`$skiptoken`**: server-driven paging uses `$skip`; `@odata.nextLink` carries `$skip`/`$top` (bounded by `MaxSkip`). For deep or change-stable paging use the REST data API keyset cursor (`after`, [F-DATA-06](f-data-06-governed-rest-data-api.md)) or the bulk keyset stream.
- Semantic metrics as read-only entity sets: every semantic metric the caller can see is one entity set `metric__{metric}` in `$metadata` and the service document, queried on the flat route (`/odata/v4/metric__revenue`). A metric is listed when it is in the caller's semantic catalog partition and the base table of every semantic model its evaluation reads (the models that own its measures and the models its stored filters join) is in the caller's authorized table set (the same decision that lists tables); any other metric is absent, and its name answers like an unknown table (`403 ACCESS_DENIED`, `404` in Development). Only metric names that are OData identifiers are exposed, and a visible table with the same entity name keeps the name (the metric set is then left out).
  - Properties: the metric's declared dimensions (else the dimensions of its semantic model) whose columns the caller can see (an expression dimension only when every column it references is visible), typed from the column (`Edm.DateTimeOffset` for time dimensions), plus the metric value as a property named like the metric (`Edm.Int64` for a count, else `Edm.Decimal`). The key is all dimension properties.
  - Query: `$select` chooses the dimensions to group by (without `$select` the result groups by every dimension); `$filter` filters rows before aggregation and may only reference dimension properties; `$orderby` sorts by a selected dimension or the metric; `$top` follows the `Gateway:RowLimits:OData` bounds and the scope's `MaxResultRows`, and `X-Autheris-Truncated: true` signals that more groups exist. Any other system query option (`$skip`, `$count`, `$apply`, `$expand`, ...) and Parquet are answered with `501 NotImplemented`.
  - Execution goes through the governed semantic metric query (the same as the analytics API, GraphQL and MCP): consent, row filters, minimum group size (k-anonymity), HitL step-up (`403 STEP_UP_REQUIRED` with ticket), transport and cost rules apply unchanged. Like every OData route, metric sets are read-only (`405` for write methods).
- Strict protocol compatibility: Emits mandatory `OData-Version: 4.0` response header ensuring out-of-the-box compatibility with Microsoft Excel, PowerQuery, and Power BI desktop.
- Zero-Trust Governance: Inherits data-owner consent, column-level masking (HMAC/redaction), and relation-scoped Virtual Filters ([`F-GOV-09`](f-gov-09-virtual-filters.md)).
- Dynamic OpenAPI 3.1 specification projection (`/odata/v4/$openapi`) advertising all evaluated query options (`$select`, `$top`, `$skip`, `$filter`, `$orderby`, `$count`, `$format`) with detailed operator descriptions and parameter constraints.

---

## 4. Usage Example

```bash
# Query governed entity set via OData v4 with sorting, count, filtering and projection
curl -X GET "http://localhost:8080/odata/v4/sales/dbo/orders?\$select=orderId,orderDate,totalAmount&\$filter=totalAmount gt 500&\$orderby=orderDate desc&\$top=5&\$count=true" \
  -H "Authorization: Bearer <user-token>" \
  -H "Accept: application/json"

# Response includes @odata.count and sorted, masked records:
# {
#   "@odata.context": "http://localhost:8080/odata/v4/$metadata#sales_dbo_orders",
#   "@odata.count": 142,
#   "value": [
#     { "orderId": 1092, "orderDate": "2026-10-07T12:00:00Z", "totalAmount": 1540.00 }
#   ]
# }

# Retrieve scalar row count for Power BI / Excel import
curl -X GET "http://localhost:8080/odata/v4/sales/dbo/orders/\$count?\$filter=totalAmount gt 500" \
  -H "Authorization: Bearer <user-token>"

# Retrieve CSDL XML metadata for Power BI / Excel import
curl -X GET "http://localhost:8080/odata/v4/\$metadata" \
  -H "Authorization: Bearer <user-token>"
```

---

## 5. Configuration Example

```json
{
  "Gateway": {
    "OData": {
      "Enabled": true,
      "RoutePrefix": "/odata/v4",
      "EnableOpenApiSpec": true,
      "ExposeMetadataEndpoint": true
    },
    "RowLimits": {
      "OData": { "DefaultMaxRows": 100, "MaxAllowedRows": 1000 }
    }
  }
}
```
