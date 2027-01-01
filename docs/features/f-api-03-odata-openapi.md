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
  - EntityType/EntitySet names: `{domain}_{schema}_{table}`. Because the parts may contain `_`, two tables can share that name (`sales_eu.public.orders` and `sales.eu_public.orders`); each table of such a collision gets a stable suffix `_{8 hex digits}` derived from its full identifier (case-insensitive, independent of catalog order). Collisions are detected within the caller's authorized table set only, so a table the caller cannot see never changes a visible name. The service document uses the same names, and the flat route `/odata/v4/{entitySetName}` resolves exactly these names (case-insensitive) through the caller's cached authorized set; any other name answers the fixed `403 ACCESS_DENIED` (`Access denied.`), in every environment and identical to a table the caller may not read. The `@odata.context` of a query response (`$metadata#{entitySetName}`) names the same entity set as `$metadata` does for the caller, on both the structured and the flat route. Only tables that share a candidate name with another catalog table need a per-query check (the caller's visibility of those few tables); the grouping comes from a caller-independent index built once per catalog version, so queries do not read the whole catalog.
- Full support for standard OData query options:
  - `$select`: Projects requested columns while strictly enforcing column masking rules.
  - `$filter`: SQL-level pushdown supporting equality, inequality, comparison, logical conjunctions, substring/string functions, and collection operators. `ne` and `not (<a> eq <b>)` follow OData v4: they are true when exactly one operand is null, so rows with a NULL value are returned; the other comparison operators keep SQL NULL semantics.
  - `$orderby`: Multi-column sorting (`?$orderby=orderDate desc, totalAmount asc`).
  - `$top` and `$skip`: Server-side pagination. Without `$top` a page holds `Gateway:RowLimits:OData:DefaultMaxRows` rows (default 100); `$top` is bounded by `Gateway:RowLimits:OData:MaxAllowedRows` (default 1000, a value of 0 or less keeps 1000) and by the scope's `MaxResultRows` and `Gateway:GraphQL:MaxResponseRows`; `$skip` by `MaxSkip` (10,000, the bound of `Gateway:GraphQL:MaxAllowedOffset`). When such a cap lowers the requested `$top` and more rows exist, the response carries `X-Autheris-Truncated: true` (the payload stays standard OData; `@odata.nextLink` continues the read).
  - Default ordering and `$orderby` tiebreaker of database tables follow [F-GOV-21](f-gov-21-declared-table-keys-and-read-ordering.md#52-default-read-ordering). Pages of HTTP, plugin and lakehouse tables follow the order of the source, [which is not guaranteed](f-gov-21-declared-table-keys-and-read-ordering.md#54-http-plugin-and-lakehouse-tables). Without any orderable column readable in clear text, `$skip > 0` (or a first page with more rows) is answered with `400 INVALID_QUERY_OPTION` instead of an unstable page.
  - `@odata.nextLink` is emitted whenever more rows exist, for keyed and unkeyed tables; its path segments are URI-escaped and it carries only the client's own query options plus the continuation (`$skip`, or `$skiptoken` as described below).
  - `$count`: Total matching row count projection (`?$count=true` returning `@odata.count`, or `/table/$count` scalar endpoint).
  - `$format`: Content negotiation supporting JSON and Apache Parquet.
  - `$skiptoken`: server-driven paging over the declared key order. When a request has no `$orderby` and a database table has a key (primary key, else the first unique index whose columns are declared non-nullable) that the caller reads in clear text and that is the caller's default read order, `@odata.nextLink` carries `$skiptoken=<token>` instead of `$skip`. The token is an HMAC-signed keyset cursor (key `Gateway:RestApi:BulkStream:SigningKey`, valid 24 hours) bound to the caller SID, the entity set, the key columns and directions, and the request shape (`$filter` text and `$select`); it continues after the last row of the page and is not affected by `MaxSkip`. A token that does not verify for the request (tampered, expired, issued to another caller, entity set, filter or projection), a token combined with `$skip` or `$orderby`, or a key that is no longer readable in clear text answers `400 INVALID_QUERY_OPTION` (`The skip token is invalid or expired.`) without rows. `$count=true` on a token page reports the total without the continuation. With `$orderby`, an unkeyed table, a masked key or a source that is not a database, the link keeps `$skip`/`$top`.
  - `$expand`: single-level expansion of navigation properties, `$expand=nav1,nav2` (at most 8). The navigation properties of a table are its declared catalog relations in which it is the parent, named by the relation name (a relation named like a column, or a name shared by two relations, is not offered), with valid join keys, whose target runs on the same data source, and whose target is in the caller's authorized table set (the same set `$metadata` lists). An unknown navigation property and one whose target the caller cannot see get the same `400 INVALID_QUERY_OPTION` (`The navigation property '<name>' is not available.`). The related rows are read through the governed read of the target table, so its access decision, row filter, column masking and consent apply; the join keys must be readable in clear text on both sides (`403 RELATION_KEY_MASKED` otherwise), and join values travel as parameters. The join values do not satisfy a required filter column of the target (`400 REQUIRED_FILTER_COLUMN_MISSING` unless a row policy constrains it), and `$expand` on an entity set the caller cannot read answers like the denied read itself. A one-to-many relation inlines an array, a many-to-one or one-to-one relation an object or `null`. At most 5000 related rows are inlined per request; a larger related set, or one the data source cannot count, is refused (`400 INVALID_QUERY_OPTION` or `501 NOT_IMPLEMENTED`), never cut. Join properties left out of `$select` are read for the join and removed from the response. Nested options (`nav($select=...)`), multi-level paths, `*` and `$ref` answer `501 NOT_IMPLEMENTED`. `$metadata` does not declare navigation properties.
  - `$apply`: `groupby((p1,p2)[,aggregate(...)])` or `aggregate(...)`, optionally preceded by one `filter(<$filter expression>)/` step. Aggregate items are `property with sum|average|min|max|countdistinct as Alias` and `$count as Alias`. The request runs through the governed aggregation of the analytics API ([F-DATA-08](f-data-08-governed-aggregations-and-k-anonymity.md)): masked columns (`403 AGGREGATION_ON_MASKED_COLUMN`), unknown or denied columns (`403 AGGREGATION_COLUMN_UNAVAILABLE`), the minimum group size and small-group strategy, the negated-filter rule, the row cap and the privacy policy apply with the same codes and fixed texts; `$top=0` runs the same governed aggregation and returns no groups. `$orderby` sorts by grouping properties or aliases and `$top` limits the groups (bounded like an entity page). The response is `{"@odata.context": "...$metadata#<EntitySet>(<properties>)", "value": [{<grouping properties>, <aliases>}]}`; when groups below the minimum group size were suppressed or merged, the response carries `X-Autheris-Groups-Suppressed: true` (no counts). Other transformations (`compute`, `topcount`, `concat`, navigation paths, custom aggregates, more than one `filter` step) answer `501 NOT_IMPLEMENTED`; `$apply` combined with `$filter`, `$select`, `$skip`, `$count`, `$expand` or `$skiptoken` is `400 INVALID_QUERY_OPTION` (use the `filter` step instead).
- Unsupported system query options: `$search`, `$compute`, `$deltatoken`, `$levels`, `$index`, `$schemaversion` and `$id` are answered with `501 NOT_IMPLEMENTED` (`The query option '<name>' is not supported by this service.`); they are never ignored, because a client would otherwise treat an unfiltered or differently shaped result as the answer to its request. Any other unknown `$` option is `400 INVALID_QUERY_OPTION`.
- Semantic metrics as read-only entity sets: every semantic metric the caller can see is one entity set `metric__{metric}` in `$metadata` and the service document, queried on the flat route (`/odata/v4/metric__revenue`). A metric is listed when it is in the caller's semantic catalog partition and the base table of every semantic model its evaluation reads (the models that own its measures and the models its stored filters join) is in the caller's authorized table set (the same decision that lists tables); any other metric is absent, and its name answers like an unknown table (`403 ACCESS_DENIED`). Only metric names that are OData identifiers are exposed, and a visible table with the same entity name keeps the name (the metric set is then left out).
  - Properties: the metric's declared dimensions (else the dimensions of its semantic model) whose columns the caller can see (an expression dimension only when every column it references is visible), typed from the column (`Edm.DateTimeOffset` for time dimensions), plus the metric value as a property named like the metric (`Edm.Int64` for a count, else `Edm.Decimal`). The key is all dimension properties.
  - Declared dimension names: the property name is the declared name verbatim, because `__` is valid in an OData identifier. So a grain-suffixed time dimension (`order_date__month`), `metric_time` with or without a grain (`metric_time__quarter`) and a dimension on a joined model (`customer__region`) keep the name the analytics API, GraphQL and MCP use, and no name mapping can collide. A grain-suffixed or `metric_time` property is `Edm.DateTimeOffset` (the start of the period). A declared dimension is planned like a query that groups by it. It is a property only when every semantic model that plan joins is in the caller's authorized table set and every column it reads is visible: the dimension's column on its owning model, the same-named dimension on any other joined model, and for `metric_time` the aggregation time dimension of every model that owns a measure. Otherwise it is left out, and its name is rejected in `$select`, `$filter` and `$orderby` like any unknown property. The metric itself stays listed when its own tables are visible. A name the planner cannot resolve to a declared model dimension, a grain that is not `hour`/`day`/`week`/`month`/`quarter`/`year`, a grain the metric or time dimension does not allow, and a grain finer than the dimension's base granularity are left out as well. Names that differ only in case address one dimension: the first declaration keeps the name, independent of the caller's visibility, and a dimension named like the metric is never a property.
  - Query: `$select` chooses the dimensions to group by (without `$select` the result groups by every dimension); `$filter` filters rows before aggregation and may only reference dimension properties; `$orderby` sorts by a selected dimension or the metric; `$top` follows the `Gateway:RowLimits:OData` bounds and the scope's `MaxResultRows`, and `X-Autheris-Truncated: true` signals that more groups exist. Any other system query option (`$skip`, `$count`, `$apply`, `$expand`, ...) and Parquet are answered with `501 NOT_IMPLEMENTED`.
  - Execution goes through the governed semantic metric query (the same as the analytics API, GraphQL and MCP): consent, row filters, minimum group size (k-anonymity), HitL step-up (`403 STEP_UP_REQUIRED` with ticket), transport and cost rules apply unchanged. Like every OData route, metric sets are read-only (`405` for write methods).
- Strict protocol compatibility: Emits mandatory `OData-Version: 4.0` response header ensuring out-of-the-box compatibility with Microsoft Excel, PowerQuery, and Power BI desktop.
- Zero-Trust Governance: Inherits data-owner consent, column-level masking (HMAC/redaction), and relation-scoped Virtual Filters ([`F-GOV-09`](f-gov-09-virtual-filters.md)).
- Dynamic OpenAPI 3.1 specification projection (`/odata/v4/$openapi`) advertising the query options `$select`, `$top`, `$skip`, `$filter`, `$orderby`, `$count` and `$format` with detailed operator descriptions and parameter constraints (`$apply`, `$expand` and `$skiptoken` are accepted but not described there; `$skiptoken` values only come from `@odata.nextLink`).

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
