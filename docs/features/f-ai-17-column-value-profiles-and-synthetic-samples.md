# F-AI-17: Privacy-Coarsened Column Value Profiles & Uploaded Sample Rows

**Feature-ID:** F-AI-17  
**Category:** AI Agent Grounding & Privacy-Preserving Data Discovery  
**Components:**
- Domain: [`DiscoveryModels.cs`](../../src/Autheris.Domain/Model/DiscoveryModels.cs) (`DiscoveryArtifacts`, `DiscoveryTableStatistics`, `DiscoveryColumnStatistics`), [`McpDatasetModels.cs`](../../src/Autheris.Domain/Model/McpDatasetModels.cs) (`ColumnValueProfile`, `McpDatasetSample`)
- Application: [`DiscoveryAccessMapper.cs`](../../src/Autheris.Application/Catalog/Discovery/DiscoveryAccessMapper.cs), [`DiscoveryArtifactService.cs`](../../src/Autheris.Application/Catalog/Discovery/DiscoveryArtifactService.cs), [`McpDatasetCatalog.Discovery.cs`](../../src/Autheris.Application/Mcp/Services/McpDatasetCatalog.Discovery.cs), [`McpDatasetCatalog.cs`](../../src/Autheris.Application/Mcp/Services/McpDatasetCatalog.cs)
- API: [`CatalogApiEndpoints.cs`](../../src/Autheris.Api/Endpoints/CatalogApiEndpoints.cs), [`QueryAnalysisAndProfilingEndpoints.cs`](../../src/Autheris.Api/Endpoints/QueryAnalysisAndProfilingEndpoints.cs)

---

## 1. Executive Summary

When AI agents or developers build queries against a governed dataset, column names and SQL types are often not enough: they need the approximate value range, typical values, typical length and how often a column is empty. Querying the source at catalog time adds latency and load, and exact values leak records: the extreme values of a small table name single rows, and the values of a row-filtered table describe rows the caller cannot read.

Autheris serves **column value profiles from owner-uploaded discovery statistics** and never queries the source to build them. The statistics are projected for each caller by one mapper, `DiscoveryAccessMapper`, so the REST catalog, the GraphQL catalog and MCP `describe_dataset` publish exactly the same values.

---

## 2. Source of the Statistics

Data Owners upload discovery artifacts with `PUT /api/v1/catalog/datasets/{datasetId}/discovery-artifacts` (removed with `DELETE` on the same route). An artifact carries optional sample rows and a statistics document:

```json
{
  "table": { "approxRowCount": 5000, "sizeBytes": 409600, "lastUpdatedAt": "2026-11-30T00:00:00Z", "partitionColumns": ["order_date"] },
  "columns": {
    "order_code": {
      "nullable": false,
      "nullRatio": 0.02,
      "approxDistinctCount": 4980,
      "minLength": 9,
      "maxLength": 9,
      "minValue": "AA-000001",
      "maxValue": "ZZ-999999",
      "topValues": ["AA-000001", "AB-000017"]
    }
  }
}
```

The upload is validated by `DiscoveryArtifactValidator` (size limits, at most 20 `topValues` per column). Statistics of imported artifacts (provenance `Import`) are never projected.

---

## 3. Projection Rules

Statistics are projected only for a caller whose read decision is allowed, and only for columns the caller may see (not `NoAccess`, catalog text not hidden). For each projected column:

| Member | Released when |
|---|---|
| `nullable`, `nullRatio` | always (for a projected column) |
| `approxDistinctCount`, `minLength`, `maxLength` | the caller reads every row of the table (see row restriction below) |
| `minValue`, `maxValue`, `topValues` | the caller reads every row, the column is `Clear` without an effective mask category, **and** the uploaded `approxRowCount` is known and at least 20 |

- **`nullRatio` coarsening:** the share is clamped to `[0, 1]` and rounded to 5 % steps (`0.0333` → `0.05`, `0.12` → `0.1`) on every channel; a non-finite value is dropped.
- **Row restriction (format and empty share only):** a caller reads only part of the table when the decision carries any row predicate (typed or text row policy, consent row filter, mandatory row predicate), an applied Virtual Filter or the row policies recorded around it, row filter parameters, row-dependent column grants (a `RowDependent` column level or row-dependent columns), per-cell column policies or grant signatures. Such a caller receives only `nullable` and `nullRatio`. The catalog reports the row scope `RowRestricted` for a caller with a row predicate; the other cases keep the row scope `Full` but still withhold these members.
- **Tenant column:** a table with a tenant column (`tenant_id` or a spelling variant, or a configured tenant column) is read through SQL with only the caller's tenant rows, a restriction the access decision does not carry. Uploaded statistics and samples describe the rows of every tenant, so such a table counts as row-restricted for every caller, including the tenant that uploaded them: only `nullable` and `nullRatio`, no `approxRowCount` or `sizeBytes`, no samples and no import preview.
- **Fail closed when the row state is undetermined:** a decision that is marked as a transient failure or carries `VF_ENFORCEMENT_INCOMPLETE` is treated as row-restricted.
- **Small tables:** an uploaded `approxRowCount` below 20, or a missing row count, withholds `minValue`, `maxValue` and `topValues` for every caller.
- **Masked columns:** a `Masked` column or one with an effective mask category never releases `minValue`, `maxValue` or `topValues`.

The table-level statistics (`approxRowCount`, `sizeBytes`, `lastUpdatedAt`, `partitionColumns`) are served on the REST and GraphQL catalog under the same allowed-read condition; partition columns the caller cannot see are removed. `approxRowCount` and `sizeBytes` describe the whole table, so a row-restricted caller, or one whose row state is undetermined, receives them as `null`. MCP `describe_dataset` does not publish table-level statistics.

---

## 4. Channels

### 4.1 REST and GraphQL catalog

`GET /api/v1/catalog/datasets/{datasetId}` and the GraphQL catalog object return the projected `statistics` per column and table, and `samplesAvailable`. For a row-restricted caller the table statistics carry `approxRowCount` and `sizeBytes` as `null` and `samplesAvailable` is `false`.

### 4.2 MCP `describe_dataset`

Each column's `valueProfile` is built from the projected statistics:

| `valueProfile` member | Statistics member |
|---|---|
| `minValue` / `maxValue` | `minValue` / `maxValue` |
| `allowedValues` | `topValues` |
| `emptyShare` | `nullRatio` (0 when absent) |
| `typicalLength` | `maxLength` |
| `approximateDistinctCount` | `approxDistinctCount` |

```json
{
  "name": "order_code",
  "type": "varchar",
  "sensitive": false,
  "primaryKey": false,
  "access": "clear",
  "valueProfile": { "minValue": "AA-000001", "maxValue": "ZZ-999999", "emptyShare": 0.0, "typicalLength": 9, "approximateDistinctCount": 4980 }
}
```

The same column for a row-filtered caller:

```json
{ "name": "order_code", "access": "clear", "valueProfile": { "emptyShare": 0.0 } }
```

A column whose catalog text is hidden for the caller carries no `valueProfile`. In the fallback description (no discovery service), `valueProfile` is not set and raw column meta (`semantics.rawMeta`) is reduced to the descriptive keys `role`, `unit`, `business_name`, `dbt_model`, `openmetadata_urn`, `long_description`, `specification`, `deprecated_since`, `sunset_date`, `replacement_field`, `deprecation_reason`, `reason`, `pii`, `is_pii`, `sensitivity`, `foreign_key_table`, `foreign_key_column`.

---

## 5. Sample Rows

- **Uploaded sample rows:** `GET /api/v1/catalog/datasets/{datasetId}/samples` returns the owner-uploaded sample rows for a caller with an allowed read decision. Denied columns are removed, masked columns are masked or removed, and a caller with a restricted token scope receives only `Clear` columns. A table with `SamplesDisabled` serves none. Uploaded and imported sample rows are rows of the whole table and cannot be row filtered, so a row-restricted caller (same definition as in section 3, including an undetermined row state) receives `available: false` with no rows, the same answer as for a table without samples, and `samplesAvailable` is `false` for that caller. GraphQL `catalogSamples` uses the same service and rules. Reads are audited as `METADATA_SYNTHETIC_SAMPLE`.
- **Import preview for callers without access:** with the tenant policy `ServeImportSamples` (default `true`), a caller whose read decision is denied can receive the imported sample rows as a preview (denied columns removed, explicitly masked columns masked, sensitive columns dropped for restricted token scopes). A denied decision carries no row state, so the preview is gated on the table's configuration instead: it is served only when no reader's rows of the table are restricted. A Virtual Filter or hard row policy profile of the tenant whose scope or binding target covers the table, an allow grant on the table (direct or by pattern) with row filters or a row scope, or an access profile with a row scope that targets the table withholds it. So does an undeterminable configuration: the Virtual Filter snapshot or a grant listing cannot be read, or the table has more grants than the bounded scan (20 pages of 500) covers. The caller then receives `available: false` and `samplesAvailable: false`, the same answer as for a table without samples, and no read is audited. A `ConsentDeny` decision never receives the preview.
- **Live sample rows:** MCP `sample_rows` and `GET /api/v1/catalog/datasets/{dataset}/sample-rows` read live rows through the governed read path, so the caller's consents, masking and row filters apply. They require full catalog access to the dataset; a denied decision raises `GatewayForbiddenException`. The result always reports `isSynthetic: false`.

---

## 6. Security & Fail-Closed Behavior

- **No source reads at catalog time:** profiles come only from uploaded statistics.
- **One projection for every channel:** REST, GraphQL and MCP read the statistics from the same `DiscoveryAccessMapper` projection, so no channel publishes values another withholds.
- **Fail closed:** an unknown row count, an undetermined row state, a denied decision and an unparseable statistics document all withhold the value-bearing members.
