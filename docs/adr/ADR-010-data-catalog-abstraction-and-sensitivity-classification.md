# ADR-010: Data Catalog Provider Abstraction and Automated Sensitivity Classification

## Status
Superseded as far as the catalog provider abstraction is concerned. The Purview, Collibra and Alation adapters were
removed by the project simplification; **amendment 2026-12-16: OpenMetadata was removed as well, so no catalog provider
is active any more and none is planned.** The sensitivity classification (decisions 3, 5 and 6) remains in force and is
not bound to any external catalog.

### Amendment 2026-12-16: removal of the catalog provider abstraction
With OpenMetadata gone there is no implementation of `IDataCatalogClient` left, so the abstraction is removed rather
than kept as scaffolding. Dropped without replacement:
`IDataCatalogClient`, `IDataCatalogSyncService` and `DataCatalogSyncService`, the periodic catalog sync background
service, the GraphQL mutations `syncDataCatalog` and `syncOpenMetadata`, the REST route
`POST /api/v1/webhooks/openmetadata`, the `Gateway:OpenMetadata` configuration section, the
`Autheris.Modules.OpenMetadata` module, and the catalog-sync members of `Gateway:Catalog`
(`Enabled`, `Provider`, `SyncIntervalMinutes`, `ActivateNewTables`, `TagToMaskingRuleMap`, `GdprArticle9Tags`, `PiiTags`).
Decisions 1, 2 and 4 below are therefore void.

Still in force and in production use:
- the automated GDPR Art. 9 classification and the protection class ranking (`Table.IsSensitivityHigh`, four-eyes
  approval, the catalog governance ratchet and the consent approval policy),
- the zero-trust invariant: a metadata source contributes metadata and protection suggestions, never access rights,
- the remaining metadata ingestion through dbt, OpenAPI ingestion and the Catalog API / GraphQL administration. The dbt
  ingestion carries its own PII tag vocabulary, so the `Gateway:Catalog` tag lists lost their last reader and are gone.

The persisted grant source `OPENMETADATA_SYNC` (`ConsentGrantSource.OpenMetadataSync`) is **kept** so that consent and
grant rows written by earlier versions stay readable; the database check constraints of migration step 0003 still list
it. Nothing writes it any more.

Behaviour that remains: [f-gov-13 Data Classification & PII Governance](../features/f-gov-13-data-classification-and-pii-governance.md).

## Context
Enterprises keep metadata, schema descriptions and sensitivity classifications (PII, GDPR Art. 9) in dedicated data governance and data catalog tools. Maintaining table metadata and protection classes manually in the gateway causes redundancy, drift and effort for data stewards.

## Decision
We use a generic catalog abstraction:
1. **Common interface `IDataCatalogClient`** (void, see amendment 2026-12-16)**:** adapters connect external catalogs; OpenMetadata was the remaining implementation.
2. **Dual-mode architecture** (void, see amendment 2026-12-16)**:**
   - `Mirror`: synchronizes metadata periodically or through the `syncDataCatalog` mutation into the governance store.
   - `Reference`: on-demand lookups without persistent duplication.
3. **Automated GDPR Art. 9 classification:** detecting special categories of personal data (health, biometrics, genetics, religion, sex life) enforces `Sensitivity = "HIGH"`, four-eyes approval (`RequiresFourEyes = true`) and masking (`REDACT` with `[REDACTED-GDPR-ART9]`).
4. **PII tag mapping** (void, see amendment 2026-12-16)**:** catalog tags map to masking rules (`TagToMaskingRuleMap`).
5. **Protection class ranking:** one ranking applies to the catalog ratchet and to "highly sensitive": `PUBLIC`/`LOW` < `NORMAL`/`INTERNAL` < `MEDIUM` < `CONFIDENTIAL` < `HIGH` < `RESTRICTED`/`SECRET`. `CONFIDENTIAL` and higher, and any unknown value (fail-closed), are highly sensitive. `MEDIUM` is not.
6. **Zero-trust invariant:** external catalogs deliver metadata and protection suggestions but grant **no access rights**. Access stays under the control of the gateway's grants.

## Consequences
### Positive
- Integration into existing data governance ecosystems.
- No redundant metadata and classification upkeep.
- Strict protection of GDPR Art. 9 data.

### Negative / Risks
- Dependence on the availability and API rate limits of external catalogs. Mitigation: local cache, resilience buffer, mirror mode.
  This risk no longer applies since the amendment of 2026-12-16: no external catalog is connected.
