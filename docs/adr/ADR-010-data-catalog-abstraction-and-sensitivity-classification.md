# ADR-010: Data Catalog Provider Abstraction and Automated Sensitivity Classification

## Status
Accepted. Partly superseded by the project simplification: the Purview, Collibra and Alation adapters were removed; OpenMetadata remains.

## Context
Enterprises keep metadata, schema descriptions and sensitivity classifications (PII, GDPR Art. 9) in dedicated data governance and data catalog tools. Maintaining table metadata and protection classes manually in the gateway causes redundancy, drift and effort for data stewards.

## Decision
We use a generic catalog abstraction:
1. **Common interface `IDataCatalogClient`:** adapters connect external catalogs; OpenMetadata is the remaining implementation.
2. **Dual-mode architecture:**
   - `Mirror`: synchronizes metadata periodically or through the `syncDataCatalog` mutation into the governance store.
   - `Reference`: on-demand lookups without persistent duplication.
3. **Automated GDPR Art. 9 classification:** detecting special categories of personal data (health, biometrics, genetics, religion, sex life) enforces `Sensitivity = "HIGH"`, four-eyes approval (`RequiresFourEyes = true`) and masking (`REDACT` with `[REDACTED-GDPR-ART9]`).
4. **PII tag mapping:** catalog tags map to masking rules (`TagToMaskingRuleMap`).
5. **Protection class ranking:** one ranking applies to the catalog ratchet and to "highly sensitive": `PUBLIC`/`LOW` < `NORMAL`/`INTERNAL` < `MEDIUM` < `CONFIDENTIAL` < `HIGH` < `RESTRICTED`/`SECRET`. `CONFIDENTIAL` and higher, and any unknown value (fail-closed), are highly sensitive. `MEDIUM` is not.
6. **Zero-trust invariant:** external catalogs deliver metadata and protection suggestions but grant **no access rights**. Access stays under the control of the gateway's grants.

## Consequences
### Positive
- Integration into existing data governance ecosystems.
- No redundant metadata and classification upkeep.
- Strict protection of GDPR Art. 9 data.

### Negative / Risks
- Dependence on the availability and API rate limits of external catalogs. Mitigation: local cache, resilience buffer, mirror mode.
