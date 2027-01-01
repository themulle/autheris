# dbt Integration Guide

This guide describes how Autheris ingests dbt metadata through the `dbt` runtime module ([`modules/Autheris.Modules.Dbt`](../../modules/Autheris.Modules.Dbt), configuration section `Gateway:Dbt`).

---

## 1. Overview

The module connects dbt projects to Autheris governance:

1. **Streaming manifest ingestion.** `manifest.json` models, seeds and sources (top-level `sources`), column types, tags and dependencies flow into the governance catalog and the lineage graph ([`ILineageGraphStore`](../../src/Autheris.Application/Lineage/ILineageGraphStore.cs)).
2. **Proposal workflow.** Detected PII and GDPR attributes do not become active unchecked. They create [`DbtMetadataProposal`](../../src/Autheris.Domain/Model/DbtMetadataModels.cs) entries (`PendingReview`). When a proposal is approved, masking rules are written to the table metadata and the policy epoch of the table is incremented.
3. **Contract check.** [`DbtContractComparer`](../../modules/Autheris.Modules.Dbt/DbtContractComparer.cs) compares a manifest against the active table schemas and reports breaking changes for models with `contract.enforced: true`. The result is the `contractValidation` field of `POST /api/v1/integrations/dbt/sync?dryRun=true`.
4. **Exposures.** [`DbtExposurePublisher`](../../modules/Autheris.Modules.Dbt/DbtExposurePublisher.cs) renders an `exposures.yaml` for dbt.

Runtime health of dbt-backed tables is tracked by `DbtHealthCircuitBreaker` and enforced for GraphQL by `DbtHealthExecutionMiddleware`.

---

## 2. Workflow

```mermaid
sequenceDiagram
    autonumber
    actor CI as CI/CD pipeline
    participant GW as Autheris API
    participant Ingest as DbtMetadataIngestionService
    actor Steward as Data steward

    CI->>GW: POST /api/v1/integrations/dbt/sync?dryRun=true (manifest.json)
    GW->>Ingest: IngestManifestStreamAsync (dry run)
    Ingest-->>GW: DbtSyncResult with contractValidation
    GW-->>CI: 200 OK (contractValidation.isCompatible=false lists breaking changes)

    CI->>GW: POST /api/v1/integrations/dbt/sync (manifest.json)
    GW->>Ingest: IngestManifestStreamAsync
    Ingest-->>GW: sync result (models, pending proposals)

    Steward->>GW: GET /api/v1/integrations/dbt/proposals
    Steward->>GW: POST /api/v1/integrations/dbt/proposals/{id}/decision (action APPROVE)
    GW->>Ingest: approve, upsert masking rules, increment table epoch
```

---

## 3. REST endpoints

Enable the module under `Gateway:Modules:Enabled`. Without it every dbt route answers `404`, and `Gateway:Dbt` without the module fails startup. All endpoints under `/api/v1/integrations/dbt/` require authentication. The dbt Cloud webhook is a core route: the HMAC-SHA256 signature is verified in core before the module sees the payload, against `Gateway:Dbt:WebhookSecret` only (no environment fallback). Accepted headers are `X-Dbt-Signature`, `X-Hub-Signature-256` (optional `sha256=` prefix) and `Authorization` carrying the bare 64-character hex digest.

| Endpoint | Method | Description |
| :--- | :---: | :--- |
| `/api/v1/integrations/dbt/sync` | `POST` | Ingests a dbt `manifest.json`; `?dryRun=true` (only `true` or `false`; anything else is a 400) plans without writing and adds `contractValidation`, which checks enforced model contracts against the active table schemas of the catalog (`isCompatible=false` lists the breaking changes). The opt-ins `?updateDisplayNames=true` and `?deactivateOrphaned=true` are described below. Size limit `Gateway:Dbt:MaxManifestBytes` (default 100 MB). |
| `/api/v1/integrations/dbt/governance` | `POST` | Governance ingestion endpoint with the same size limit; `?dryRun=true` checks the payload without writing. How it treats columns the catalog does not have is described in [New columns of existing tables](#new-columns-of-existing-tables). |
| `/api/v1/integrations/dbt/proposals` | `GET` | Lists pending proposals as one page: query `cursor` and `limit` (default 50, at most 200), response `{ "items": [...], "nextCursor": ..., "totalCount": n }` (`nextCursor` is `null` on the last page). |
| `/api/v1/integrations/dbt/proposals/{id}/decision` | `POST` | Decides a proposal. Body `{ "action": "APPROVE" \| "REJECT" }`; only a GatewayAdmin may decide. |
| `/api/v1/integrations/dbt/exposures` | `GET` | Generates `exposures.yaml`. |
| `/api/v1/integrations/dbt/run-results` | `POST` | Receives dbt run results. |
| `/api/v1/integrations/dbt/health`, `/api/v1/integrations/dbt/health/reset` | `GET`, `POST` | Reads and resets the dbt health state. |
| `/api/v1/integrations/dbt/semantic-manifest` | `POST` | Imports a dbt semantic manifest and replaces the semantic catalog; `?dryRun=true` (only `true` or `false`) checks it without writing. See [Semantic manifest import](#semantic-manifest-import). Size limit 10 MB. |
| `/api/v1/webhooks/dbt-cloud` | `POST` | Core route, anonymous but HMAC-signed (see above). Body limit 2 MB; `404` without the module. Signature failures return the shared webhook `401` problem body; a byte-identical redelivery within 15 minutes is skipped as a duplicate (`200`); an unavailable replay store returns `503`. A verified event is acknowledged only: it neither quarantines nor fetches run results. |

Further limits in `Gateway:Dbt`: `MaxRelationsPerManifest` (default 10000) and `MaxPendingDependsOn` (default 500000).

### Sync result: display names and orphaned entries

The sync (dry run included) reports how existing catalog entries drift from the manifest:

- **Display name.** A new entry gets the node's title as display name: `meta.autheris.display_name` (nested object or flat key) or else `meta.display_name`, sanitized and cut to 200 characters; without a title it gets the node name. On update the display name follows the node (its title, or else its name) when the stored name was assigned by dbt: it equals the node name encoded in the entry's recorded `dbt_unique_id` (`source.<package>.<source>.<name>`, `model|seed|snapshot.<package>.<name>`), the node name of one of the node's `meta.autheris.previous_unique_ids`, the title an earlier sync took from the manifest, or, for an entry without recorded id, its table name. Any other name was set by hand and is kept. Each change is listed in `renamed` (`table`, `previousDisplayName`, `newDisplayName`) with `renamedCount` and `renamedTruncated` (at most 500 items).
- **Column titles.** A column's `meta.display_name` (or `meta.autheris.display_name`) becomes its display name, which the catalog search ranks like a column name. On update a stored column title is replaced only when it is empty or is the title the manifest gave before; a title that leaves the manifest is cleared, a title set by hand is kept.
- **Search terms.** `meta.search_terms` (or `meta.autheris.search_terms`) on a source table, model or column is a list of strings (a single string is one term), for example `search_terms: ["sales order", "customer order", "SO"]`. At most 20 terms of up to 64 characters (512 characters in total) are kept, sanitized like other catalog text; a malformed value declares no terms and never fails the sync. Table terms are indexed in their own search field, weighted like the display name, and are never shown as `source_meta`; column terms rank like column names and are not used for a caller who cannot see the column's text. Source-level `source_meta` keys are not inherited by the tables.
- **Orphaned entries.** Active entries the caller may see whose recorded `dbt_unique_id` belongs to a package of the artifact but is no node of it, and entries without recorded id whose `doc_source` names such a package, are listed in `orphaned` (`table`, `dbtUniqueId`) with `orphanedCount` and `orphanedTruncated` (at most 500 items). An entry whose identity is a node of the artifact is never orphaned. The sync leaves orphaned entries unchanged (still active, grants, tags and history kept); a later manifest can take them over again through `previous_unique_ids`.

Two opt-in query flags (default `false`, honored in dry run, which reports without writing) change this behavior. Each accepts exactly one `true` or `false` (case-insensitive); an empty, repeated or other value is rejected with `400 INVALID_QUERY` before the sync runs.

- **`updateDisplayNames=true`.** Every existing entry the sync updates gets the node name as display name, also when the stored name looks hand-set or is empty. Each change is listed in `renamed`.
- **`deactivateOrphaned=true`.** Every orphaned entry (all of them, not only the 500 listed) is reloaded, checked again (still active, still orphaned) and deactivated: only `is_active` changes, through the regular catalog write, which bumps the catalog version and the table epochs so catalog, search and query caches drop the entry. A deactivated entry is no longer discoverable or queryable. Grants, consents, tags, classifications and history are kept, so reactivating the entry restores access. One `DBT_ORPHAN_DEACTIVATED` audit record (fail-closed) is written per entry before the write; if the audit write fails, nothing is deactivated. A later sync never reactivates an entry. The result lists the entries in `deactivated` (`table`, `dbtUniqueId`) with `deactivatedCount` and `deactivatedTruncated` (at most 500 items).

The sync audit record carries `renamed_count`, `orphaned_count`, `update_display_names`, `deactivate_orphaned` and `deactivated_count`.

### New columns of existing tables

A column that the manifest declares and an existing catalog table does not have is added by the sync, with its name, data type (`string` when the manifest names none), description, title and meta. The sync never removes a column.

**What the first sync with new columns changes.** `SELECT *`, exports, data products over `SELECT *` and the GraphQL schema get the added columns, masked. A channel that hands out a whole table unprocessed cannot mask, so Envoy `ext_authz` refuses a table with an undecided column until every new column is decided; the sync cannot see which tables are read that way. Lakehouse tables served as files are not affected: they get no columns (`DATA_SOURCE_NOT_SQL`). Use `?dryRun=true` to see the columns first. With `?addColumns=false` the sync adds none, asks no source and reports every missing column with the reason `NOT_REQUESTED`; everything else of the manifest is applied as usual. The flag accepts exactly one `true` or `false` (default `true`); any other value is `400 INVALID_QUERY`.

**Tables of delegated sources.** In a source with `EnforcementMode` `Delegated`, which protects its tables itself, the gateway cannot mask. The sync adds no column there and reports it. If a source is switched to `Delegated` while a column of it is undecided, its table is refused until the column is decided.

**Tables that Autheris has granted in Unity Catalog.** Such a grant shows the whole physical table, also a column the catalog does not know, and any mask withdraws it. So it depends on what is declared for the new column:

- The manifest declares it protected: `meta.sensitivity` or a protection class from `CONFIDENTIAL`, a classification other than `PUBLIC`, or a tag that stands for one of these or for a mask (`email`, `ssn`, `pseudonym`). The sync adds the column masked, and the grants of Autheris on the table are withdrawn, as for a protected column the catalog already knows. A warning names the table.
- Only the governance file declares it protected (a `masking_rule` or a `sensitivity` from `CONFIDENTIAL`): the governance import registers the column itself, in the same write as the protection, when the source has it. Its type is the `data_type` of the entry. Without one it is `string` (the warning says so) until a manifest sync or an uploaded definition names the type; the sync leaves every other stored type alone. The grants are withdrawn.
- Nobody declares a protection: the column is reported and not added, and the grants stay. To have it added all the same, declare a protection, revoke the grants, or upload the definition of the table with the column.

**The source decides whether the column exists.** Before it adds a column, the sync (dry run included) selects it from the table with a condition that is always false, so the source checks the name and reads no row. This opens a connection to the source and can start a stopped warehouse. The added columns are listed in `addedColumns` (`table`, `column`, `dataType`) with `addedColumnsCount` and `addedColumnsTruncated`, all others in `skippedColumns` (`table`, `column`, `reason`) with `skippedColumnsCount` and `skippedColumnsTruncated` (at most 500 items each). A skipped column does not fail the sync. The next sync asks again, because the source may have the column by then.

| `reason` | Meaning |
| :--- | :--- |
| `COLUMN_NOT_IN_SOURCE` | The source has no such column in this spelling, for example because of a typing error, or because the release of the source is not deployed yet. |
| `SOURCE_UNAVAILABLE` | The source could not be reached. It is not asked again in the same sync. |
| `SOURCE_TIMEOUT` | The source did not answer in time (`CommandTimeoutSeconds`) for this table. Other tables are still asked; after three in a row the source counts as unavailable for the rest of the sync. |
| `QUESTION_LIMIT` | The sync has sent 200 statements for this table or 2000 in all. Columns that the source does not know cost the most; remove them from the manifest. |
| `NOT_REQUESTED` | The sync ran with `addColumns=false`. |
| `DELEGATED_SOURCE` | The source protects the table itself. |
| `UNITY_CATALOG_GRANT` | Autheris has granted the table in Unity Catalog and the manifest declares no protection for the column. |
| `SOURCE_REFUSED` | The source refused the question (no such table, no permission on the table or on this column, a measure of a metric view), or the column has the name of its table, which some sources read as the whole row. |
| `DATA_SOURCE_NOT_SQL` | The table is not read through a SQL connection. |
| `INVALID_IDENTIFIER`, `INVALID_DATA_TYPE` | The name is not a plain SQL identifier of at most 128 characters, or the data type is longer than 256 characters. |
| `COLUMN_LIMIT` | The table would have more than 1000 columns, or the sync would add more than 10000. None of the new columns of that table is added then. |

Names are compared without regard to case, so a column that differs from a stored one only in case is the stored one.

**An added column is masked until somebody decides about it.** The sync writes the column and its mask (a `REDACT` masking rule marked as awaiting a decision) in one transaction, so no reader of any replica sees the column without it. Until the decision, no grant, unmask grant or access profile shows the clear value, whether it covers the whole table or names the column. Only an active owner grant reads it, as it reads every masked column. Filters, grouping and sorting on the column are refused as on any masked column, and channels that hand out a table unprocessed refuse the table. Classifications and protection classes in the manifest are stored as usual but do not release the column, and neither does a later sync. An approved request for clear values has no effect before the decision either; the catalog says so in the `warnings` of the table.

A declared key or index that contains an undecided column is not taken over (warning `KEY_UNDECIDED_COLUMN`), and the stored key stays. The first sync after the decision takes it over.

A decision is one of these:

- A governance import that declares the column. A `masking_rule` replaces the mask, also by a weaker rule. A `sensitivity` of `CONFIDENTIAL` or higher keeps the mask as an ordinary one. A lower `sensitivity`, or `"masking_rule": "none"` (or `false`), removes it. An entry with neither of them decides nothing, and a property that is `null` or blank counts as not there. The response lists the columns whose mask was removed in `releasedColumns` (`table`, `column`; at most 500 items) with `releasedColumnsCount`.
- A mask override for the column: one that applies to every classification replaces the mask, and removing the global one removes it ([F-GOV-13](../features/f-gov-13-data-classification-and-pii-governance.md)).
- A classification or protection of the column by a steward, or an approved classification proposal. The mask then stays as an ordinary one.
- An approved masking proposal of the dbt sync.

After the decision the usual rules apply: unmask grants and released columns count, and a later import cannot relax the protection.

**A release that adds a protected column.** The governance import refuses a mask or a `sensitivity` from `CONFIDENTIAL` for a column the catalog does not have, and asks the source to say why. An entry that declares no protection for such a column (`"none"`, `false`, a low `sensitivity`) is ignored with a warning on every table. A file that names a table twice is refused; put everything about a table into one entry. The response lists these columns in `unknownColumns` (`table`, `column`, `code`; at most 500 items):

| `code` | Meaning | Dry run | Import |
| :--- | :--- | :--- | :--- |
| `COLUMN_AWAITS_SYNC` | The source has the column. The next manifest sync that declares it adds it. | accepted, with a warning; the rest of the entry is checked as if the column existed | refused |
| `COLUMN_UNKNOWN` | Neither the catalog nor the source has it. | refused | refused |
| `COLUMN_UNVERIFIED` | The source gave no answer; the message says why: not reachable, too slow, no permission, or the limit of statements. | refused | refused |
| `COLUMN_REGISTERED` | The table is granted in Unity Catalog and the source has the column. The import registers it with its protection. | accepted, with a warning | accepted, with a warning |
| `COLUMN_NOT_SYNCED` | The table belongs to a delegated source. | refused | refused |

So a pipeline needs no special case: change the source, run both dry runs, then the sync, then the governance import. The dry run of the governance import does not know the manifest. If the manifest does not declare the column, the dry run accepts it and the import refuses it; compare `unknownColumns` with `addedColumns` of the dry run of the sync to see that earlier.

The sync audit record carries the numbers of added and skipped columns (`new_fields_count`, `skipped_fields_count`) and the tables that got one (`new_fields_tables`, at most 100), but no column names, and whether columns were to be added (`add_new_fields`). The audit record of the governance import names the columns whose mask it removed (`released_fields`, at most 500, and `released_fields_count`).

### Semantic manifest import

`POST /api/v1/integrations/dbt/semantic-manifest` takes a dbt `semantic_manifest.json` and replaces the semantic catalog of the deployment (`GovernanceAdmin`, `GatewayAdmin` or `DbtAdmin`). `DbtAdmin` is a gateway role: it counts only when the caller's realm lists it in `AllowedGatewayRoles`.

- **Base table.** Each model binds to the table its `node_relation.relation_name` names, quotes removed. A three-part name `<database>.<schema>.<table>` is tried as is and then with the database replaced through `Gateway:Dbt:DatabaseMappings` (the same mapping the dbt sync uses). A two-part name is looked up in the `default` domain; the model name is a candidate only when the model has no `relation_name`. There is no search by table name: a model whose relation matches no table the importer can see is not bound to a table that merely has the same name. It gets the diagnostic `BASE_TABLE_UNRESOLVED`, stays hidden and its product is left unchanged. A model resolved through the mapping stores the resolved catalog identifier as its relation, so metric queries bind the same table.
- **Response (200).** `success`, `dryRun`, `modelsCount`, `metricsCount`, `diagnostics` (per-model import findings such as `OWNER_MISSING`, `OWNER_NOT_AUTHORIZED`, `BASE_TABLE_UNRESOLVED`), `metricViewDiagnostics`, `baseTables` (`model`, `table` as `domain.schema.table` or `null`), `removedModels` (at most 1000 names) and `removedModelsCount`.
- **Hidden models.** A model without a valid `product_owner`, with `visibility: hidden` or without a resolved base table is hidden in the catalog until an import finds the reason gone. The dataset setting `discoveryHidden` is independent: the import does not lift it, and it does not show a model that the import hides.
- **Removed models.** A model of the semantic catalog that the new manifest no longer contains is deactivated in the same import: its catalog entry (internally `semantic.t_<hash>.<model>`, addressed and shown as `semantic.<model>`) becomes inactive, so catalog listings, search, `search_catalog` and `describe_dataset` no longer show it and a query answers as for an unknown model; its semantic-model product becomes `INVALID` and leaves product discovery. Grants and tags are kept. A later import that contains the model again reactivates the entry and the product; an entry deactivated any other way stays inactive.
- **Dry run.** `?dryRun=true` runs parsing, validation, base-table resolution, the metric-view check and the product authorization with the same authorization as the import and returns the same response with `dryRun: true`, including the models that would be removed. Nothing is stored: no manifest, catalog entry, product, grant, event or cache change.
- **Rejected manifest (400 `DBT_MANIFEST_INVALID`).** The problem body carries `errors` (at most 100 entries: `code`, `path` such as `$`, `semantic_models[2]` or `metrics[5]`, a fixed `message` per code and `name`, the manifest's own model or metric name when it is a valid name), `errorCount` and `errorsTruncated`. Filter templates and other values are never echoed. A payload that is not valid JSON yields one `JSON_INVALID` entry with the JSON path and line.

The audit record of the import carries `manifest_version`, `content_hash`, `models_count`, `metrics_count`, `dry_run` and `removed_models_count`.

---

## 4. Contract enforcement

For a model with an enforced contract:

```yaml
models:
  - name: stg_customers
    contract:
      enforced: true
    columns:
      - name: customer_id
        data_type: integer
```

the validator reports two change types:

1. `DROPPED_COLUMN`: a column that exists in the active schema was removed from the contract model.
2. `DATA_TYPE_MISMATCH`: the declared type differs incompatibly from the active column type.

The `422` response body is a `DbtContractValidationResult` with `isCompatible: false`, `validatedModelsCount`, `breakingChanges` (each with `table`, `columnName`, `changeType`, `existingType`, `proposedType`, `description`) and `warnings`.

---

## 4a. Precedence of column classifications

Every column classification row (codes and column protection) carries a source: `ADMIN` or `OWNER` (a manual decision), `PROPOSAL` (an approved classification proposal) or `INGESTION` (dbt). A manual decision outranks a proposal, and a proposal outranks ingestion. dbt only fills columns that have no manual or proposal row:

- A column with any `ADMIN`, `OWNER` or `PROPOSAL` row (a classification code or a column protection override) is skipped as a whole: dbt neither adds, changes nor removes anything on it, not even its own earlier `INGESTION` rows.
- dbt removes only rows it wrote itself (`INGESTION`). A column override the manifest no longer declares is cleared only when dbt wrote it.
- Rows that existed before the provenance column was introduced are treated as `ADMIN`, with one exception: protection rows whose last writer was exactly `system:dbt-sync` are stamped `INGESTION`, so a sync keeps updating the rows it created. Every other pre-existing protection row is skipped by dbt until a steward removes it.
- dbt cannot lower a column that is stored as Secret; a column override can never be looser than the table class.
- Every skipped column adds a warning that names the table and the column (never a classification value), increments `skippedByPrecedenceCount` in the sync result, and is written to the sync audit entry as `skipped_by_precedence_count`. A dry run reports the same count.
- Table-level protection (`classification` on the model) follows the same precedence. A dbt table write is skipped and counted (warning that names the table only, `skippedByPrecedenceCount`, dry run included) when an `ADMIN`, `OWNER` or `PROPOSAL` table row exists, and dbt never leaves Secret. dbt writes the table class as `INGESTION` and keeps the stored mask category. While writing it clears only its own redundant column rows (`INGESTION`); a redundant column row of a higher-ranked source is kept, because it does not change the effective class. A rejected table write (for example an invalid stored mask) writes nothing, adds a warning with the error code only and does not stop the sync.

---

## 5. Streaming ingestion

The manifest is read as a stream (`DbtManifestStreamReader`, `JsonDocumentOptions.MaxDepth = 64`). The parser processes `model.*` and `seed.*` nodes from `nodes` and all tables declared under the top-level `sources`; other node kinds are skipped. Repeated ingestion runs do not create duplicate proposals for the same column.
