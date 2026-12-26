# dbt Integration Guide

This guide describes how Autheris ingests dbt metadata through the `dbt` runtime module ([`modules/Autheris.Modules.Dbt`](../../modules/Autheris.Modules.Dbt), configuration section `Gateway:Dbt`).

---

## 1. Overview

The module connects dbt projects to Autheris governance:

1. **Streaming manifest ingestion.** `manifest.json` models, seeds and sources (top-level `sources`), column types, tags and dependencies flow into the governance catalog and the lineage graph ([`ILineageGraphStore`](../../src/Autheris.Application/Lineage/ILineageGraphStore.cs)).
2. **Proposal workflow.** Detected PII and GDPR attributes do not become active unchecked. They create [`DbtMetadataProposal`](../../src/Autheris.Domain/Model/DbtMetadataModels.cs) entries (`PendingReview`). When a proposal is approved, masking rules are written to the table metadata and the policy epoch of the table is incremented.
3. **Contract check.** [`DbtContractComparer`](../../modules/Autheris.Modules.Dbt/DbtContractComparer.cs) compares a manifest against the active table schemas and reports breaking changes for models with `contract.enforced: true`. The result is the `contractValidation` field of `POST /api/v1/integrations/dbt/sync?dryRun=true`.
4. **Exposures.** [`DbtExposurePublisher`](../../modules/Autheris.Modules.Dbt/DbtExposurePublisher.cs) renders an `exposures.yaml` for dbt.

Runtime health of dbt-backed tables is recorded by `DbtHealthCircuitBreaker` and stored with the catalog settings of the table, so it holds on every replica and after a restart. The rows of a quarantined table (a failed model or test) are handed out on no channel, also not from finished statements, jobs and materializations: the read decision of a caller who may read the table is refused with the reason `TABLE_IN_QUARANTINE`. The table stays in the catalog, row writes stay allowed, and a data product over the table is not loaded again but keeps the rows it has. GraphQL answers with the error code `TABLE_IN_QUARANTINE` and names degraded tables in the `dbt_health` extension. Run results that contain the model as successful and no failed test of it (`dbt build`) end the quarantine, and so does `POST /api/v1/integrations/dbt/health/reset`; results of passing tests alone do not. A failure of a table that the catalog does not contain is listed in `unattributedFailures`.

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
| `/api/v1/integrations/dbt/governance` | `POST` | Governance ingestion endpoint with the same size limit. |
| `/api/v1/integrations/dbt/proposals` | `GET` | Lists pending proposals as one page: query `cursor` and `limit` (default 50, at most 200), response `{ "items": [...], "nextCursor": ..., "totalCount": n }` (`nextCursor` is `null` on the last page). |
| `/api/v1/integrations/dbt/proposals/{id}/decision` | `POST` | Decides a proposal. Body `{ "action": "APPROVE" \| "REJECT" }`; only a GatewayAdmin may decide. |
| `/api/v1/integrations/dbt/exposures` | `GET` | Generates `exposures.yaml`. |
| `/api/v1/integrations/dbt/run-results` | `POST` | Receives dbt run results. Tests are assigned to tables by the last imported manifest, whichever replica imported it. |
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

### Semantic manifest import

`POST /api/v1/integrations/dbt/semantic-manifest` takes a dbt `semantic_manifest.json` and replaces the semantic catalog of the deployment (`GovernanceAdmin`, `GatewayAdmin` or `DbtAdmin`). `DbtAdmin` is a gateway role: it counts only when the caller's realm lists it in `AllowedGatewayRoles`.

- **Base table.** Each model binds to the table its `node_relation.relation_name` names, quotes removed. A three-part name `<database>.<schema>.<table>` is tried as is and then with the database replaced through `Gateway:Dbt:DatabaseMappings` (the same mapping the dbt sync uses). A two-part name is looked up in the `default` domain; the model name is a candidate only when the model has no `relation_name`. There is no search by table name: a model whose relation matches no table the importer can see is not bound to a table that merely has the same name. It gets the diagnostic `BASE_TABLE_UNRESOLVED`, stays hidden and its product is left unchanged. A model resolved through the mapping stores the resolved catalog identifier as its relation, so metric queries bind the same table.
- **Response (200).** `success`, `dryRun`, `modelsCount`, `metricsCount`, `diagnostics` (per-model import findings such as `OWNER_MISSING`, `OWNER_NOT_AUTHORIZED`, `BASE_TABLE_UNRESOLVED`), `metricViewDiagnostics`, `baseTables` (`model`, `table` as `domain.schema.table` or `null`), `removedModels` (at most 1000 names) and `removedModelsCount`.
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
