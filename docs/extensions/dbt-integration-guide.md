# dbt Integration Guide

This guide describes how Autheris ingests dbt metadata through the `dbt` runtime module ([`modules/Autheris.Modules.Dbt`](../../modules/Autheris.Modules.Dbt), configuration section `Gateway:Dbt`).

---

## 1. Overview

The module connects dbt projects to Autheris governance:

1. **Streaming manifest ingestion.** `manifest.json` models, seeds and sources (top-level `sources`), column types, tags and dependencies flow into the governance catalog and the lineage graph ([`ILineageGraphStore`](../../src/Autheris.Application/Lineage/ILineageGraphStore.cs)).
2. **Proposal workflow.** Detected PII and GDPR attributes do not become active unchecked. They create [`DbtMetadataProposal`](../../src/Autheris.Domain/Model/DbtMetadataModels.cs) entries (`PendingReview`). When a proposal is approved, masking rules are written to the table metadata and the policy epoch of the table is incremented.
3. **Contract check.** [`DbtContractValidator`](../../modules/Autheris.Modules.Dbt/DbtContractValidator.cs) compares a manifest against the active table schemas and reports breaking changes for models with `contract.enforced: true`.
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
    participant Validator as DbtContractValidator
    actor Steward as Data steward

    CI->>GW: POST /modules/dbt/validate-contract (manifest.json)
    GW->>Validator: ValidateContractsStreamAsync
    Validator-->>GW: DbtContractValidationResult
    GW-->>CI: 200 OK or 422 (breaking changes)

    CI->>GW: POST /modules/dbt/sync (manifest.json)
    GW->>Ingest: IngestManifestStreamAsync
    Ingest-->>GW: sync result (models, pending proposals)

    Steward->>GW: GET /modules/dbt/proposals
    Steward->>GW: POST /modules/dbt/proposals/{id}/approve
    GW->>Ingest: approve, upsert masking rules, increment table epoch
```

---

## 3. REST endpoints

Enable the module under `Gateway:Modules:Enabled`. Without it every dbt route answers `404`, and `Gateway:Dbt` without the module fails startup. All endpoints under `/modules/dbt/` require authentication. The dbt Cloud webhook is a core route: the HMAC-SHA256 signature is verified in core before the module sees the payload, against `Gateway:Dbt:WebhookSecret` only (no environment fallback). Accepted headers are `X-Dbt-Signature`, `X-Hub-Signature-256` (optional `sha256=` prefix) and `Authorization` carrying the bare 64-character hex digest.

| Endpoint | Method | Description |
| :--- | :---: | :--- |
| `/modules/dbt/sync` | `POST` | Ingests a dbt `manifest.json`; supports `?dryRun=true` and the opt-ins `?updateDisplayNames=true` and `?deactivateOrphaned=true` (see below). Size limit `Gateway:Dbt:MaxManifestBytes` (default 100 MB). |
| `/modules/dbt/governance` | `POST` | Governance ingestion endpoint with the same size limit. |
| `/modules/dbt/validate-contract` | `POST` | Checks enforced model contracts against active table schemas; `422` when breaking changes exist. |
| `/modules/dbt/proposals` | `GET` | Lists pending proposals. |
| `/modules/dbt/proposals/{id}/approve` | `POST` | Approves a proposal. |
| `/modules/dbt/proposals/{id}/reject` | `POST` | Rejects a proposal. |
| `/modules/dbt/exposures` | `GET` | Generates `exposures.yaml`. |
| `/modules/dbt/run-results` | `POST` | Receives dbt run results. |
| `/modules/dbt/health`, `/modules/dbt/health/reset` | `GET`, `POST` | Reads and resets the dbt health state. |
| `/modules/dbt/semantic-manifest` | `POST` | Imports a dbt semantic manifest. |
| `/modules/dbt/metrics` | `GET` | Lists imported dbt metrics. |
| `/api/webhooks/dbt-cloud` | `POST` | Core route, anonymous but HMAC-signed (see above). Body limit 2 MB; `404` without the module. |

Further limits in `Gateway:Dbt`: `MaxRelationsPerManifest` (default 10000) and `MaxPendingDependsOn` (default 500000).

### Sync result: display names and orphaned entries

The sync (dry run included) reports how existing catalog entries drift from the manifest:

- **Display name.** A new entry gets the node name as display name. On update the display name follows the node name when the stored name was assigned by dbt: it equals the node name encoded in the entry's recorded `dbt_unique_id` (`source.<package>.<source>.<name>`, `model|seed|snapshot.<package>.<name>`), the node name of one of the node's `meta.autheris.previous_unique_ids`, or, for an entry without recorded id, its table name. Any other name was set by hand and is kept. Each change is listed in `renamed` (`table`, `previousDisplayName`, `newDisplayName`) with `renamedCount` and `renamedTruncated` (at most 500 items).
- **Orphaned entries.** Active entries the caller may see whose recorded `dbt_unique_id` belongs to a package of the artifact but is no node of it, and entries without recorded id whose `doc_source` names such a package, are listed in `orphaned` (`table`, `dbtUniqueId`) with `orphanedCount` and `orphanedTruncated` (at most 500 items). An entry whose identity is a node of the artifact is never orphaned. The sync leaves orphaned entries unchanged (still active, grants, tags and history kept); a later manifest can take them over again through `previous_unique_ids`.

Two opt-in query flags (default `false`, honored in dry run, which reports without writing) change this behavior. Each accepts exactly one `true` or `false` (case-insensitive); an empty, repeated or other value is rejected with `400 INVALID_QUERY` before the sync runs.

- **`updateDisplayNames=true`.** Every existing entry the sync updates gets the node name as display name, also when the stored name looks hand-set or is empty. A caller other than a canonical ClusterAdmin changes only entries without owner tenant or owned by its own tenant (the sync already limits the domain to the caller's tenant). Each change is listed in `renamed`.
- **`deactivateOrphaned=true`.** Every orphaned entry (all of them, not only the 500 listed) is reloaded, checked again (still active, still orphaned, in the caller's tenant scope) and deactivated: only `is_active` changes, through the regular catalog write, which bumps the catalog version and the table epochs so catalog, search and query caches drop the entry. A deactivated entry is no longer discoverable or queryable. Grants, consents, tags, classifications and history are kept, so reactivating the entry restores access. One `DBT_ORPHAN_DEACTIVATED` audit record (fail-closed) is written per entry before the write; if the audit write fails, nothing is deactivated. A later sync never reactivates an entry. The result lists the entries in `deactivated` (`table`, `dbtUniqueId`) with `deactivatedCount` and `deactivatedTruncated` (at most 500 items).

The sync audit record carries `renamed_count`, `orphaned_count`, `update_display_names`, `deactivate_orphaned` and `deactivated_count`.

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

## 5. Streaming ingestion

The manifest is read as a stream (`DbtManifestStreamReader`, `JsonDocumentOptions.MaxDepth = 64`). The parser processes `model.*` and `seed.*` nodes from `nodes` and all tables declared under the top-level `sources`; other node kinds are skipped. Repeated ingestion runs do not create duplicate proposals for the same column.
