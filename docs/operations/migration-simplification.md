# Simplification Migration Guide

This guide documents configuration, transport, and module changes for deployments upgrading to the simplified Autheris architecture.

---

## 1. Removed and Modularized Capabilities

The table below lists every capability removed (`DELETE`) or extracted into an optional module (`MODULE`), the configuration keys that fail startup through `UnknownGatewayKeyGuard` or `LegacySwitchGuard`, and the replacement or module installation path.

| Item | Classification | Removed / Affected Configuration Keys | Startup Guard Message | Replacement / Module Install |
| :--- | :--- | :--- | :--- | :--- |
| **SQLite governance store** | DELETE | `Gateway:GovernanceDb:Provider = "Sqlite"`, `Gateway:GovernanceDb:ConnectionString = "Data Source=*.db"` | `SQLite is no longer supported as the governance store` | Use `PostgreSql` (default) or `SqlServer` for `Gateway:GovernanceDb:Provider`; export and re-import via the governance API. |
| **SQLite data source** | DELETE | `Gateway:DataSources:*` with `Provider = "Sqlite"` or an empty `Provider` | `UnsupportedDataSourceDialectException` | Removed per OD-2; migrate local or test data sources to PostgreSQL, SQL Server, Oracle, or Databricks, or use DuckDB OLAP (`Gateway:Olap`) for analytical files. |
| **ReBAC and OpenFGA** | DELETE | `Gateway:Rebac`, `Gateway:Rebac:OpenFgaApiUrl`, `Gateway:Rebac:OpenFgaStoreId` | `Unknown configuration keys under 'Gateway'` | Express access decisions as time-limited consent or access-profile grant records evaluated by `IAccessDecisionPoint`. |
| **Casbin policy engine** | DELETE | `Gateway:Casbin` and every child key (`Enabled`, `ModelPath`, `PolicyPath`, `WatchPolicyFile`, `EnforceInQueryPipeline`, `DecisionCache:*`), with any value | `Gateway:Casbin:<key> (removed by ADR-020; data access is granted only by grant records (consents), column rules and virtual filters)` | Casbin policies have no data-path replacement; re-express them as grant records (consents), deny consents, column rules or virtual filters (ADR-020). |
| **HTTP `Flight SQL` and `PG wire`** | DELETE | `Gateway:FlightSql` | `Unknown configuration keys under 'Gateway'` | Use Trino client protocol (`/v1/statement`), REST WebSQL (`/api/v1/sql`), or REST Arrow IPC export (`/api/v1/export/arrow`). |
| **FinOps cost accounting** | DELETE (replaced) | `Gateway:FinOps`, `Gateway:FinOps:ScopeMonthlyBudgets` | `Unknown configuration keys under 'Gateway'` | Replaced by core usage accounting per user and AD group (`Gateway:UsageAccounting`) with per-source cost models. |
| **Developer portal** | DELETE | `Gateway:DevPortal` | `Unknown configuration keys under 'Gateway'` | Use the OpenAPI specification endpoints and Authorized Data Discovery API (`/api/v1/catalog/datasets`, `/api/v1/catalog/search`). |
| **Snowflake SQL dialect generator** | DELETE | `Gateway:DataSources:*` with `Dialect = "Snowflake"` | `Unsupported SQL dialect: Snowflake` | Use supported governed data-source dialects: PostgreSQL, SQL Server, Oracle, or Databricks. |
| **Embedded Garnet server** | DELETE | `Gateway:Caching:Garnet:EnableEmbeddedServer`, `Gateway:Caching:Garnet:DisableConsole` | `Unknown configuration keys under 'Gateway'` | Connect to an external Redis/Garnet cluster (`Gateway:Caching:Redis`) or use the per-node in-memory cache. |
| **Traffic shadowing** | DELETE | `Gateway:Diagnostics:Shadowing`, `Gateway:Shadowing` | `Unknown configuration keys under 'Gateway'` | Use pre-flight query simulation and parity/load test suites outside production traffic paths. |
| **Purview, Collibra, Alation, DataHub connectors** | DELETE | `Gateway:Catalog:Purview`, `Gateway:Catalog:Collibra`, `Gateway:Catalog:Alation`, `Gateway:Catalog:DataHub`, `Gateway:Catalog:WebhookSecret`, `Gateway:Catalog:SyncMode` | `Unknown configuration keys under 'Gateway'` | Push external metadata through the Catalog API (`/api/v1/catalog/*`) or the dbt module. |
| **Backstage integration** | DELETE | `Gateway:Backstage` | `Unknown configuration keys under 'Gateway'` | Integrate portals directly against the Catalog Discovery and Consent REST/GraphQL APIs. |
| **ITSM integration (ServiceNow / Jira)** | DELETE | `Gateway:Itsm`, `Gateway:HitLStepUp:AutoCreateItsmTicket`, `Gateway:HitLStepUp:PreferredItsmSystem`, `Gateway:Itsm:warn_fallback_default_tenant_for_webhooks` | `Unknown configuration keys under 'Gateway'` | Use the generic Consent Workflow API and outbound workflow webhook (`Gateway:Workflows`). |
| **Break-glass and justification headers** | DELETE | `Gateway:Extensibility:EnableBreakGlass`, `Gateway:Extensibility:RequireJustificationForBreakGlass`, `Gateway:Extensibility:RequireRoleForBreakGlass`, `Gateway:Extensibility:BreakGlassAllowedRoles`, `Gateway:Extensibility:BreakGlassHeaderName`, `Gateway:Extensibility:JustificationHeaderName`, `Gateway:Extensibility:TicketValidationRegex`, `Gateway:Governance:IndividualGrants:BreakGlassMaxHours`, `Gateway:Governance:IndividualGrants:MaxBreakGlassDurationHours` | `Unknown configuration keys under 'Gateway'` | Request time-limited individual or group grants via the Consent API (`/api/v1/consents`) with external or four-eyes approval. |
| **Differential-privacy noise** | DELETE | `Analytics:Privacy:Noise`, `Gateway:Analytics:Privacy:Noise` | `Analytics:Privacy:Noise (removed (OD-11); small-group suppression applies)` | Governed aggregation with minimum group size (small-group suppression) and time buckets in core. |
| **CDN cache purge** | DELETE | `Gateway:Cdn`, `Gateway:Cdn:PurgeMode` | `Unknown configuration keys under 'Gateway'` | Manage HTTP cache invalidation in upstream reverse proxies or CDN control planes. |
| **SchemaRegistry** | DELETE | `Gateway:SchemaRegistry` | `Unknown configuration keys under 'Gateway'` | Manage schema contracts through the core Catalog API or the dbt module. |
| **Anonymous OpenSchema flag** | DELETE (replaced) | `Gateway:OpenSchema` | `Unknown configuration keys under 'Gateway'` | Replaced by Authorized Data Discovery for authenticated users and AI agents (`Gateway:Catalog:Discovery`). |
| **WORM archive S3/file export** | DELETE | `Gateway:Audit:Worm` (every key, any value) | `Gateway:Audit:Worm was removed; ...` | Core retains HMAC-chained audit logs and signed retention purge checkpoints; export long-term archives via SIEM or DB backup. |
| **Lakehouse (Delta / Apache Iceberg)** | MODULE | `Gateway:Lakehouse`, `Gateway:Lakehouse:MaxConcurrentFileScans` | `Unknown configuration keys under 'Gateway'` (when module is not loaded) | Enable `lakehouse` in `Gateway:Modules:Enabled` or deploy the `autheris-full` image (`Autheris.Module.Lakehouse`). |
| **dbt** | MODULE | `Gateway:Dbt` | `Unknown configuration keys under 'Gateway'` (when module is not loaded) | Enable `dbt` in `Gateway:Modules:Enabled` or deploy the `autheris-full` image. |
| **OpenMetadata catalog connector** | DELETE | `Gateway:OpenMetadata` (every key), `Gateway:Catalog:Enabled`, `Gateway:Catalog:Provider`, `Gateway:Catalog:SyncIntervalMinutes`, `Gateway:Catalog:ActivateNewTables`, `Gateway:Catalog:TagToMaskingRuleMap`, `Gateway:Catalog:GdprArticle9Tags`, `Gateway:Catalog:PiiTags` (any value) | `Gateway:OpenMetadata (removed with the OpenMetadata module and the data catalog synchronization; delete the section)` and the same message per removed `Gateway:Catalog` key | Removed together with the generic data catalog provider abstraction (`IDataCatalogClient`), the `syncOpenMetadata` and `syncDataCatalog` GraphQL mutations, the route `POST /api/v1/webhooks/openmetadata` and the `openmetadata` module. Push metadata through the Catalog API (`/api/v1/catalog/*`) or the dbt module; see [ADR-010](../adr/ADR-010-data-catalog-abstraction-and-sensitivity-classification.md). The persisted grant source `OPENMETADATA_SYNC` stays readable on existing rows. |
| **CDC event delivery and event webhooks** | MODULE `events` | `Gateway:Events:CdcWebhooks` (moved from `Gateway:CdcWebhooks`), `Gateway:Webhooks:Subscriptions` (configured webhooks); routes `/api/v1/cdc/...` (moved from `/modules/events/v1/cdc/...`) | `Configuration section ... requires module events` or the removed-key message naming `Gateway:Events:CdcWebhooks`; `Gateway:Webhooks:Subscriptions` without the module fails startup | Enable `events` in `Gateway:Modules:Enabled` or deploy the `autheris-full` image. The CDC stream, `Gateway:CdcStream`, `Gateway:CustomQueryPoller` and consent workflow webhooks remain in core. |
| **OpenLineage export** | MODULE `lineage` | `Gateway:Lineage` (`Gateway:Lineage:OpenLineageEndpoint`, `Gateway:Lineage:OpenLineageApiKey`; moved from `Gateway:Catalog:OpenLineageEndpoint`, `Gateway:Catalog:OpenLineageApiKey`, `Gateway:Catalog:OpenLineage`); route `/api/v1/lineage/openlineage/sync` (moved from `/modules/lineage/openlineage/sync`) | `Configuration section ... requires module lineage` or the removed-key message naming `Gateway:Lineage:*` | Enable `lineage` in `Gateway:Modules:Enabled` or deploy the `autheris-full` image (`Autheris.Modules.Lineage`). Lineage impact analysis, the internal lineage graph store, and the GDPR Art. 15 disclosure report remain in core. |

---

## 2. Removed Configuration Keys Enforced at Startup

`UnknownGatewayKeyGuard` rejects any unknown or removed key under `Gateway` at startup across all environments. In particular, the following removed key prefixes always fail startup:

- `Gateway:Itsm`
- `Gateway:Backstage`
- `Gateway:Garnet`
- `Gateway:Catalog:Purview`
- `Gateway:Catalog:Collibra`
- `Gateway:Catalog:Alation`
- `Gateway:Catalog:DataHub`
- `Gateway:Catalog:WebhookSecret`
- `Gateway:Extensibility:EnableBreakGlass`
- `Gateway:Extensibility:RequireJustificationForBreakGlass`
- `Gateway:Extensibility:RequireRoleForBreakGlass`
- `Gateway:Extensibility:BreakGlassAllowedRoles`
- `Gateway:Extensibility:BreakGlassHeaderName`
- `Gateway:Extensibility:JustificationHeaderName`
- `Gateway:Extensibility:TicketValidationRegex`
- `Gateway:Governance:IndividualGrants:BreakGlassMaxHours`
- `Gateway:Governance:IndividualGrants:MaxBreakGlassDurationHours`
- `Gateway:HitLStepUp:AutoCreateItsmTicket`
- `Gateway:HitLStepUp:PreferredItsmSystem`
- `Analytics:Privacy:Noise`
- `Gateway:Analytics:Privacy:Noise`

Additional unconsumed or legacy keys removed from options binding (`LegacySwitchGuard` and `Baselines/removed-options.txt`):

- `Gateway:Authentication:danger_allow_anonymous_access` (use `Gateway:Insecure:danger_allow_anonymous_access`)
- `Gateway:GovernanceDb:danger_bypass_consent_checks` (use `Gateway:Insecure:danger_bypass_consent_checks`)
- `Gateway:GovernanceDb:warn_auto_approve_access_requests` (use `Gateway:Insecure:warn_auto_approve_access_requests`)
- `Gateway:RateLimiting:warn_disable_rate_limiting` (use `Gateway:Insecure:warn_disable_rate_limiting`)
- `Gateway:GraphQL:warn_allow_all_cors_origins` (use `Gateway:Insecure:warn_allow_all_cors_origins`)
- `Gateway:GraphQL:warn_relaxed_query_limits` (use `Gateway:Insecure:warn_relaxed_query_limits`)
- `Gateway:GraphQL:warn_enable_introspection` (use `Gateway:Insecure:warn_enable_introspection`)
- `Gateway:DataMasking:danger_disable_column_masking` (use `Gateway:Insecure:danger_disable_column_masking`)
- `Gateway:OpenMetadata:danger_bypass_webhook_signature_validation`, `Gateway:OpenMetadata:warn_ignore_webhook_timestamp_tolerance`, `Gateway:OpenMetadata:danger_allow_untrusted_certificates` and `Gateway:Insecure:danger_bypass_openmetadata_webhook_signature` (removed without replacement together with the OpenMetadata module)
- `Gateway:Itsm:danger_bypass_webhook_signature_validation` (removed without replacement)
- `Gateway:Itsm:warn_ignore_webhook_timestamp_tolerance` (use `Gateway:Insecure:warn_ignore_webhook_timestamp_tolerance`)
- `Gateway:Itsm:warn_mock_external_systems_if_unreachable` (use `Gateway:Insecure:warn_mock_external_systems_if_unreachable`)
- `Gateway:Itsm:danger_allow_untrusted_certificates` (use `Gateway:Insecure:danger_allow_untrusted_certificates`)
- `Gateway:Mcp:warn_allow_unmasked_ai_access` (use `Gateway:Insecure:warn_allow_unmasked_ai_access`)
- `Gateway:Mcp:danger_bypass_mcp_auth` (use `Gateway:Insecure:danger_bypass_mcp_auth`)
- `Gateway:Lakehouse:warn_allow_unsigned_s3_requests` (use `Gateway:Insecure:warn_allow_unsigned_s3_requests`)
- `Gateway:Lakehouse:danger_bypass_lakehouse_auth` (use `Gateway:Insecure:danger_bypass_lakehouse_auth`)
- `Gateway:Dbt:danger_bypass_webhook_signature_validation` (use `Gateway:Insecure:danger_bypass_dbt_cloud_webhook_signature`)
- `Gateway:Insecure:danger_bypass_webhook_signature_validation` and `Gateway:Insecure:danger_allow_anonymous_webhooks` (use the per-webhook Development-only flag `Gateway:Insecure:danger_bypass_dbt_cloud_webhook_signature`)
- `Gateway:WebSql:warn_allow_dml` and `Gateway:Insecure:warn_allow_websql_dml` (use `Gateway:WebSql:AllowDml`)
- `Gateway:WebSql:danger_bypass_sql_governance` and `Gateway:Insecure:danger_bypass_websql_governance` (removed without replacement; every WebSQL statement is governed)
- `Gateway:Profile` (use `Gateway:Dev:Preset`)
- `Gateway:Tenancy:*` (including `Gateway:Tenancy:Mode` and `Gateway:Tenancy:DefaultTenantId`) and `Gateway:Authentication:ForwardAuth:DefaultTenantId` (no replacement: a deployment is one governance domain; the other former tenancy keys and their replacements are listed in [Upgrading to the single governance domain](../operations-runbook.md#13-upgrading-to-the-single-governance-domain))
- `Gateway:Itsm:warn_fallback_default_tenant_for_webhooks`, `Gateway:Insecure:warn_fallback_default_tenant_for_webhooks`, `Gateway:Caching:Redis:FailClosedOnRevocationLookupError`

---

## 3. Governance Store Migration (PostgreSQL and SQL Server)

SQLite is no longer supported as a governance or metadata store. The gateway fails startup immediately if `GovernanceDb:Provider` is set to `Sqlite` or if `GovernanceDb:ConnectionString` uses a SQLite file or in-memory connection string (`Data Source=*.db`, `Data Source=*.sqlite`, `:memory:`, `Mode=Memory`, or `Filename=`), with no environment exemption.

### Example Configuration (PostgreSQL)

```json
{
  "Gateway": {
    "GovernanceDb": {
      "Provider": "PostgreSql",
      "ConnectionString": "Host=postgres.internal;Port=5432;Database=autheris_governance;Username=autheris;SSL Mode=VerifyFull"
    }
  }
}
```

### Example Configuration (SQL Server)

```json
{
  "Gateway": {
    "GovernanceDb": {
      "Provider": "SqlServer",
      "ConnectionString": "Server=sqlserver.internal,1433;Database=autheris_governance;User Id=autheris;Encrypt=True;TrustServerCertificate=False"
    }
  }
}
```

### Deploy artifacts and demo data

- The benchmark compose stack (`deploy/podman-compose.yaml`) uses the `postgres` service as governance store (`Gateway__GovernanceDb__*`, database `governancedb`). The password comes only from the untracked `.env` (`GQL_PG_PASSWORD`); compose refuses to start without it. The gateway service waits for the healthy `postgres` service.
- The former `governance-seed` container (SQLite governance database and SQLite HR demo database) is removed. Demo governance data is created by the gateway itself with `Gateway__GovernanceDb__SeedDemoData=true` (`SEED_DEMO_DATA`, default `true` in the compose stack). The benchmark has no SQLite `hr` data source any more; the cross-database k6 query reads PostgreSQL (and SQL Server with the `relational` scenario).
- The compose postgres has no TLS, so the benchmark stack runs the gateway with `ASPNETCORE_ENVIRONMENT=Development`; outside Development the governance connection must use `SSL Mode=VerifyFull` (or `VerifyCA`). Do not reuse the compose stack on a shared host.
- Helm: `gateway.governanceDb.existingSecret` is required (the chart fails to render without it); there is no SQLite branch in `governance-migration-job.yaml`.
- `deploy/scripts/smoke-compose.sh` starts the stack with a random database password, polls `/health/ready` for up to 120 s and tears the stack down.
- There is no data migration tool from a SQLite governance file. Re-create governance data through the Admin API or seed PostgreSQL; the unsupported migration script `tools/migrations/upgrade_governance_v1_1_to_v1_2.sql` was removed.

---

## 4. Role Grantees and Declarative Consent Manifests (1.8.0)

Grants (consents) address users, service principals and groups only (ADR-020). A role never matches a grant; role-bound restrictions (role `Deny` consents, virtual filter profiles bound to a role) keep applying.

### What the upgrade does to existing role consents

Governance step `0011_role_grantee_and_profile_assignment_retirement` ran once on upgrade (PostgreSQL and SQL Server, forward-only); since the re-baseline (section 4a) databases of earlier builds are not upgraded and this describes what the step did in 1.8.0:

- Every role consent that is not yet revoked and whose effect is not `Deny` is revoked (`revoked_by_sid = 'system:migration-0011'`, `revoke_reason = 'ADR020_ROLE_GRANTEE_UNSUPPORTED'`). Users who had access only through such a role consent lose it after the upgrade.
- Role `Deny` consents are not touched and keep restricting access.
- Access profile assignments are deactivated: role assignments with `ADR020_ROLE_GRANTEE_UNSUPPORTED`, all other assignments with `OD32_PROFILE_ASSIGNMENT_REQUIRES_APPROVAL`.

A `GatewayAdmin` lists what the step deactivated with `GET /api/v1/admin/authz/migration-report` (`deactivatedProfileAssignments`, `revokedRowFilterConsents`). Use the report to re-create the access as group grants. The report also lists the stored row filter values that do not fit the type of their column (`rowFilterValuesThatDoNotFit`, see section 4.ak7 of the operations runbook).

### Removal of the role grantee (governance step `0029_drop_role_grantee`)

Step `0029_drop_role_grantee` removes role grantees from the data model. Before it changes anything it checks for an active (unrevoked) role grantee in consents, in virtual filter access profiles and in access profile assignments. If one exists the step aborts with the id of the first row (no names) and changes nothing: revoke the row, or recreate it as a group or user `Deny`, and start the upgrade again. Revoked role rows and their child rows are then deleted and `consents.role_id`, `consents.role_name` and the index on the role grantee are dropped; a re-run is a no-op. All nodes must run the new build before the step applies. The report no longer lists revoked role consents (`revokedRoleConsents` was removed).

### Access profile items (governance step `0031_access_profile_items`)

Step `0031_access_profile_items` moves the masking mode and the target tables of an access profile into the tables `access_profile_items` and `access_profile_classification_access` and drops `access_profiles.masking_mode` and `target_tables`. Run it only after every node runs the new build: older nodes still read and write the dropped columns. Before the migration every profile must have a masking mode of `Default`, `Unmasked` or `Strict` and a `target_tables` value that is a JSON array of non-blank strings of at most 512 characters. Otherwise the step aborts with the id of the first affected profile (never the entry text) and changes nothing; correct that profile and restart. PostgreSQL 16 or later is required.

### Consent manifests (`POST /api/v1/governance/consent-manifests/apply`)

- A policy with `granteeType: "Role"` for a table registered in the catalog is refused for every effect with `400 BAD_REQUEST` ("The manifest contains a policy that is not supported."); nothing of the manifest is applied. Replace the role with a group whose members should hold the access (`granteeType: "Group"`, `granteeRef` = group SID).
- A policy for a table that is not registered in the catalog is skipped before any check runs. Every other policy needs an absolute `validUntil` (groups and `Deny` policies included) that lies in the future and within `Gateway:Governance:Grants:DeclarativeMaxDuration` (or `MaxDuration` when unset). `validityDays` has no effect; a policy without `validUntil` is refused with `400 INDIVIDUAL_GRANT_REQUIRES_EXPIRY`.
- Individual `Allow` policies (`User`, `ServicePrincipal`) with a `Clear` column rule or on a sensitive table are refused with `400 INDIVIDUAL_GRANT_REQUIRES_FOUR_EYES`, because a manifest carries no approvals.

Details and an example manifest: [F-GOV-15, Apply Semantics](../features/f-gov-15-declarative-consents-scopes.md#apply-semantics).

### Removal of consent row filter key-set cache (`Gateway:RowFilters:KeySetCache`)

- `Gateway:RowFilters:KeySetCache` (and `Gateway:DataSources:Connections:*:KeySetCacheAllowed`) was removed as part of key-set consolidation onto row policies (`VirtualFilter.EvaluationMode = KeySet`, `KeySetMaxAge`, `KeySetMaxKeys`, and `Gateway:VirtualFilters:Federation:*`). Setting any key under `Gateway:RowFilters:KeySetCache` fails startup.
- `Gateway:SqlEndpoints:MaxQueryTimeoutSeconds` was removed (unconsumed; SQL endpoints execute via `GovernedSqlExecutionService` using `Gateway:WebSql:ExecutionTimeoutSeconds`).

## 4a. Governance schema re-baseline (`governance_base_v3`)

The governance schema of PostgreSQL and SQL Server starts from a single base, migration `0001` named `governance_base_v3`. It contains the former base `governance_base_v2` (itself the v1.5.0 base with the former steps `0002` to `0060` folded in) together with its forward steps `0002_classification_source_provenance` and `0003_access_profile_assignment_decisions`, plus the tables `consent_event_heads` (sequence head of the consent event feed) and `lineage_nodes` / `lineage_graph_state` (the persisted lineage graph). Compared with v2 the catalog natural keys are unique case-insensitively, catalog children and grants reference `TABLES` by foreign key (cascade for children, restrict for grants, requests, protections and write policies), `CONSENT_REQUESTS.table_id` is nullable for requests without a table, every SQL Server object is `dbo`-qualified, and the unused tables `ACCESS_PROFILE_WRITE_RULES`, `TABLE_PHYSICAL_INDEXES`, `TABLE_PHYSICAL_INDEX_COLUMNS` and `TABLE_ROW_FILTER_STRATEGIES` and the legacy `migration_purge_report` seed rows are gone. A new installation creates the final schema in one step. The SQL is embedded from `src/Autheris.Infrastructure/Persistence/Migrations/Base/governance-base-v3.<engine>.sql` and applied under the existing cross-replica schema lock, in one transaction. The script has one section per table group (catalog, documentation, grants and requests, consent event feed, grant ledger, access profiles and policies, classification and protection, products and procedures, identity, events, usage, trusted documents and provisioning, lineage, audit); each section is its own batch. The expected shape of the base is the embedded snapshot `governance-shape.<engine>.v0001.json`; it covers columns, primary keys, named indexes with their filter predicates, foreign keys and CHECK constraints. The forward step `0002_persisted_vocabulary` (both engines) pins every enum column to an UPPER_SNAKE vocabulary with a CHECK constraint `ck_<table>_<column>` (text and integer columns): it rewrites stored C# member names in place (`Allow` to `ALLOW`, `ServicePrincipal` to `SERVICE_PRINCIPAL`, the request kind `CONSENT` to `DATA`, the entries of `table_write_policies.allowed_operations_json`), sets the column defaults to the new spelling and then adds the constraints; a stored value it cannot map makes the CHECK fail, so the step rolls back and startup fails closed. On SQL Server it also renames five older CHECK constraints to the naming standard; the lower-case catalog vocabularies (`TABLES.object_kind`, `TABLE_COLUMNS.column_role`, `TABLE_RELATIONS.source`, `TRUSTED_DOCUMENT_APP_VERSIONS.status`) keep their spelling, and the hashed grant ledger keeps its member-name representation. The forward step `0003_decision_history_and_sync_grant_source` (both engines) gives the consents of the OpenMetadata sync their own grant source `OPENMETADATA_SYNC` instead of the shared marker request id (existing marker rows are moved and lose the request id; the `ck_consents_grant_source` and `ck_grant_records_grant_source` CHECKs admit the value, existing ledger rows are untouched), replaces the request-generation unique indexes `ux_consents_request_generation` and `ux_consents_request_item_generation` by `ux_consents_request_renewal` and `ux_consents_request_item_renewal` (filtered on the request id alone), drops the cascading foreign key from `access_profile_assignment_decisions` to `access_profiles` so the decision history survives the deletion of its profile, and makes that history append-only (SQL Server trigger `trg_access_profile_assignment_decisions_append_only`; PostgreSQL rules `access_profile_assignment_decisions_no_update`/`_no_delete` calling `autheris_decision_history_append_only()`, because a step cannot create a trigger). Open vocabularies (event types, free-text sources and reasons, the audit log) have no CHECK.

**Naming standard.** New tables, columns, indexes and constraints of the governance schema (base and steps, both engines) follow these rules; the architecture test `GovernanceNamingStandardTests` enforces them:

- Tables: lower snake_case, plural (`consent_events`), unquoted, `dbo.`-qualified on SQL Server. No `autheris_` prefix (it remains on the schema history table and the CDC tables).
- Columns: lower snake_case. The data source column is `data_source`; a tenant column (`tenant_id` or similar) is never added; new columns named `scope`, `domain`, `domain_name`, `source_name` or `target_domain` are rejected.
- Index and constraint names: `pk_` (primary key), `fk_` (foreign key), `ux_` (unique index or unique constraint), `ix_` (other index), `ck_` (CHECK), `df_` (SQL Server default), followed by lower snake_case, usually `<prefix>_<table>_<columns or purpose>`.

Names that predate the standard (upper-case tables such as `CONSENTS`, upper-case SQL Server constraint names, `idx_`/`uq_` prefixes, the data source concept spelled `source_name`, `domain` or `domain_name`) are listed in `tests/Autheris.Tests.Architecture/Baselines/governance-naming-legacy.txt`. They are not renamed: PostgreSQL folds unquoted names, so the change would be cosmetic there, and a rename touches every statement of the table. The list only shrinks; an entry is removed when its object is dropped or renamed by a step.

**Single governance domain (step `0004_remove_tenant_dimension`).** A deployment is one governance domain. The base `governance_base_v3` still carries a tenant column on most tables; step `0004` drops `tenant_id`, `owner_tenant_id`, `tenant_key`, `doc_tenant_id`, `tenant_scope`, `prior_tenant_id` and `event_tenant_id` from every governance table and rebuilds the keys, indexes and foreign keys without them. Afterwards every governance table is in one of three kinds, recorded in `GovernanceGlobalTables`:

- Domain tables: every former tenant-keyed table. Their rows belong to the one governance domain; no statement filters by a tenant. The former per-tenant singleton tables `access_policy_settings`, `consent_event_heads`, `doc_tenant_usage`, `governance_epochs`, `grant_record_heads`, `lineage_graph_state` and `semantic_manifests` have the constant key column `id = 1`. Table names that contain `tenant` (`doc_tenant_documents`, `doc_tenant_usage`) keep their names.
- `scope`-keyed: `data_classifications`, `classification_mask_rules`, `column_classifications`, `column_mask_overrides`. `scope` is `*` for the platform defaults seeded by the base or `local` for the definitions of the deployment; a read includes both, and a `local` row overrides the `*` row of the same key. Step `0004` converts every former tenant scope to `local` (a tenant definition wins over the global one of the same key).
- Parent-scoped: `CONSENT_COLUMN_RULES`, `CONSENT_ROW_FILTERS` (of `CONSENTS`), `APPROVAL_STEPS` (of `CONSENT_REQUESTS`) and `CONSENT_EVENT_DELIVERIES` (of `CONSENT_EVENTS`); their rows are reached through the parent row.

The step also creates `governance_domain` (one row, `id = 1`) holding `legacy_tenant_id`, the former tenant id (or `default`). It is used only to keep identities derived from it before the conversion stable (the semantic virtual table schema, webhook secrets encrypted before the upgrade). The step refuses to run with `GOVERNANCE_MULTI_TENANT_DATA` and executes nothing when the database holds governance data of more than one tenant, when a rebuilt key would collide, or when the audit or grant-record chain does not verify; see [Upgrading to the single governance domain](../operations-runbook.md#13-upgrading-to-the-single-governance-domain).

**Denormalised and parallel data.**

- `POLICY_EPOCHS` keeps a copy of the catalog natural key (`domain`, `schema_name`, `table_name` = `TABLES.source_name`, `schema_name`, `table_name`) next to `table_id`. The catalog writer fills it from the `TABLES` row in the same transaction; the epoch reads join on it. `--verify-governance` reports a copy that differs from its `TABLES` row (case-insensitively) as `GOVERNANCE_DATA_INTEGRITY`.
- `TABLES.min_group_size` / `non_personal` come from ingestion; `TABLE_CATALOG_SETTINGS.min_group_size` / `non_personal` are the optional admin override and win when set.
- Two classification axes stay separate. `data_classifications` with `column_classifications` (keyed by `table_column_id`, cascade with the column) say what a column contains (`PUBLIC`, `CONFIDENTIAL`, `FINANCIAL`, `PII`, `PII_SPECIAL`, `CREDENTIALS`) and drive masking and approval. `object_protection.protection_class` and `governance_domains.default_class` (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`) are the access tier of a table (`column_name = ''`) or column, keyed by `(table_id, column_name)`; a protection row can exist for a table without columns, so it is not keyed by `table_column_id`.

The columns that hold personal data are listed in the [governance store PII register](../reference/governance-pii-register.md).

**Databases created by an earlier build are not upgraded.** A governance database whose history was written by a former base (`baseline_governance_schema` or `governance_base_v2`), or by any of their steps, fails closed:

- Startup, `Autheris.Api --migrate-governance` and `Autheris.Api --verify-governance` end with `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE` and a drift report.
- Nothing is executed: the migration lock is released; no DDL runs and no history row is written.
- `GovernanceDb:Migrations:AllowNewerSchema` does not help, and editing `autheris_schema_migrations` does not help either.

To move such an installation to this build, create a new, empty governance database with this build (`--migrate-governance` or the first start in `Mode=Apply`) and re-create the governance data through the Admin API or through seeding. There is nothing left to convert.

**Adding a schema change later.** Once released, the base files and both `v0001` shape snapshots are immutable. A new change is a forward-only step for both engines:

1. `Steps/postgresql/0002_<name>.sql` and `Steps/sqlserver/0002_<name>.sql`, each with a `0002_<name>.shape.json` shape delta (the next free number, no gaps). Delta operations: `addTable`, `dropTable`, `addColumn`, `dropColumn`, `alterColumn`, `setPrimaryKey`, `addIndex` (optional `filter`), `dropIndex`, `addForeignKey`, `dropForeignKey`, `addCheck`, `dropCheck`.
2. One line `0002 <name> <checksum>` appended to `Golden/GovernanceSteps/checksums.postgresql.txt` and `checksums.sqlserver.txt`.
3. A step name must not reuse the `(version, name)` pair of a retired step (`0002` to `0060` of v1, `0002` and `0003` of v2).

Every step is linted when it is loaded (`StepSqlLint`); a violation fails startup. A step runs in one transaction, with two reviewed exceptions:

- **Online index step.** The header `-- online-index: <index name>` marks a step that builds one index without a transaction, so writers are not blocked for the build. The step contains exactly one statement, `CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS <index name> ...` on PostgreSQL (the only place where `CONCURRENTLY` is accepted) and `CREATE [UNIQUE] [NONCLUSTERED] INDEX <index name> ...` with a `-- guard:` on SQL Server (add `WITH (ONLINE = ON)` where the edition supports it). A failed concurrent build leaves an invalid PostgreSQL index; the shape check treats it as missing, so the run fails with `GOVERNANCE_SCHEMA_DRIFT` until the invalid index is dropped and the step runs again.
- **Audit objects (`-- phase3: <condition id>` marker required).** Index DDL on `AUDIT_LOG_ENTRIES` (`CREATE INDEX`, also as an online index step, and `DROP INDEX`) and the definition of the audit routines: on PostgreSQL `CREATE OR REPLACE FUNCTION autheris_audit_*` with a dollar-quoted body, on SQL Server `CREATE OR ALTER PROCEDURE autheris_audit_*` or `CREATE OR ALTER TRIGGER trg_audit* ON dbo.AUDIT_LOG_ENTRIES`, alone in its batch. The routine body is still checked against the forbidden list (dynamic SQL, transaction control, `GRANT`/`REVOKE`, `TRUNCATE`, role DDL); `WITH EXECUTE AS OWNER` and `EXEC sp_set_session_context` are accepted in SQL Server routines. Every other statement on the audit table stays limited to an additive `ADD COLUMN` and dropping a default.

The architecture tests (`GovernanceMigrationFreezeTests`) and the `governance-immutability` workflow reject a change to a released base file, shape snapshot or golden line. The re-baseline to v3 was a one-time epoch of the immutability script: it applied while the change added `Golden/GovernanceBaseline/base-v3.sha256` and permitted deleting the v2 base files, the v2 steps and the base-v2 golden.

**Regenerating the base artefacts** (before the base is released only):

- Shape snapshots: run the integration test `GovernanceShapeSnapshotGenerator` with `AUTHERIS_GENERATE_GOVERNANCE_SNAPSHOTS=<directory>` (needs a container runtime); it applies the base SQL to fresh databases and writes `governance-shape.<engine>.v0001.json` from the catalog reader. Copy both files to `src/Autheris.Infrastructure/Persistence/Migrations/Shape/`.
- Goldens: run `GovernanceMigrationFreezeTests.BaseV3_SourcesAndSnapshotsAreByteIdentical` with `AUTHERIS_UPDATE_GOVERNANCE_GOLDENS=1`; it rewrites `base-v3.sha256` and both step checksum goldens from the sources. Run the freeze tests again without the variable afterwards.

## 5. Installing Signed Release Modules into the Core Image

The `autheris-full` image already ships all 4 signed modules (`lakehouse`, `dbt`, `events`, and `lineage`) under `/app/modules`. For the minimal `core` image, release tags also publish the signed module archive `Autheris-modules-<version>.tar.gz` alongside the container images (containing lightweight module bundles that reuse the host's native libraries such as `libduckdb` and `libonnxruntime`).

Both carry the same build: each release tag builds and signs the modules once (`release.yml`, job `module-package`), and the `autheris-full` image build downloads that archive, verifies its checksum, every module signature against the release public key embedded in the host, and the signed version against the tag, and ships the modules unchanged. The modules under `/app/modules` in `autheris-full` are therefore byte-identical to the archive on the release page.

To run optional modules on top of the core image without switching to `autheris-full`:

1. Extract `Autheris-modules-<version>.tar.gz` into the module root directory configured by `Gateway:Modules:Path` (default `/app/modules`), preserving the per-module subdirectories, `module.manifest.json`, and signature files.
2. Enable the required module IDs explicitly in `Gateway:Modules:Enabled` (for example `["dbt", "lineage"]`); files on disk never activate a module unless listed in `Gateway:Modules:Enabled`.
3. In production (`ASPNETCORE_ENVIRONMENT=Production`), keep `Gateway:Modules:AllowUnsignedInDevelopment` set to `false` (default) and `Gateway:Modules:WorkspacePath` unset so only release-signed manifests are loaded.
