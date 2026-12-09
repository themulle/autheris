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
| **Purview, Collibra, Alation, DataHub connectors** | DELETE | `Gateway:Catalog:Purview`, `Gateway:Catalog:Collibra`, `Gateway:Catalog:Alation`, `Gateway:Catalog:DataHub`, `Gateway:Catalog:WebhookSecret`, `Gateway:Catalog:SyncMode` | `Unknown configuration keys under 'Gateway'` | Push external metadata through the Catalog API (`/api/v1/catalog/*`) or use the OpenMetadata module. |
| **Backstage integration** | DELETE | `Gateway:Backstage` | `Unknown configuration keys under 'Gateway'` | Integrate portals directly against the Catalog Discovery and Consent REST/GraphQL APIs. |
| **ITSM integration (ServiceNow / Jira)** | DELETE | `Gateway:Itsm`, `Gateway:HitLStepUp:AutoCreateItsmTicket`, `Gateway:HitLStepUp:PreferredItsmSystem`, `Gateway:Itsm:warn_fallback_default_tenant_for_webhooks` | `Unknown configuration keys under 'Gateway'` | Use the generic Consent Workflow API and outbound workflow webhook (`Gateway:Workflows`). |
| **Break-glass and justification headers** | DELETE | `Gateway:Extensibility:EnableBreakGlass`, `Gateway:Extensibility:RequireJustificationForBreakGlass`, `Gateway:Extensibility:RequireRoleForBreakGlass`, `Gateway:Extensibility:BreakGlassAllowedRoles`, `Gateway:Extensibility:BreakGlassHeaderName`, `Gateway:Extensibility:JustificationHeaderName`, `Gateway:Extensibility:TicketValidationRegex`, `Gateway:Governance:IndividualGrants:BreakGlassMaxHours`, `Gateway:Governance:IndividualGrants:MaxBreakGlassDurationHours` | `Unknown configuration keys under 'Gateway'` | Request time-limited individual or group grants via the Consent API (`/api/v1/consents`) with external or four-eyes approval. |
| **Differential-privacy noise** | DELETE | `Analytics:Privacy:Noise`, `Gateway:Analytics:Privacy:Noise` | `Analytics:Privacy:Noise (removed (OD-11); small-group suppression applies)` | Governed aggregation with minimum group size (small-group suppression) and time buckets in core. |
| **CDN cache purge** | DELETE | `Gateway:Cdn`, `Gateway:Cdn:PurgeMode` | `Unknown configuration keys under 'Gateway'` | Manage HTTP cache invalidation in upstream reverse proxies or CDN control planes. |
| **SchemaRegistry** | DELETE | `Gateway:SchemaRegistry` | `Unknown configuration keys under 'Gateway'` | Manage schema contracts through the core Catalog API or the dbt module. |
| **Anonymous OpenSchema flag** | DELETE (replaced) | `Gateway:OpenSchema` | `Unknown configuration keys under 'Gateway'` | Replaced by Authorized Data Discovery for authenticated users and AI agents (`Gateway:Catalog:Discovery`). |
| **WORM archive S3/file export** | DELETE | `Gateway:Audit:Worm` (every key, any value) | `Gateway:Audit:Worm was removed; ...` | Core retains HMAC-chained audit logs and signed retention purge checkpoints; export long-term archives via SIEM or DB backup. |
| **Lakehouse (Delta / Apache Iceberg)** | MODULE | `Gateway:Lakehouse`, `Gateway:Lakehouse:MaxConcurrentFileScans` | `Unknown configuration keys under 'Gateway'` (when module is not loaded) | Enable `Lakehouse` in `Gateway:Modules:Enabled` or deploy the `autheris-full` image (`Autheris.Module.Lakehouse`). |
| **dbt and OpenMetadata** | MODULE | `Gateway:Dbt`, `Gateway:OpenMetadata` | `Unknown configuration keys under 'Gateway'` (when module is not loaded) | Enable `Dbt` / `OpenMetadata` in `Gateway:Modules:Enabled` or deploy the `autheris-full` image. |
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
- `Gateway:OpenMetadata:danger_bypass_webhook_signature_validation` (use `Gateway:Insecure:danger_bypass_webhook_signature_validation`)
- `Gateway:OpenMetadata:warn_ignore_webhook_timestamp_tolerance` (use `Gateway:Insecure:warn_ignore_webhook_timestamp_tolerance`)
- `Gateway:OpenMetadata:danger_allow_untrusted_certificates` (use `Gateway:Insecure:danger_allow_untrusted_certificates`)
- `Gateway:Itsm:danger_bypass_webhook_signature_validation` (use `Gateway:Insecure:danger_bypass_webhook_signature_validation`)
- `Gateway:Itsm:warn_ignore_webhook_timestamp_tolerance` (use `Gateway:Insecure:warn_ignore_webhook_timestamp_tolerance`)
- `Gateway:Itsm:warn_mock_external_systems_if_unreachable` (use `Gateway:Insecure:warn_mock_external_systems_if_unreachable`)
- `Gateway:Itsm:danger_allow_untrusted_certificates` (use `Gateway:Insecure:danger_allow_untrusted_certificates`)
- `Gateway:Mcp:warn_allow_unmasked_ai_access` (use `Gateway:Insecure:warn_allow_unmasked_ai_access`)
- `Gateway:Mcp:danger_bypass_mcp_auth` (use `Gateway:Insecure:danger_bypass_mcp_auth`)
- `Gateway:Lakehouse:warn_allow_unsigned_s3_requests` (use `Gateway:Insecure:warn_allow_unsigned_s3_requests`)
- `Gateway:Lakehouse:danger_bypass_lakehouse_auth` (use `Gateway:Insecure:danger_bypass_lakehouse_auth`)
- `Gateway:Dbt:danger_bypass_webhook_signature_validation` (use `Gateway:Insecure:danger_bypass_webhook_signature_validation`)
- `Gateway:WebSql:warn_allow_dml` and `Gateway:Insecure:warn_allow_websql_dml` (use `Gateway:WebSql:AllowDml`)
- `Gateway:WebSql:danger_bypass_sql_governance` (use `Gateway:Insecure:danger_bypass_websql_governance`)
- `Gateway:Profile` (use `Gateway:Dev:Preset`)
- `Gateway:Tenancy:Mode` and `Gateway:Authentication:ForwardAuth:DefaultTenantId` (use `Gateway:Tenancy:DefaultTenantId`)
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

The canonical `ClusterAdmin` lists what the step deactivated with `GET /api/v1/admin/authz/migration-report` (`deactivatedProfileAssignments`, `revokedRowFilterConsents`). Use the report to re-create the access as group grants.

### Removal of the role grantee (governance step `0029_drop_role_grantee`)

Step `0029_drop_role_grantee` removes role grantees from the data model. Before it changes anything it checks for an active (unrevoked) role grantee in consents, in virtual filter access profiles and in access profile assignments. If one exists the step aborts with the id of the first row (no names, no tenant data) and changes nothing: revoke the row, or recreate it as a group or user `Deny`, and start the upgrade again. Revoked role rows and their child rows are then deleted and `consents.role_id`, `consents.role_name` and the index `ix_consents_tenant_role` are dropped; a re-run is a no-op. All nodes must run the new build before the step applies. The report no longer lists revoked role consents (`revokedRoleConsents` was removed).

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

## 4a. Governance schema re-baseline (`governance_base_v2`)

The governance schema of PostgreSQL and SQL Server starts from a single base, migration `0001` named `governance_base_v2`. It contains the complete schema of the former v1.5.0 base with all former forward steps `0002` to `0060` folded in, so a new installation creates the final schema in one step. The SQL is embedded from `src/Autheris.Infrastructure/Persistence/Migrations/Base/governance-base.<engine>.sql` and applied under the existing cross-replica schema lock. The expected shape of the base is the embedded snapshot `governance-shape.<engine>.v0001.json`.

**Databases created by an earlier build are not upgraded.** A governance database whose history was written by the former base (`baseline_governance_schema`), or by any of the folded steps, fails closed:

- Startup, `Autheris.Api --migrate-governance` and `Autheris.Api --verify-governance` end with `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE` and a drift report.
- Nothing is executed: the migration lock is released; no DDL runs and no history row is written.
- `GovernanceDb:Migrations:AllowNewerSchema` does not help, and editing `autheris_schema_migrations` does not help either.

To move such an installation to this build, create a new, empty governance database with this build (`--migrate-governance` or the first start in `Mode=Apply`) and re-create the governance data through the Admin API or through seeding. The role grantee and access profile conversions described in section 4 are part of the base; there is nothing left to convert.

**Adding a schema change later.** The base files and both `v0001` shape snapshots are immutable. A new change is a forward-only step for both engines:

1. `Steps/postgresql/0002_<name>.sql` and `Steps/sqlserver/0002_<name>.sql`, each with a `0002_<name>.shape.json` shape delta (the next free number, no gaps).
2. One line `0002 <name> <checksum>` appended to `Golden/GovernanceSteps/checksums.postgresql.txt` and `checksums.sqlserver.txt`.
3. A step name must not reuse the `(version, name)` pair of a folded step.

The architecture tests (`GovernanceMigrationFreezeTests`) and the `governance-immutability` workflow reject a change to the base files, the shape snapshots or a released golden line.

## 5. Installing Signed Release Modules into the Core Image

The `autheris-full` image already ships all 5 signed modules (`lakehouse`, `dbt`, `openmetadata`, `events`, and `lineage`) under `/app/modules`. For the minimal `core` image, release tags also publish the signed module archive `Autheris-modules-<version>.tar.gz` alongside the container images (containing lightweight module bundles that reuse the host's native libraries such as `libduckdb` and `libonnxruntime`).

To run optional modules on top of the core image without switching to `autheris-full`:

1. Extract `Autheris-modules-<version>.tar.gz` into the module root directory configured by `Gateway:Modules:Path` (default `/app/modules`), preserving the per-module subdirectories, `module.manifest.json`, and signature files.
2. Enable the required module IDs explicitly in `Gateway:Modules:Enabled` (for example `["dbt", "openmetadata"]`); files on disk never activate a module unless listed in `Gateway:Modules:Enabled`.
3. In production (`ASPNETCORE_ENVIRONMENT=Production`), keep `Gateway:Modules:AllowUnsignedInDevelopment` set to `false` (default) and `Gateway:Modules:WorkspacePath` unset so only release-signed manifests are loaded.
