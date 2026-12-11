# Autheris: Endpoint Inventory and Testing Guide

Last Updated: October 2026. All routes are registered via `GatewayApplicationBuilderExtensions.MapGatewayEndpoints`.  
Default Security: FallbackPolicy `RequireAuthenticatedUser`; role and tenant authorization checks are enforced inside endpoint handlers or via `[Authorize]`.  
CSRF Protection: Mandatory for GraphQL; required for REST when browser indicators (`Cookie`, `Origin`, `Referer`) are detected -> requires header `GraphQL-Preflight: 1`, `X-Requested-With`, or `X-CSRF-Token`.

---

## 1. Mapped Endpoint Inventory

| Group | Paths | Auth Requirements | Activation Switch | Primary Test Coverage |
|---|---|---|---|---|
| **GraphQL** | `/graphql`, `/graphql/{domain}` (GET/POST/WebSocket) | Authenticated + CSRF | Always active; Nitro IDE in Dev only | `WalkingSkeleton` |
| **Metrics & Health** | `/metrics`, `/health/live`, `/health/ready` | Metrics: Auth; Health: Anonymous | Always active | `WalkingSkeleton` |
| **GraphQL Schema Status** | `GET /api/v1/catalog/graphql-schema-status` (200 `Current`, 503 `Updating` with `Retry-After: 1`) | Authenticated | Always active | `CatalogGraphQlChangeSignalTests` |
| **Authentication & Session** | `/api/v1/auth/login` (GET/POST), `POST /api/v1/auth/logout`, `GET /api/v1/me/session` | Basic / ForwardAuth / Session | Always active | `WalkingSkeleton`, `BasicAuthOptimizationTests` |
| **Developer Helpers** | `/api/v1/dev/info`, `/personas`, `/login/{persona}` | Anonymous | `Development` environment only | `InsecureGettingStarted` |
| **System & Monitoring** | `/api/v1/governance/system/{metrics,health,resource-groups}` | Role-gated | `SystemMetrics.Enabled` | Unit tests |
| **Governed WebSQL** | `POST /api/v1/sql`, `GET`/`DELETE /api/v1/sql/statements/{id}`, `POST /api/v1/sql/materializations` | Authenticated (DML requires explicit approved `WriteRules`) | `WebSql.Enabled` | `GovernedWebSql` |
| **Declarative SQL Endpoints** | `/api/v1/queries/`, `/openapi.json`, `/{name}` (GET/POST) | Authenticated | `SqlEndpoints.Enabled` + `WebSql.Enabled` | Unit tests |
| **Stored Procedures** | `/api/v1/procedures/*` | Authenticated | `SqlEndpoints.Procedures.Enabled` (SQL Server) | Unit tests (`ProcedureYamlGeneratorTests`) |
| **Data Product & HTTP API Git Sync** | `POST /api/v1/products/sync/apply` (`?dryRun=true` plans; the apply requires the `planHash` of the plan response; contract in [F-API-04 §3.5](features/f-api-04-openapi-ingestion.md#35-git-sync-plan-and-apply-contract-apiv1productssyncapply)), `POST /api/v1/products/sync/webhook/{tenant}` | `DataProductSync` (Webhook: HMAC-signed anonymous) | Always active | Unit tests (`ProductSyncTests`, `HttpApiSyncTests`) |
| **OData v4 & OpenAPI 3.1** | `/odata/v4`, `$metadata`, `$openapi`, `/{domain}/{schema}/{table}`, `/ui/swagger` | Authenticated (or Development) | Always active | `ODataIntegration`, `OpenApiDocsEndToEnd` |
| **Virtual Filters & Access Profiles** | `/api/v1/governance/virtual-filters[/{name}]`, `/filter-profiles/{name}`, `/virtual-filters/sync/apply` (`?dryRun=true` plans), `/virtual-filters/sync/webhook`, `/config-sync/status`, `/effective-filters` | `FilterAdmin`, `GovernanceAdmin`, `SecurityAuditor` | Always active | `CrossChannelVirtualFilterParity`, `VirtualFilterAdministration` |
| **Consents & Bulk Grants** | `POST /api/v1/consents/bulk`, GraphQL mutations | `DataOwner`, `GovernanceAdmin` | Always active | `ConsentIntegrationTests`, `AccessProfileTests` |
| **Governance Paged Listings** | `GET /api/v1/governance/audit` (`cursor`, `limit`, `targetTable`, `actor`, `updatedAfter`, `view`, `scope`) | `GovernanceAdmin`, `TenantAdmin`, `SecurityAuditor`; owner-group members of a domain or data product for the objects they own; `scope=platform` only canonical `ClusterAdmin` | Always active | `PagingTests`, `AuditCursorQueryTests` |
| **Grant List** | `GET /api/v1/grants` (`objectId`, `domainId`, `granteeRef.type`, `granteeRef.id`, `grantKind`, `state`, `mine`, `clamped`, `cursor`, `limit`). The one grant listing: a person sees their own grants and those of their groups; the owner of the filtered table or domain, an auditor or an administrator see more, and the response fields depend on that view. An unknown, foreign-tenant or hidden `objectId` or `domainId` returns one 404. | `ConsentRead`; the view is resolved from the verified identity, never from a parameter | Always active | `GrantListEndpointTests`, `GrantListService*Tests`, `GrantProjectionTests`, `GrantListIntegrationTests` |
| **Governed REST Data API** | `GET /api/v1/data/{domain}/{schema}/{table}`, `GET /api/v1/data/{datasetId}`, `/api/v1/data/governance/system.{consents,audit,costs}` | Authenticated + Policy Evaluation | Always active | `GovernedDataQueryServiceTests`, `WalkingSkeleton` |
| **Governed REST Row Writes** | `POST /api/v1/data/{domain}/{schema}/{table}`, `PATCH`/`DELETE /api/v1/data/{domain}/{schema}/{table}/{key}` | Authenticated + table write policy + write grants (bounded row write service) | `WebSql:AllowDml` | `TableWritePolicyAndBoundedWriteTests` |
| **Catalog & Discovery API** | `GET /api/v1/catalog/datasets` (consent-based), `GET /api/v1/catalog/datasets/{datasetId}` (opt-in `?include=examples,lineage`: golden queries filtered like MCP `describe_dataset`, lineage node with the visible direct upstream and downstream datasets like MCP `get_data_lineage`), `GET /api/v1/catalog/search`, `GET /api/v1/catalog/datasources` (`GovernanceAdmin`/`ClusterAdmin` only), `POST /api/v1/catalog/datasources`, `POST /api/v1/catalog/datasources/{id}/test`, `GET`/`PATCH /api/v1/catalog/datasets/{datasetId}/catalog-settings` (tags, visibility, state, keys, required filters, table protection), `PUT /api/v1/catalog/datasets/{datasetId}/definition`, `GET /api/v1/governance/principals` | `GovernanceAdmin`, `SchemaPublisher`, `ClusterAdmin` | Always active | `CatalogDiscoveryServiceTests`, `SwaggerIngestionTests` |
| **RFC 6238 TOTP 2FA** | `POST /api/v1/me/2fa/enroll`, `POST /api/v1/me/2fa/verify-enrollment` | Authenticated | Always active | `TotpVerificationServiceTests` |
| **Model Context Protocol (MCP)** | `/mcp` (Streamable HTTP / Stateless SSE), `/.well-known/oauth-protected-resource/mcp` | Authenticated (OAuth/Entra ID) | `Mcp.Enabled` | `McpIntegration`, `McpDatasetTools` |
| **MCP Hybrid Tools & Resources** | Tools (`query_sql`, `query_dataset`, `search_catalog`, `describe_dataset`, `describe_my_access`, `list_datasources`, `get_data_lineage`, `describe_api`, `invoke_api`, `submit_query_job`, `get_query_job`, `cancel_query_job`, `get_changes`), Resources (`autheris://*`), Prompts (`explore_dataset`, `audit_access_compliance`) | Authenticated (PDP Governed) | `Mcp.Enabled` | `HybridMcpToolTests`, `McpResourceTests` |
| **MCP Admin Tools (Two-Phase HitL)** | `admin_plan_access`, `admin_apply_access`, `admin_register_datasource`, `admin_set_dataset_catalog`, `admin_resolve_principal` | `ClusterAdmin`, `GovernanceAdmin` + TOTP 2FA Step-Up | `Mcp.Enabled` | `AdminMcpToolsTests`, `AccessPlanningServiceTests` |
| **dbt Ingestion & Workflows** | `/api/v1/integrations/dbt/*` (`sync?mode=replace`, `sync?dryRun=true` with `contractValidation`, `exposures`, `proposals`, `proposals/{id}/decision`, `run-results`, `health`, `health/reset`, `semantic-manifest`, `governance`; module `dbt`) and `POST /api/v1/webhooks/dbt-cloud` (HMAC-signed, core route) | `DbtAdmin`, `GovernanceAdmin`, `ClusterAdmin` | Active when module `dbt` is enabled (`Gateway:Modules:Enabled`); without it all dbt routes and the webhook answer 404 | `DbtIntegration`, `DbtTests` |
| **OpenMetadata Webhook & Sync** | `POST /api/v1/webhooks/openmetadata` (HMAC-signed anonymous core route); GraphQL `syncOpenMetadata` & `syncDataCatalog` mutations | Webhook: HMAC (`X-OpenMetadata-Signature` / `X-OM-Signature`); Sync: `ClusterAdmin` / `GovernanceAdmin` | Active when module `openmetadata` is enabled (`Gateway:Modules:Enabled`); without it the webhook answers 404 and sync returns `UNAVAILABLE` | `OpenMetadataModuleSecurityTests`, `OpenMetadataModuleAbsentTests`, `OpenMetadataWebhookEndpointTests` |
| **Governance & Compliance** | `POST /api/v1/governance/catalog/ingest-openapi`, `/api/v1/governance/sunsetting/{rules,evaluate}`, `GET /api/v1/governance/gdpr/export-pdf`, `GET /api/v1/governance/eu-ai-act/article-10-certificate` | Role-gated (`PrivacyAdmin`, `Auditor`) | Always active | `GovernanceAdvancedMoats` |
| **OpenLineage Export** | `/api/v1/lineage/openlineage/sync` | `GovernanceAdmin` | Active with the lineage module | `LineageModuleTests`, `LineageModuleAbsentTests` |
| **CDC Streaming** | `/api/v1/cdc/{events,subscriptions}` | Role-gated | Active with the events module | `RealtimeStreamingSubscription` |
| **Human-in-the-Loop (HITL)** | `POST /api/v1/governance/hitl/tickets/{ticketId}/decision`; pending tickets in `GET /api/v1/me/inbox` | Approver roles | `HitLStepUp.Enabled` | Unit tests |
| **Token Revocation** | `POST /api/v1/admin/tokens/revoke` | `GovernanceAdmin` | Always active | Unit tests |
| **Trusted GraphQL Documents (app-scoped)** | `PUT/DELETE /api/v1/admin/trusted-documents/{appId}/{version}`, `GET /api/v1/admin/trusted-documents/`, `GET /api/v1/admin/trusted-documents/{appId}` | `ClusterAdmin` + scope `trusted-documents:write` (GET: `read` or `write`) | `GraphQL.AppScopedTrustedDocuments.Enabled` | `TrustedDocumentAdminEndpointsTests`, `TrustedDocumentsOnlyMiddlewareAppScopeTests` |
| **Usage Accounting & Tariffs** | `GET /api/v1/me/usage`, `GET /api/v1/usage/{users,groups,tenant,tables/{datasetId},sources,applications,grants/{grantId},tariffs,tariffs/{dataSource}/versions}`, `POST /api/v1/usage/tariffs/{dataSource}/versions`, `DELETE /api/v1/usage/users/{userSid}` | `/api/v1/me/usage`: Authenticated; `tables/{datasetId}`: UsageAdmin or DataOwner; `grants/{grantId}`: UsageAdmin or grantee; admin/erasure/tariffs: `TenantAdmin`, `ClusterAdmin` | `UsageAccounting.Enabled` | `UsageReportAuthorizationTests`, `UsageReportEndpointsTests`, `UsageTariffSecurityTests` |
| **DuckDB In-Memory OLAP** | `POST /api/v1/olap/query` | Authenticated | `DuckDbOlap.Enabled` | Unit tests |
| **Apache Iceberg Lakehouse** | `/modules/lakehouse/iceberg/v1/{prefix}/namespaces/...` | Authenticated | `Lakehouse:Enabled` | `LakehouseIntegration` |
| **Envoy ext_authz** | `/api/v1/envoy/check/{**originalPath}` (all methods), `GET /api/v1/envoy/export/{envoyfilter,wasmplugin}.yaml` | Authenticated | Always active | Unit tests |

Total: **135+ mapped endpoints** across REST, GraphQL, OData, MCP, Arrow IPC, and WebSockets.

### 1.1 Write safety on governance writes

- **Optimistic concurrency (`If-Match`).** The read of a resource answers its entity tag in `ETag`; a write sends it back in `If-Match`. The precondition is **required** on the governance writes listed below: a request without `If-Match` (and without `If-None-Match: *`) answers `428 PRECONDITION_REQUIRED`. A stale tag, a malformed header, `If-Match: *` on a resource that does not exist, `If-None-Match: *` on a resource that exists, any other `If-None-Match` value, or both headers at once answer `412` with the one code `PRECONDITION_FAILED` and the fixed detail "The resource was changed in the meantime." (no version, hash or content). `If-None-Match: *` is the create precondition: it writes only when the resource does not exist yet. The tag is compared on the row the write is based on and the store writes only while that row is unchanged (a version compare-and-set or a locked compare in the write transaction), so a writer that changes the resource between the caller's read and the write makes the write answer `412` and change nothing. The precondition is judged after the authorization, so a caller without write rights gets `403`/`404`, never `412` or `428`; a resource of another tenant answers like an unknown one. A successful write answers the new `ETag`. Routes with a required precondition: virtual filters and access profiles (`PUT /api/v1/governance/virtual-filters/{name}`, `/filter-profiles/{name}`; tag `definition_hash`), caller attributes and service sets (`PUT /api/v1/governance/caller-attributes/{name}`, `/service-sets`; tag `hash`), data products (`PUT /api/v1/products/{productId}`, `/owner-group`, `/settings`; tag `"<version>"`; a `PUT` of a product that does not exist may also be sent without a precondition), classifications and mask rules (`PUT /api/v1/governance/classifications/{code}[/mask-rule]`; tag `"<version>"`, the mask rule tag is `maskRule.version` of the classification read), consent workflow routes and external systems (`PUT /api/v1/admin/consent/routes/{scopeKind}/{scopeRef}`, `/external-systems/{id}`; content-hash tag), deputy relations (`PUT /api/v1/governance/deputies/sources/{source}/relations/{externalId}`; `etag` of each listed relation), tariff versions (`POST /api/v1/usage/tariffs/{dataSource}/versions`; the version list of `GET .../versions` is tagged with its latest version number, `If-None-Match: *` adds the first version), the governance domain owner group (`PUT /api/v1/governance/domains/{id}/owner-group`; tag `"<version>"`) and dataset catalog settings (`PATCH /api/v1/catalog/datasets/{datasetId}/catalog-settings`; the MCP tool `admin_set_dataset_catalog` requires `ifMatch` the same way and answers `PRECONDITION_REQUIRED` without it). Also required: the access policy `PUT` and governance domain `PUT`/`DELETE` (version tags), documents and consent requests (`"r<version>"`).
- **Dry run (`?dryRun=true`).** Every governance `PUT` above, the virtual filter, access profile, caller attribute and service set `PUT`s, the access policy `PUT`, the domain `PUT`s (`/{id}`, `/owner-group`, `/tables`) and the deputy reconciliation accept `?dryRun=true`: the same parsing, authorization, `If-Match` and validation as the write, the same response document, and no write, no change audit entry, no event and no cache invalidation (the access audit record carries `dry_run=true`). Only `true` or `false` (case-insensitive, one value) is accepted; anything else answers `400` and applies nothing.
- **Idempotency (`Idempotency-Key`).** Optional on the approval decision routes (access profile assignments, consent manifest proposals, classification proposals, HitL tickets, governance plan `confirm` and `apply`, and the dbt module's `POST /api/v1/integrations/dbt/proposals/{id}/decision`, which opts in through the module SDK convention `WithModuleIdempotencyKey()`), product and virtual filter `sync/apply`, `POST /api/v1/consents/bulk`, governance plans and domains `POST`. A replay is bound to method, path, tenant and caller and returns the stored `2xx` response with `Idempotent-Replayed: true`; the same key with a different request answers `422 IDEMPOTENCY_KEY_REUSED`, a duplicate still in progress `409`. Consent request decisions keep their required key. Keys live in the configured idempotency store (Redis when enabled, shared by all replicas; otherwise in process memory); the governance database keeps no key table. Retries stay safe without the cache: governance `PUT`s are conditional (a repeated write after success answers `412`), approval decisions are first-wins conditional updates, and an external reference names at most one consent request per tenant and external system (unique in the database).

### 1.2 Tenant selection

- **One selector.** Every route acts on the request tenant, resolved from the caller's identity. Only a canonical `ClusterAdmin` selects another tenant, with the `X-Tenant-ID` header (the own tenant in the header is a no-op).
- **Administration routes need the header from a ClusterAdmin.** A route that requires an administration policy (`GovernanceAdmin`, `ItAdmin`, `AdminOnly`, `UsageAdmin`, `AuditRead`, `ClusterAdmin`, the virtual filter, caller attribute, access profile, deputy, sunsetting and compliance policies) answers a canonical `ClusterAdmin` without `X-Tenant-ID` with `400 INVALID_TENANT_ID`, so a forgotten header never writes into the ClusterAdmin's home tenant. Routes that act on no tenant or name their target themselves are exempt: trusted documents, the tenant registry, the documentation index sync and tenant purge, the authorization migration report, sunsetting rules, data sources, token revocation, the filter `config-sync/status` (every tenant, or the tenant a ClusterAdmin selects), and the module routes that declare `WithModuleClusterWideScope(reason)`: the Events CDC stream administration and CDC event ingest (a ClusterAdmin names the tenant in every event) and the dbt exposures, proposals and health. Routes with a global and a tenant form require the header only for the tenant form and refuse it for the global form (`400 BAD_REQUEST`): tariffs and classifications, mask rules and column classification and mask overrides (`scope=global`), and the audit log (`scope=platform`). Routes that decide administrative authority in the handler and act on the request tenant follow the same rule through `WithSingleTenantScope(reason)` (module routes: `WithModuleSingleTenantScope(reason)`): the GDPR PDF export, classification proposals, governance domain writes and import-sample purge, HITL ticket decisions, usage table and grant reports, product `sync/apply` and the dbt imports. Tenant administrators are unaffected. `TenantSelectionCoverageTests` pins the declarations and fails for a route that checks an administrator role in endpoint code without one.
- **Retired selectors are rejected.** `?tenant=` and `?tenantId=` (any spelling) answer `400 INVALID_QUERY` on every route, except where query keys are caller-defined argument names (procedure and saved-query execution, the Envoy check). A top-level `tenantId` member in the JSON body of an administration route (bodies up to 64 KiB) answers `400 INVALID_QUERY`. The rejected value is never echoed.

---

## 2. Automated Testing Strategy

Autheris maintains a comprehensive test suite of **5,600+ automated tests** verifying every layer of the architecture:

### 2.1 Test Suites Overview

| Project | Type | Count | Focus |
|---|---|---|---|
| [`Autheris.Tests.Unit`](../tests/Autheris.Tests.Unit) | Unit & Property-Based | **3,820** | Policy evaluation, column masking, ReBAC, AST transforms, audit hashing, access profiles, 2FA, REST Data API, MCP Tools & HitL, and cryptographic fail-closed validation. |
| [`TrinoSqlEngine.Tests`](../tests/TrinoSqlEngine.Tests) | Parser & Compiler | **1,421** | SQL AST generation, dialect pushdown (T-SQL, PostgreSQL, DuckDB, Oracle, Snowflake), constant folding, keyword support, and injection prevention. |
| [`Autheris.Tests.Architecture`](../tests/Autheris.Tests.Architecture) | Architecture & Layering | **13** | Clean / Onion Architecture constraints, zero-dependency domain, no foreign SDK leaks into core, and isolation rules. |
| [`Autheris.Tests.Integration`](../tests/Autheris.Tests.Integration) | End-to-End Integration | **239** | HTTP endpoints via `WebApplicationFactory<Program>`, PostgreSQL flows, OData, WebSQL, and ForwardAuth. |
| [`Autheris.Extensions.Tests`](../tests/Autheris.Extensions.Tests) | Foreign Connectors | **60+** | Iceberg Lakehouse, DataCatalog orchestration, and OpenLineage. |
| [`Autheris.Modules.Dbt.Tests`](../modules/Autheris.Modules.Dbt.Tests) | dbt Module | **40+** | dbt manifest sync, model contracts, proposals, exposures, and Cloud webhooks. |
| [`Autheris.Modules.OpenMetadata.Tests`](../modules/Autheris.Modules.OpenMetadata.Tests) | OpenMetadata Module | **50+** | OpenMetadata sync, consent reconciliation, tenant filtering, and replay protection. |

### 2.2 Executing Tests Locally

Run the entire solution test suite (no external Docker or database services required):

```bash
# Full test suite execution
dotnet test Autheris.sln -c Release

# Unit tests only
dotnet test tests/Autheris.Tests.Unit/Autheris.Tests.Unit.csproj

# Architecture validation only
dotnet test tests/Autheris.Tests.Architecture/Autheris.Tests.Architecture.csproj

# Target SQL engine tests
dotnet test tests/TrinoSqlEngine.Tests/TrinoSqlEngine.Tests.csproj
```

### 2.3 Integration Test Configuration & Personas
- **Test Framework:** xUnit, Shouldly, NSubstitute, and FsCheck.
- **Governance Catalog:** Integration tests run against an isolated PostgreSQL database cloned from a template database (Testcontainers) with automatic schema seeding.
- **Identity Impersonation:** In `Development` mode, tests use `TestAuthHandler` via headers:
  - `X-Test-User-Sid: S-1-5-21-..."`
  - `X-Test-Roles: GovernanceAdmin,DataOwner`
  - `X-Test-Tenant: tenant-alpha`
- **Manual Verification:**
  ```bash
  curl -u admin:admin -H "X-Requested-With: x" -H "Content-Type: application/json" \
    -d '{"query":"{__typename}"}' http://localhost:8080/graphql
  ```

### 2.4 CI integration shards and weights
CI runs `Autheris.Tests.Integration` in six shards (`.github/workflows/ci.yml`, job `integration-tests`). Shard membership is computed per job by `.github/scripts/integration-shard-filter.py` from the test sources and `tests/Autheris.Tests.Integration/ci-shard-weights.json`.

**Assignment**
- Classes are placed longest first. Each class goes to the shard with the lowest estimated makespan; ties go to the lowest shard index.
- Classes that share an xUnit collection run on one lane. Lanes come from the sources: `[Collection(X.Name)]` is lane `X`, a literal that equals a definition's `Name` constant is that definition, any other literal is its own lane, and a class without `[Collection]` is lane `default`. Definitions with `DisableParallelization = true` are serial lanes.
- With `T` runner threads (`maxParallelThreads` in `xunit.runner.json` when `parallelizeTestCollections` is true, otherwise 1), a shard's estimate is the sum of its serial lanes plus `max(longest other lane, sum of other lanes / T)`. The modelled `T` is capped by `MODELLED_THREAD_CAP` (currently 2) in `integration-shard-filter.py`, so the assignment never assumes more concurrency than has been measured; with `T = 1` it is the plain longest-first balance. Raise the cap only after `--from-run latest --runs 4` has been run on four green `main` pushes that use the parallel lanes and the shard timing report ratios are about 1; set it to 1 to fall back to the plain balance.
- A class without a usable weight (missing, negative, NaN or infinite) weighs the mean of the valid weights. When unweighted classes exceed 10% of the total weight, a `::warning::` is printed.
- Shards 1..5 select their classes explicitly; the last shard is the exact complement, so every test runs in exactly one shard even if it is missing from the weights or the lane map. A shard without classes selects nothing.
- A missing or malformed weights file makes the script exit non-zero, which fails the shard job before `dotnet test`.

**How weights are measured**
- Weights are seconds of wall time per class, taken from the TRX files of green `main` push runs. The results of a timeline are sorted by start and end, and each result is charged the time from the previous result's end (the first one from its own start). In a serial run the weights of a shard therefore sum to its wall time, including fixture and collection start.
- TRX `duration` is not used: it excludes per-test `IAsyncLifetime` setup.
- If the results of a TRX overlap (parallel collections), each lane is measured on its own timeline. The leading fixture start of a lane in parallel mode is not charged.
- A class weighs the median over the runs (default four), rounded to 0.1 s, so a slow runner does not move it. Classes that no longer exist in the sources are dropped.

**Regenerating the weights**
```bash
GH_TOKEN="$(gh auth token)" python3 -I .github/scripts/update-shard-weights.py --from-run latest --runs 4
# or from TRX files already on disk
python3 -I .github/scripts/update-shard-weights.py <trx-file-or-dir> [...]
```
`--from-run` accepts `latest` or a numeric run id, calls `gh` without a shell, and only uses successful `ci.yml` push runs on `main`. Runs with fewer than six TRX files or with fewer than 90% of the largest result count (for example doc-only runs that execute only Security tests) are skipped; if no run qualifies, the weights file is left untouched. Unreadable TRX files are skipped with a warning.

Regenerate after the parallel-collection configuration changes (once four green `main` pushes exist), and afterwards when the shard timing report warns or the unweighted-class warning appears, at most about monthly. Shard wall time varies by about 0.7x to 1.5x between runners, so regenerating more often mostly adds churn.

**Shard timing report**
Each shard job appends a "Shard timing report" to its step summary: predicted time, measured time (first start to last end of the shard's TRX), their ratio, unweighted classes in the shard and the five slowest classes by measured time against their weight. The step is non-blocking (`continue-on-error`, runs `if: always()` when .NET sources changed) and never changes the job result. A `::warning::` appears when the ratio is above 1.6 or below 0.6, which is outside the normal runner noise.

### OpenLineage tenant scoping

`PushLineageGraphAsync(tenant)` only pushes lineage nodes whose `TenantId` equals the pushed tenant. Nodes without a tenant (legacy data) are pushed only for the configured default tenant (`Gateway:Tenancy:DefaultTenantId`). dbt manifest ingestion tags nodes with the request tenant, and the in-memory lineage store replaces only the nodes of the ingesting tenant, keeping other tenants' graphs.

### Lineage reads (`get_data_lineage`, `include=lineage`)

dbt manifest ingestion is the only writer of the lineage graph; the OpenLineage module only reads it. A read returns the node's upstream sources (`upstreamNodes`) and downstream consumers (`downstreamNodes`), nearest first. MCP `get_data_lineage` follows `depth` hops in each direction (default 1, at most 5); the REST include returns direct neighbours. Each direction returns at most 100 datasets; `truncated: true` marks a result cut by that cap or by the visibility-check budget of the walk.

Every listed dataset passes the caller's catalog visibility: hidden, foreign-tenant and non-table nodes are left out (not replaced by a marker), and the walk never continues through them, so nothing reachable only through a hidden node is shown. Upstream links are indexed per tenant: another tenant's manifest that names a dataset as its downstream never becomes that dataset's upstream. Unknown, foreign and hidden datasets all answer `hasLineage: false`.

The in-memory graph is written through `ILineageGraphRepository` before it replaces the previous graph and is restored from it at startup (`LineageGraphRestoreService`). A failed write keeps the previous graph and adds a warning to the dbt sync result; a failed restore leaves the graph empty until the next ingestion. With a PostgreSQL or SQL Server governance store the graph is persisted in `lineage_nodes` (one row per node and tenant group, the group being the lower-cased tenant id) and `lineage_graph_state` (a version per group); a write replaces one tenant group in one transaction and is rejected as a whole when a node exceeds a column bound (id or name 512, owner team 256, owner email 320, tenant 128 characters). Without a governance store (`NullLineageGraphRepository`) there is no durable copy and the graph is rebuilt only by the next dbt ingestion after a restart. Each replica restores the graph at its own start and then polls the persisted graph version (the sum of the `lineage_graph_state` versions) every 30 seconds; when it moved, the replica reloads the whole persisted graph, so an ingestion on one replica reaches the others within one poll interval. A reload that overlaps a local ingestion is dropped and retried at the next poll; a failed reload keeps the current graph (`LINEAGE_RELOAD_FAILED` warning, logged once per failure streak).
