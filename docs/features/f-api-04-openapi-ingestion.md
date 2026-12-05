# F-API-04: Upstream Web API & Microservice Ingestion via OpenAPI

**Components:** [`GovernanceEndpoints.cs`](../../src/Autheris.Api/Endpoints/GovernanceEndpoints.cs), [`CatalogApiEndpoints.cs`](../../src/Autheris.Api/Endpoints/CatalogApiEndpoints.cs), [`IOpenApiIngestionUseCase.cs`](../../src/Autheris.Application/Governance/IOpenApiIngestionUseCase.cs), [`OpenApiIngestionUseCase.cs`](../../src/Autheris.Application/Governance/OpenApiIngestionUseCase.cs), [`IOpenApiIngestionService.cs`](../../src/Autheris.Application/Catalog/Interfaces/IOpenApiIngestionService.cs), [`OpenApiIngestionService.cs`](../../src/Autheris.Application/Catalog/Services/OpenApiIngestionService.cs), [`OpenApiOperationSchemaResolver.cs`](../../src/Autheris.Application/Catalog/Services/OpenApiOperationSchemaResolver.cs), [`HttpApiSyncService.cs`](../../src/Autheris.Application/Catalog/Sync/HttpApiSyncService.cs)

---

## 1. Overview & Problem Statement

Enterprises possess hundreds of internal REST microservices described by OpenAPI/Swagger specs that need to be unified into a single data mesh. F-API-04 dynamically ingests upstream OpenAPI 2.0, 3.0, and 3.1 specifications, translating REST paths, request bodies, and JSON schemas directly into typed GraphQL queries and mutations without writing boilerplate bridge code.

---

## 2. Business Value

- **Radical Development Speed**: Ingest third-party and internal REST microservices into the unified enterprise graph in seconds.
- **Zero-Trust REST Governance**: Wraps legacy REST APIs with Active Directory SID-based consent checks, dynamic RLS, and column-level PII masking.
- **Elimination of Hand-Crafted BFFs**: Replaces brittle backend-for-frontend translation layers with automated schema generation.

---

## 3. Architecture & Capabilities

- Real-time parsing of OpenAPI JSON/YAML definitions from URLs or local files.
- Automatic translation of path and query parameters into GraphQL field arguments.
- SSRF-protected HTTP execution with connection pooling and circuit breaking.

### 3.1 Ingestion Use Case

`POST /api/governance/catalog/ingest-openapi` is a thin endpoint over `IOpenApiIngestionUseCase` (Application layer), which owns authorization, ingestion and audit:

1. **Role check first:** the caller needs `GovernanceAdmin` or `SchemaPublisher`; otherwise `403` before any tenant resolution or body read.
2. **Domain check:** the optional query parameter `domain` must equal the caller's tenant unless the caller is a canonical `ClusterAdmin`. Without `domain` the caller's tenant is used (`external` for a ClusterAdmin). A violation answers `403` before the body is read.
3. **Bounded body read** (endpoint): the request body is the OpenAPI document itself, at most 20 MB.
4. **Ingestion:** `IOpenApiIngestionService` parses and registers the specification; `baseUrl` (query parameter) overrides the upstream base URL. A rejected specification answers `400` with the ingestion result.
5. **Audit:** a successful ingestion is recorded as `OPENAPI_CATALOG_INGESTED` through `IAuditWriter.RecordRequiredAsync`; an unavailable audit store fails the request with `503`.

**Keys.** Primary keys and indexes are taken only from the vendor extensions `x-autheris-primary-key` (string array) and `x-autheris-indexes` (array of `{ "name", "columns", "unique" }`) on the schema object, optionally with per-column sort directions (`x-autheris-primary-key-directions` next to the key and `directions` on an index item: arrays of `ASC` / `DESC` with one entry per column, any other shape drops the whole definition); nothing is guessed from `required`, `id`, `*_id` or the first property. A malformed or invalid declaration is dropped as a whole (the table is still ingested and its stored definition kept), and a table whose stored definition is unavailable is skipped. See [F-GOV-21](f-gov-21-declared-table-keys-and-read-ordering.md#42-ingestion-entry-points).

### 3.2 Operation-Driven Table & Endpoint Path Resolution

All three HTTP API catalog entry points—`POST /api/governance/catalog/ingest-openapi`, `POST /api/v1/catalog/datasources`, and declarative Git sync (`*.api.yaml` paired with `*.openapi.json` / `*.openapi.yaml`)—share `OpenApiOperationSchemaResolver` so table selection and `HttpEndpointDescriptor.PathTemplate` resolution behave identically:

1. **Operation-Driven Mode (default when `GET` `200` response schemas exist):**
   - All `paths.<path>.get` operations are inspected for a `200` response referencing a schema in `components.schemas` (OpenAPI 3.x `responses.200.content` media types `application/json`, `application/*+json`, or `*/*`) or `definitions` (Swagger 2.0 `responses.200.schema`).
   - Direct `$ref` references (`#/components/schemas/...`, `#/definitions/...`), array wrappers (`type: "array"` with `items.$ref`), non-object schema aliases, and unambiguous single-reference `allOf` / nullable `oneOf` / `anyOf` wrappers are resolved to the target schema.
   - Only schemas returned by a matching `GET` `200` operation (or declaring a valid `x-autheris-path` override) become virtual tables, bound to that operation's path template.
   - **Nested, enum, and unreferenced schemas:** Schemas in `components.schemas` / `definitions` that no `GET` `200` operation returns (such as nested property DTOs, enum types, write-only request DTOs, and schemas without object properties) do **not** become tables and never receive a synthetic `/<name>` fallback path. They remain column types and are listed as skipped with a reason in `warnings` (and `skippedTableNames` / `skippedDatasets`).
   - **Disambiguation across multiple `GET` operations:** When multiple `GET` `200` operations return the same schema, the resolver prefers the unique parameterless path (containing no `{...}` placeholder) and emits a warning. If zero or multiple parameterless paths match, the schema is skipped with an explicit warning rather than overwriting silently.
2. **Schema Path Override (`x-autheris-path`):**
   - A schema object may declare `"x-autheris-path": "/custom/path"` to explicitly assign its `PathTemplate`, overriding operation matching when valid.
   - Both document operation paths and `x-autheris-path` values are strictly validated: they must be non-empty strings starting with `/`, free of schemes (`://`), protocol-relative prefixes (`//`), backslashes (`\`), traversal sequences (`..` or `.` segments, including percent-encoded variants), fragments (`#`), userinfo delimiters (`@`), whitespace, and control characters, and must pass `OutboundPathPolicy`.
   - An invalid or unsafe `x-autheris-path` override fails closed: a warning is emitted, the override is rejected, and the schema is skipped.
3. **Legacy Fallback Mode & Re-Ingestion Preservation:**
   - Only when an OpenAPI specification contains **no** usable `GET` `200` response schema mappings at all does the resolver fall back to last-path-segment matching (`<schema>`, then `<schema>s`, then `/<schema>`).
   - Colliding last segments (such as `/devices/tags` and `/devices/{id}/tags`) never overwrite each other silently: a unique parameterless `GET` path is selected deterministically with a warning, and ambiguous collisions skip table creation with a warning.
   - Re-ingesting an existing table via `OpenApiIngestionService` preserves its stored `HttpEndpoint` (`BaseUrl`, `PathTemplate`, auth) and governance state (`CatalogGovernanceRatchet`), while filling unset `Pagination` or `JsonRootPath` fields when newly declared.

### 3.3 Per-Table Pagination & JSON Response Mapping (`JsonRootPath`)

Declarative HTTP tables support per-table pagination and wrapped response mapping via OpenAPI vendor extensions, `POST /api/v1/catalog/datasources` registration options, and `*.api.yaml` Git sync manifests (`POST /api/v1/products/sync/plan` and `POST /api/v1/products/sync/apply`):

1. **OpenAPI Operation Extensions (`GET` operation or path item):**
   - `x-autheris-json-root-path`: dot-separated property path (e.g. `"data.items"`) selecting the array or object holding rows from a wrapped JSON response. Validated strictly against `[A-Za-z0-9_-]` segments (up to 16 segments, 256 chars max; invalid values are rejected fail-closed with a warning).
   - `x-autheris-pagination`: object configuring upstream paging for that operation (`strategy`, `pageParamName`, `sizeParamName`, `zeroIndexedPage`, `defaultPageSize`, `maxPages`, `nextCursorJsonPath`, `nextLinkJsonPath`, `maxStagedRows`, `maxStagedBytes`; `enforceSameHost` must remain `true`).
     - Supported `strategy` values: `none`, `offsetLimit` (`offset_limit`, `offset-limit`, `offset`, default params `offset`/`limit`), `pageNumber` (`page`, `page_number`, `page-number`, default params `page`/`size`), `nextLinkUrl` (`next_link_url`, `next-link-url`, `nextLink`, default params unset), and `cursor` (default `cursor`).
     - Any unknown key, non-boolean `zeroIndexedPage`, out-of-range limit, malformed parameter name, or gateway-reserved parameter collision fails closed with a warning and drops the extension.
   - **Dry-run query-parameter suggestions:** When a `GET` operation declares query parameters resembling offset/limit, page/size, or cursor parameters without an explicit `x-autheris-pagination` or YAML configuration, dry-run runs (`dryRun=true` or Git sync `plan`) emit a hint in `warnings` and never enable pagination automatically.

2. **Declarative Git Sync (`*.api.yaml`) Keys & Precedence:**
   - Alongside source-wide `defaultPagination`, an API sync manifest may declare a `tables:` map keyed by table (or schema) name supporting per-table `pagination` and `jsonRootPath`:
     ```yaml
     sourceName: crm
     domain: acme
     baseUrl: https://crm.example.com
     defaultPagination:
       strategy: offsetLimit
       pageParamName: offset
       sizeParamName: limit
     tables:
       customers:
         jsonRootPath: data.customers
         pagination:
           strategy: offsetLimit
           pageParamName: resultOffset
           sizeParamName: resultLimit
           zeroIndexedPage: false
       orders:
         jsonRootPath: data.orders
         pagination:
           strategy: page
           pageParamName: page
           sizeParamName: pageSize
       audit_events:
         pagination:
           strategy: none
     ```
   - Resolution precedence per table: `tables.<name>.pagination` > OpenAPI `x-autheris-pagination` > `defaultPagination` (`strategy: none` yields an unpaged endpoint). `tables.<name>.jsonRootPath` overrides OpenAPI `x-autheris-json-root-path`. Unmatched `tables:` keys emit warnings, and updating either `pagination` or `jsonRootPath` triggers a sync update.

3. **Upstream Query Parameters, Repeated-Page Loop Guard & Catalog Disclosure:**
   - **No hard-coded upstream `limit`/`offset`:** The gateway passes row caps in typed execution context fields and never injects `limit` or `offset` query parameters upstream unless configured by the table's `Pagination` (`pageParamName`/`sizeParamName`). Unpaged endpoints send no `limit`/`offset` query parameters.
   - **Repeated-page & partial-page loop termination:** Paged HTTP execution terminates immediately with a warning when an upstream response repeats the previous page's first primary key (or full first row when no key is declared) or repeats a `nextLink` URL, instead of looping until `maxPages`. `offsetLimit` and `pageNumber` loops also stop once fewer than `defaultPageSize` rows are returned.
   - **Unpaged single-page disclosure:** When an `HttpDeclarative` table has no active pagination config (`Pagination == null` or `Strategy == None`), MCP `describe_dataset` and REST catalog dataset detail (`CatalogDatasetDetail`) include a `warnings` entry noting that the table reads only one upstream page.

4. **Operation Arguments (Path & Query Parameters):**
   - **OpenAPI Ingestion:** Both PathItem-level and `GET` operation-level `parameters` (including `#/components/parameters/...` and `#/parameters/...` `$ref` definitions, OpenAPI 3.x `schema` and Swagger 2.0 `type`/`format`) plus `{placeholder}` tokens in `PathTemplate` are stored on `HttpEndpointDescriptor.Parameters` (`HttpEndpointParameter` with `Name`, `Location` = `Path` | `Query`, `Type`, `Format`, `Required`, and `Description`). Path parameters and template placeholders are always `Required = true`; query parameters retain their spec `required` flag.
   - **Reserved & Pagination Filtering:** Query parameters colliding with gateway-reserved names (`tenant_id`, `tid`, `tenant`, `tenantid`, `isAdmin`, `role`, `roles`, `limit`, `offset`), tenant/API-key pushdown names, or active pagination parameters (`PageParamName`/`SizeParamName`) are dropped during ingestion and URL construction.
   - **Fail-Closed Execution Validation:** Before any HTTP request is issued, `DeclarativeHttpDataSourceExecutor` verifies that all required parameters and path template placeholders have non-empty values and rejects missing required arguments with `HTTP_REQUIRED_ARGUMENT_MISSING` (HTTP `400`, never sending an unexpanded `{placeholder}` URL upstream). Values containing `/`, `\`, `..` (raw or percent-decoded), or control characters are rejected with `SecurityException`.
   - **GraphQL, Cross-Source Relations & WebSQL:**
     - Typed catalog GraphQL fields expose declared parameters as field arguments (`domain_schema_table(jobId: "...")`), and a top-level `where` equality filter on a column of the same name (`where: { jobId: { eq: "..." } }`) also satisfies the argument while preserving row-level filtering. Generic `table(..., arguments: ...)` also forwards operation arguments.
     - For cross-source GraphQL relations (F-GOV-19) targeting an HTTP table whose required argument matches a child join key, parent row keys are forwarded automatically as operation arguments per key batch.
     - In WebSQL, top-level equality predicates (`WHERE jobId = 'x'` or bound `@jobId`) matching declared parameters are extracted by `HttpOperationArgumentPushdownExtractor` and pushed down into `StagingTableRequest.HttpOperationArguments` / `DeclarativeHttpDataSourceExecutor` while preserving SQL binding, column security, and post-staging evaluation.
   - **Catalog & MCP Discovery:** `DiscoveryObject`, `CatalogDatasetDetail`, `ExternalCatalogObjectDto`, and MCP `describe_dataset` (both full and brief views) expose declared `operationArguments` (`name`, `location`, `type`, `format`, `required`, `description`) on visible datasets.

---

## 4. Usage Example

```bash
# Register an upstream microservice OpenAPI spec (the body is the OpenAPI JSON document)
curl -X POST "http://localhost:8080/api/governance/catalog/ingest-openapi?domain=logistics&baseUrl=https://shipping.internal.corp/api/v1" \
  -H "Authorization: Bearer <admin-token>" \
  -H "Content-Type: application/json" \
  --data-binary @shipping-openapi.json

# Response (200):
# { "success": true, "serviceTitle": "Shipping Service", "ingestedTablesCount": 3, "ingestedColumnsCount": 27,
#   "ingestedTableNames": [ ... ], "warnings": [] }
```

---

## 5. Configuration & Authentication Modes

The ingestion endpoint has no dedicated options section. Calls to ingested upstream services are subject to the gateway egress policy (`Gateway:Egress`).

### 5.1 Declarative HTTP Authentication Modes

`HttpEndpointDescriptor.AuthMode` supports:

- `None`: no upstream credential header is sent.
- `StaticApiKey`: sends a vaulted API key from `IKeyVaultSecretProvider` in `ApiKeyHeaderName` (`type: "apiKey"`).
- `ClientCredentials`: sends a vaulted static bearer token (`type: "http", scheme: "bearer"` or legacy `type: "oauth2"` without `tokenUrl`/`clientId`).
- `ForwardBearerToken`: forwards the caller's bearer token (blocked for `ForwardAuth` identities and cross-source federation).
- `OAuth2ClientCredentials`: acquires short-lived OAuth2 access tokens from `OAuth2.TokenUrl` using `grant_type=client_credentials` (`type: "oauth2"` with `tokenUrl` and `clientId`, or `type: "oauth2_client_credentials"`), with client authentication via HTTP Basic (`ClientSecretBasic`, default) or form body (`ClientSecretPost`, `scheme: "client_secret_post"`).

### 5.2 OAuth2 Token Acquisition, Caching & Security Rules

- **Credentials & Secret Namespace:** Only `TokenUrl`, `ClientId`, optional `Scope`, `ClientAuthMethod`, and `ExpirySkewSeconds` (default 60s) are stored on `HttpEndpointDescriptor.OAuth2`. The `client_secret` is vaulted exclusively in `IKeyVaultSecretProvider` under the tenant-scoped datasource namespace (`DatasourceSecretRefPolicy`) and never appears in descriptors, logs, audit records, or error messages (`SecretScrubber`).
- **Token Cache & Retry:** Access tokens are cached in memory per data source and tenant until `expires_in - ExpirySkewSeconds` with single-flight refresh (concurrent reads on a cold cache issue one token request), one forced refresh and retry on upstream HTTP `401` (failing closed on a second `401`), and exponential back-off on token endpoint failures.
- **Egress & SSRF Enforcement:** `TokenUrl` must be an absolute `https://` URL without user info or URI fragment, redirects (`3xx`) on token requests are rejected, and every call passes `EgressUrlPolicy` and `SsrfProtectionHandler`. The token host must either match the upstream data source host or be explicitly listed in `Gateway:Egress:TrustedInternalHosts` with `"OAuth2TokenEndpoints"` in `Gateway:Egress:TrustedIntegrations`.
- **Cross-Source Federation:** `OAuth2ClientCredentials` is not included in the default `Gateway:WebSql:CrossSource:AllowedHttpAuthModes` list (`None`, `StaticApiKey`, `ClientCredentials`) and must be explicitly listed before federated WebSQL queries may read an OAuth2-authenticated HTTP source.
