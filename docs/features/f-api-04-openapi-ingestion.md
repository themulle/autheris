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

`POST /api/v1/governance/catalog/ingest-openapi` is a thin endpoint over `IOpenApiIngestionUseCase` (Application layer), which owns authorization, ingestion and audit:

1. **Role check first:** the caller needs `GovernanceAdmin` or `SchemaPublisher`; otherwise `403` before the body is read.
2. **Domain check:** the optional query parameter `domain` must be `external` unless the caller is a `GatewayAdmin`. Without `domain` the domain `external` is used. A violation answers `403` before the body is read.
3. **Bounded body read** (endpoint): the request body is the OpenAPI document itself, at most 20 MB.
4. **Ingestion:** `IOpenApiIngestionService` parses and registers the specification; `baseUrl` (query parameter) overrides the upstream base URL. A rejected specification answers `400` with the ingestion result.
5. **Audit:** a successful ingestion is recorded as `OPENAPI_CATALOG_INGESTED` through `IAuditWriter.RecordRequiredAsync`; an unavailable audit store fails the request with `503`.

**Keys.** Primary keys and indexes are taken only from the vendor extensions `x-autheris-primary-key` (string array) and `x-autheris-indexes` (array of `{ "name", "columns", "unique" }`) on the schema object, optionally with per-column sort directions (`x-autheris-primary-key-directions` next to the key and `directions` on an index item: arrays of `ASC` / `DESC` with one entry per column, any other shape drops the whole definition); nothing is guessed from `required`, `id`, `*_id` or the first property. A malformed or invalid declaration is dropped as a whole (the table is still ingested and its stored definition kept), and a table whose stored definition is unavailable is skipped. See [F-GOV-21](f-gov-21-declared-table-keys-and-read-ordering.md#42-ingestion-entry-points).

### 3.2 Operation-Driven Table & Endpoint Path Resolution

All three HTTP API catalog entry points—`POST /api/v1/governance/catalog/ingest-openapi`, `POST /api/v1/catalog/datasources`, and declarative Git sync (`*.api.yaml` paired with `*.openapi.json` / `*.openapi.yaml`)—share `OpenApiOperationSchemaResolver` so table selection and `HttpEndpointDescriptor.PathTemplate` resolution behave identically:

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

Declarative HTTP tables support per-table pagination and wrapped response mapping via OpenAPI vendor extensions, `POST /api/v1/catalog/datasources` registration options, and `*.api.yaml` Git sync manifests (`POST /api/v1/products/sync/apply`, planned with `?dryRun=true`):

1. **OpenAPI Operation Extensions (`GET` operation or path item):**
   - `x-autheris-json-root-path`: dot-separated property path (e.g. `"data.items"`) selecting the array or object holding rows from a wrapped JSON response. Validated strictly against `[A-Za-z0-9_-]` segments (up to 16 segments, 256 chars max; invalid values are rejected fail-closed with a warning).
   - `x-autheris-pagination`: object configuring upstream paging for that operation (`strategy`, `pageParamName`, `sizeParamName`, `zeroIndexedPage`, `defaultPageSize`, `maxPages`, `nextCursorJsonPath`, `nextLinkJsonPath`, `maxStagedRows`, `maxStagedBytes`; `enforceSameHost` must remain `true`).
     - Supported `strategy` values: `none`, `offsetLimit` (`offset_limit`, `offset-limit`, `offset`, default params `offset`/`limit`), `pageNumber` (`page`, `page_number`, `page-number`, default params `page`/`size`), `nextLinkUrl` (`next_link_url`, `next-link-url`, `nextLink`, default params unset), and `cursor` (default `cursor`).
     - Any unknown key, non-boolean `zeroIndexedPage`, out-of-range limit, malformed parameter name, or gateway-reserved parameter collision fails closed with a warning and drops the extension.
   - **Dry-run query-parameter suggestions:** When a `GET` operation declares query parameters resembling offset/limit, page/size, or cursor parameters without an explicit `x-autheris-pagination` or YAML configuration, dry-run runs (`dryRun=true`, also on Git sync) emit a hint in `warnings` and never enable pagination automatically.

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
   - Further per-table keys (each also available as an OpenAPI extension on the `GET` operation or its path item):

     | `tables.<name>` key | OpenAPI extension | Meaning |
     | --- | --- | --- |
     | `completeResponse: true` | `x-autheris-complete-response: true` | The unpaged endpoint returns all rows in one response, so it may be read by WebSQL federation (without it, an unpaged table is refused with `INCOMPLETE_HTTP_RESPONSE`). |
     | `expectedRows: <n>` | `x-autheris-expected-rows: <n>` | Upper estimate of the rows one read returns (1 to 1,000,000). Bounds the price and the delivered rows of a WebSQL statement that reads only this table (see "WebSQL cost of a single HTTP table" in item 4). |
     | `fixedQuery: { name: value }` | `x-autheris-fixed-query: { "name": "value" }` | Constant query parameters sent on every request (at most 16, values at most 256 characters, no control characters). They are not operation arguments and a caller cannot override them. |
     | `queryNames: { argument: wireName }` | `x-autheris-query-name: wireName` (on the parameter) | Maps a clean argument name to the query parameter name sent upstream, for example `devices` to `devices[]`. |

     A table key overrides the OpenAPI extension. An invalid `tables:` entry rejects the commit with `FIELD_INVALID`; an invalid OpenAPI extension is ignored with a warning. Changing any of these keys triggers a sync update.
   - **Base path:** requests go to the full `baseUrl` (including its path) followed by the operation path: with `baseUrl: https://host/app/prefix` and path `/api.php` the request URL is `https://host/app/prefix/api.php`. The connection test builds its probe URL the same way and never leaves the base path. A dry-run emits a warning when an operation path repeats the `baseUrl` path, since the prefix would then be sent twice.

3. **Upstream Query Parameters, Repeated-Page Loop Guard & Catalog Disclosure:**
   - **No hard-coded upstream `limit`/`offset`:** The gateway passes row caps in typed execution context fields and never injects `limit` or `offset` query parameters upstream unless configured by the table's `Pagination` (`pageParamName`/`sizeParamName`). Unpaged endpoints send no `limit`/`offset` query parameters.
   - **Repeated-page & partial-page loop termination:** Paged HTTP execution terminates immediately with a warning when an upstream response repeats the previous page's first primary key (or full first row when no key is declared) or repeats a `nextLink` URL, instead of looping until `maxPages`. `offsetLimit` and `pageNumber` loops also stop once fewer than `defaultPageSize` rows are returned. After `maxPages` full pages they request one more page: without new rows, or with `404`, the table is complete, otherwise the read fails.
   - **Page limit:** a table with more pages than `maxPages` fails on every channel with `HTTP_PAGE_LIMIT_EXCEEDED` (HTTP `400`); the message names the table, `maxPages` and `defaultPageSize`. A prefix is never returned, because counts, joins and filters over it would be wrong. Raise `maxPages`.
   - **Size limits:** more rows than `maxStagedRows` or more bytes than `maxStagedBytes` fail with `HTTP_STAGING_LIMIT_EXCEEDED` (HTTP `400`), which names the table and the setting.
   - **Later page without rows:** an empty list or an explicit `null` ends the read, unless an object on the path to the rows, the root included, signals an error: `success` or `ok` is `false`, `error`, `errors` or `fault` is not empty, `status` or `code` is 400 or higher or a text such as `error` or `failed`. When the rows element is missing, every object on the path may hold only paging figures (`total`, `count`, `page`, `limit` and similar numbers, `hasMore: false`, an empty next link or cursor) and the next path element, for example `{}` or `{"total": 200, "data": {}}`. Any other answer is an error of the source and fails with `HTTP_UPSTREAM_ERROR`. With `offsetLimit` and `pageNumber`, a `404` after a full page also ends the read; on the first page, and for a next link or cursor, it is an error.
   - **Unpaged single-page disclosure:** When an `HttpDeclarative` table has no active pagination config (`Pagination == null` or `Strategy == None`), MCP `describe_dataset` and REST catalog dataset detail (`CatalogDatasetDetail`) include a `warnings` entry noting that the table reads only one upstream page.

4. **Operation Arguments (Path & Query Parameters):**
   - **OpenAPI Ingestion:** Both PathItem-level and `GET` operation-level `parameters` (including `#/components/parameters/...` and `#/parameters/...` `$ref` definitions, OpenAPI 3.x `schema` and Swagger 2.0 `type`/`format`) plus `{placeholder}` tokens in `PathTemplate` are stored on `HttpEndpointDescriptor.Parameters` (`HttpEndpointParameter` with `Name`, `Location` = `Path` | `Query`, `Type`, `Format`, `Required`, and `Description`). Path parameters and template placeholders are always `Required = true`; query parameters retain their spec `required` flag.
   - **Wire Names (array-style parameters):** The argument name (SQL column filter, GraphQL and MCP argument) and the query parameter name sent upstream can differ. A query parameter whose OpenAPI `name` is not a valid argument name but a valid wire name (`[A-Za-z0-9_.-]` followed by at most two `[...]` groups, at most 64 characters) gets a derived argument name: empty brackets are dropped and a named group is appended with an underscore (`devices[]` becomes `devices`, `filter[status]` becomes `filter_status`). `x-autheris-query-name` on a parameter (or `tables.<name>.queryNames`) sets the wire name explicitly. Brackets of a wire name are sent literally (`devices[]=A1`); values are always percent-encoded. A required parameter whose name can never be sent rejects the Git-sync commit with `FIELD_INVALID` (OpenAPI ingestion reports a warning); an optional one is ignored with a warning. Descriptors stored with a bracketed parameter name are read with the derived argument name.
   - **Repeated Values:** A query parameter of OpenAPI type `array`, or with a wire name ending in `[]`, accepts a list: `WHERE devices IN ('a', 'b')` (string, number or boolean literals or bound parameters) is sent as `devices[]=a&devices[]=b`. At most 100 values are sent; a longer list is not pushed down, and a required argument then counts as missing. Every other query parameter accepts a single value only.
   - **Constant Parameters:** A query parameter whose schema has an `enum` with exactly one value is a constant: it is sent with that value on every request and is not an operation argument. A `default` alone is not sent. `x-autheris-fixed-query` and `tables.<name>.fixedQuery` declare further constants. Constant names follow the wire-name rules and must not be gateway-reserved (see the next item).
   - **Reserved & Pagination Filtering:** Query parameters colliding with gateway-reserved names (`tenant_id`, `tid`, `tenant`, `tenantid`, `isAdmin`, `role`, `roles`, `limit`, `offset`), API-key pushdown names, or active pagination parameters (`PageParamName`/`SizeParamName`) are dropped during ingestion and URL construction.
   - **Fail-Closed Execution Validation:** Before any HTTP request is issued, `DeclarativeHttpDataSourceExecutor` verifies that all required parameters and path template placeholders have non-empty values and rejects missing required arguments with `HTTP_REQUIRED_ARGUMENT_MISSING` (HTTP `400`, never sending an unexpanded `{placeholder}` URL upstream). Path values containing `/`, `\`, `..` or control characters, and path values that are a dot segment (`.` or `..` after trimming), are rejected with `SecurityException`, also after up to two percent-decoding passes; the built URL is rejected as well if `System.Uri` normalization would change its path. Query values are fully percent-encoded, so only control characters are rejected there; gateway-generated pagination values (offset, page, upstream cursor) are not validated as caller input but are percent-encoded the same way.
   - **Upstream Errors:** A non-success upstream status fails the read with `HTTP_UPSTREAM_ERROR` (HTTP `502` on WebSQL; the message names the numeric upstream status only, for example `The upstream HTTP API answered with status 400.`). The upstream body, headers, request URL and argument values are never part of the response or the exception message.
   - **GraphQL, Cross-Source Relations & WebSQL:**
     - Typed catalog GraphQL fields expose declared parameters as field arguments (`domain_schema_table(jobId: "...")`), and a top-level `where` equality filter on a column of the same name (`where: { jobId: { eq: "..." } }`) also satisfies the argument while preserving row-level filtering. Generic `table(..., arguments: ...)` also forwards operation arguments.
     - For cross-source GraphQL relations (F-GOV-19) targeting an HTTP table whose required argument matches a child join key, parent row keys are forwarded automatically as operation arguments per key batch.
     - In WebSQL, top-level equality predicates (`WHERE jobId = 'x'` or bound `@jobId`) matching declared parameters are extracted by `HttpOperationArgumentPushdownExtractor` and pushed down into `StagingTableRequest.HttpOperationArguments` / `DeclarativeHttpDataSourceExecutor` while preserving SQL binding, column security, and post-staging evaluation.
     - In a WebSQL cross-source join, a join on a declared parameter (`JOIN dom.api.lookup s ON s.devices = c.serial_number`) binds the join keys of the other table as that argument: one request per key, or batches of repeated values for an `array` / `[]` parameter that is also a response column, bounded by `WebSql:CrossSource:DynamicKeySet` (`MaxKeySetKeys`, `MaxKeySetBatches`). Only keys the caller sees in clear are sent; a parameter that is not a column becomes a join column of the staged rows. See [F-DATA-02](f-data-02-governed-websql.md#how-federated-queries-read-their-sources).
     - **WebSQL cost of a single HTTP table:** a statement that reads exactly one declarative HTTP table is priced at, and delivers at most, the table's row bound: `expectedRows` when declared, otherwise `maxPages * defaultPageSize` of a paginated table. Without either, the statement keeps the WebSQL row limit as its price. A result larger than a declared `expectedRows` is truncated and reported as truncated; a paginated table with more rows than `maxPages * defaultPageSize` fails with `HTTP_PAGE_LIMIT_EXCEEDED`. Joins, set operations over several tables and SQL tables are never bounded this way.
   - **Catalog & MCP Discovery:** `DiscoveryObject`, `CatalogDatasetDetail`, `ExternalCatalogObjectDto`, and MCP `describe_dataset` (both full and brief views) expose declared `operationArguments` (`name`, `location`, `type`, `format`, `required`, `description`) on visible datasets.

5. **Declared Governance in the Same Commit (`description`, `owner`, `classification`, `columns`, `consent`):**
   - A `tables.<name>` entry may declare the governance of the table, so one commit (one `*.api.yaml` and one `*.openapi.json`) yields a table with owner, protection class, column protection and consent. The same keys apply to `kind: plugin` tables ([F-EXT-02](f-ext-02-http-plugin-tables.md)).
     ```yaml
     tables:
       customer:
         description: Customers of the CRM            # replaces the OpenAPI description
         owner: S-1-5-21-1000-CRM-OWNERS              # owner group SID of a governance container
         classification: confidential                 # public | internal | confidential | secret
         columns:
           email: { classification: secret, pii: true, maskingRule: mask_email }
           name: { pii: true }
         consent:
           - granteeType: group                       # user | group | servicePrincipal
             granteeRef: S-1-5-21-1000-ANALYSTS
             effect: Allow                            # Allow | Deny
             validUntil: 2027-06-30T00:00:00Z         # ISO 8601 instant with an offset
             description: Monthly churn analysis by the CRM analytics team
     ```
   - **Authorization:** every key except `description` needs the `GovernanceAdmin` role of the sync identity in addition to `DataProductSync`. Without it the plan and the apply answer `GOVERNANCE_ROLE_REQUIRED` and nothing is written. A gateway without the governance services answers `GOVERNANCE_UNAVAILABLE`.
   - **Tighten only:** as in the dbt governance import, Git can raise governance but never lower it. A declared table or column class below the current one, `pii: false` on a column flagged as PII, or a masking rule weaker than the stored one is not applied and rejects the whole commit with `GOVERNANCE_LOWERING_REJECTED` (plan and apply, nothing is written). The current class of an existing table is its effective class (its stored class, otherwise the default class of its governance container, otherwise Confidential for a table without a container); a table created by the commit is compared with the default class of the container that `owner` assigns. A column class is compared with the effective class of the column, which is never below the table class. Removing a key keeps the stored value. Lowering is done by Data Governance (governance endpoints), never through Git.
   - **Owner:** per-table owners do not exist; a table is owned by the owner group of its governance container. `owner` names that group: the table is assigned to the one container whose owner group it is (the assignment is audited and the owner grants are synchronised as for a manual assignment). An unknown group, a group that owns several containers, or a table that already belongs to another container rejects the commit with `OWNER_GROUP_INVALID`; moving a table between containers stays a Data Governance action.
   - **Protection classes** are written as the ingestion writer (`system:http-api-sync`), the same precedence as the dbt sync: a class set by Data Governance by hand or through a proposal is kept (the apply counts it as skipped by precedence). **PII flags** add the global `PII` classification to the column, **masking rules** (`redact`, `nullify`, `hmac`, `mask_email`, `mask_iban`, `mask_phone`, `geo_jitter`, `partial_mask`, `tokenize`, with the aliases of the dbt import) are stored with the table; both are merged like every Git-synced table and can only be added or tightened. A declared column that the table does not have rejects the commit with `FIELD_INVALID`.
   - **Consent:** the `consent:` entries of all tables of the commit form one declarative consent manifest and run through the consent manifest rules of `POST /api/v1/governance/consent-manifests/apply`: mandatory justification (`description`) and `validUntil`, grant policy and validity maxima, an Allow on secret data is refused (it needs two approvals and is requested through the permission request workflow), and the four-eyes rule: the sync identity can never grant consent to itself or to a group it belongs to (checked before anything is written, also for tables created by the commit). A refused entry rejects the commit with `CONSENT_REJECTED`. Entries are additive: removing an entry from the file does not revoke the grant (revocation goes through Data Governance). Changing an entry replaces the grant. Column rules and row filters are not declared in Git.
   - **Plan, plan hash and atomicity:** the dry run lists the governance under `governance[]` (`domain`, `schema`, `name`, `kind` = `description` | `owner` | `classification` | `columnClassification` | `pii` | `maskingRule` | `consent`, `action` = `set` | `unchanged` or the consent diff `add` | `replace` | `update` | `unchanged` | `addAfterCreate`, `target` = column or grantee, `value`). With governance keys the `planHash` also covers every governance line and every consent entry (including its justification); for files without the keys the plan hash is unchanged. All checks run before the first write. The apply writes the tables, then the protection classes, the container assignment and the consent (one transaction, audited as `GITOPS_CONSENT_APPLY`). A failure after the table writes rolls the table writes back (see §3.4); protection changes made before the failure stay, as they can only tighten. A successful apply records `HTTP_API_SYNC_GOVERNANCE_APPLIED` with the sync identity, the plan hash and the governed tables, besides the audit entries of each change.
   - A drifted or deactivated table (not owned by the commit) keeps its governance; the plan reports a warning.

### 3.4 Declarative Git Sync Guarantees (Atomicity, Validation, Commit Ordering & Concurrency)

Git synchronization for declarative HTTP APIs ([`HttpApiSyncService.cs`](../../src/Autheris.Application/Catalog/Sync/HttpApiSyncService.cs), [`HttpApiSyncFileParser.cs`](../../src/Autheris.Application/Catalog/Sync/HttpApiSyncFileParser.cs)), data products ([`ProductSyncService.cs`](../../src/Autheris.Application/Products/Sync/ProductSyncService.cs)), and composite mixed commits ([`ProductEndpoints.Sync.cs`](../../src/Autheris.Api/Endpoints/ProductEndpoints.Sync.cs)) enforces fail-closed guarantees across five dimensions:

1. **Mixed-commit execution order & compensation:** Composite `/api/v1/products/sync/apply` commits apply the reversible HTTP API catalog side first and data products second. A failure during HTTP API planning or application aborts before any product creation, update, or retirement is attempted. When data product application fails after HTTP API changes have committed, the gateway executes reverse compensation over the HTTP API tables and restores commit tracking state; if compensation itself partially fails, the endpoint returns HTTP `500` with code `MIXED_SYNC_PARTIAL_APPLY`, structured `httpApis` (`committed`, `rolledBack`, `compensationFailedCount`) and `products` (`applied`, `rolledBack`) diagnostics, and mandatory `HttpApiSyncRejected` / `ProductSyncRejected` audit entries.
2. **Transactional metadata fallback & audit rollbacks:** `TableMetadataRepositoryExtensions.UpsertBatchWithFallbackAsync` runs per-item fallback upserts inside `ITableMetadataRepository.ExecuteInTransactionAsync`. `HttpApiSyncService` additionally tracks pre-apply `TableMetadata` snapshots so a mid-fallback write failure (including non-transactional metadata stores) or a failed `HttpApiSyncApplied` audit write deletes newly created tables / restores updated or deactivated tables in reverse order and records `HttpApiSyncRejected` (`ERROR`, `reason = "APPLY_FAILED"`).
3. **Fail-closed OpenAPI schema-key validation:** Schema keys in OpenAPI `components.schemas` (or Swagger `definitions`) whose lowercased derived table name does not match `^[a-z][a-z0-9_]{0,62}$` (such as names with dots, spaces, quotes, leading non-letters, or length exceeding 63 characters) are rejected during parsing before `TableIdentifier` construction with reason `TABLE_NAME_INVALID` (`422` `HTTP_API_SYNC_REJECTED`, `reason: "TABLE_NAME_INVALID"`) and an `HttpApiSyncRejected` audit entry in both `PlanAsync` and `ApplyAsync`.
4. **Per-source commit ordering & compare-and-set (`expectedPreviousCommit`):** [`GitSyncCommitCoordinator.cs`](../../src/Autheris.Application/Common/GitSyncCommitCoordinator.cs) tracks the last-applied commit SHA, monotonic `git_commit_seq`, bounded `git_commit_history`, and optional `git_commit_timestamp` per source/repository, persisted in the `SourceMeta` of the synced items (the persisted state is the single source of truth; no in-memory copy). Sync requests may include optional `expectedPreviousCommit`, `commitTimestamp`, and `parentCommits`. Mismatched compare-and-set expectations (`EXPECTED_PREVIOUS_COMMIT_MISMATCH`), re-applying an already-superseded commit, timestamps older than the last applied commit, or non-descendant `parentCommits` (`STALE_COMMIT`) fail closed with a named rejection reason and mandatory audit entry; failed applies never advance commit state.
5. **Apply serialization:** Both endpoint apply routes (`ProductEndpoints.Sync.cs`) and the service-level `ApplyAsync` paths acquire one re-entrant process-wide lock (`GitSyncTenantLock`, released after the last holder, cancellation-aware) so concurrent applies in one process execute sequentially. Across gateway instances the persisted commit compare-and-set is the safeguard.
6. **Rejection responses:** A rejected commit answers `422` `application/problem+json` with a stable `code`: `PRODUCT_SYNC_REJECTED` when the data product side rejects it and `HTTP_API_SYNC_REJECTED` when the HTTP API side rejects it (a mixed commit reports the side that rejected it). The machine-readable cause is the `reason` member, taken from the closed reason sets `ProductSyncReasons` and `HttpApiSyncReasons` (for example `EMPTY_COMMIT`, `PLAN_HASH_REQUIRED`, `PLAN_HASH_MISMATCH`, `STALE_COMMIT`, `EXPECTED_PREVIOUS_COMMIT_MISMATCH`, `YAML_INVALID`, `TABLE_NAME_INVALID`, `PROCEDURE_TABLE_NOT_REGISTERED`); a value outside these sets is never echoed. `fileIndex` is present when the rejection concerns one file: the zero-based position of that file among the submitted files of the rejecting side (data product declarations or HTTP API artifacts, in submission order; in a single-kind commit this is the index into `files`). No file path, content or declared name is part of the body; `detail` is a human-readable summary only. Example: `{"status": 422, "code": "PRODUCT_SYNC_REJECTED", "reason": "PLAN_HASH_REQUIRED", "detail": "The commit was rejected (PLAN_HASH_REQUIRED); nothing was applied.", ...}`.

Behaviour notes:

- In a mixed apply, the HTTP API side writes its applied audit before the product side runs. A later product failure is recorded as an additional `HttpApiSyncRejected` audit entry with `MIXED_SYNC_PRODUCT_FAILED` after the HTTP API changes are compensated.
- The apply lock does not serialize parallel nested applies started from inside one already-locked flow; those flows inherit the held lock.
- Unchanged items still advance the commit head: an apply whose items are all unchanged persists the new commit in their `SourceMeta` (meta-only write), so a following request with `expectedPreviousCommit` set to that commit is accepted and re-applying an older commit is rejected as stale. For products this is a meta-only write of the commit head: no product version bump and no revision row.
- In a `MIXED_SYNC_PARTIAL_APPLY` response, the `committed` and `rolledBack` lists can include unchanged items whose commit head was advanced.

### 3.5 Git Sync Plan and Apply Contract (`/api/v1/products/sync/apply`)

One route serves both phases: `POST /api/v1/products/sync/apply?dryRun=true` is the plan, `POST /api/v1/products/sync/apply` (or `dryRun=false`) is the apply. Any other `dryRun` value is `400 BAD_REQUEST`. Both phases take the same JSON body ([`ProductEndpoints.Sync.cs`](../../src/Autheris.Api/Endpoints/ProductEndpoints.Sync.cs), at most 4 MiB) and are callable only by an identity with the `DataProductSync` role; the apply additionally refuses a read-only token. In this section `plan` means the dry run and `apply` the writing call. `plan` validates the commit and reports what `apply` would do without writing anything. `apply` writes only the plan that `plan` returned.

**Request fields**

| Field | Type | Meaning |
|---|---|---|
| `commit` | string, required | Commit id, 7 to 64 hexadecimal characters. |
| `files` | array of `{ path, content, symlink }` | The complete repository state of the commit. `*.api.yaml`, `*.api.yml` and `*.openapi.{json,yaml,yml}` files go to the HTTP API side, all other files to the data product side, unless `kind` decides. |
| `kind` | string, optional | `products` (or `data_products`), `http_apis` (or `apis`), or `mixed`. Any other value is `400 BAD_REQUEST`. |
| `repository` | string, optional | Source repository; it scopes retirement and commit ordering. |
| `allowEmpty`, `removeAll`, `retire` | optional | Accept a commit without declarations, retire every data product of the source (`removeAll`, data products only), or retire or deactivate the named items. Retirements and removals are part of the plan hash. |
| `domain` | string, optional | Governance domain of the HTTP API side. |
| `planHash` | string, required for `apply` | The `planHash` of the `plan` response for the same body. Ignored by `plan`. |
| `expectedPlanHash` | string, optional | Alias of `planHash`. When both are sent they must be equal (case-insensitive), otherwise `400 BAD_REQUEST`. |
| `expectedPreviousCommit` | string, optional | Compare-and-set on the last applied commit of the source. An empty string means that no commit has been applied for the source yet. |
| `commitTimestamp` | ISO 8601 timestamp, optional | Rejects the commit when it is older than the last applied commit of the source; stored with the commit head. |
| `parentCommits` | array of strings, optional | Parent commit ids; the last applied commit of the source must be one of them. |

**Response fields (`200`, `plan` and `apply`)**

`commit`, `applied` (`false` for `plan`), `planHash` (lowercase hexadecimal SHA-256), the counts `created`, `changed`, `unchanged`, `retired`, `drift`, `warnings`, and `items[]` with `schema`, `name`, `action` and `reason`. A commit with HTTP APIs only answers with the HTTP API counts (`created`, `updated`, `unchanged`, `deactivated`, `drift`) and `items[]` that also carry `domain` and `sourceName`. A mixed commit answers with the data product fields plus a nested `httpApis` object; its top-level `planHash` is the combined hash of both sides, and that combined value is the one `apply` expects.

**Plan-hash binding.** Every `apply` (data products, HTTP APIs and mixed commits) requires the plan hash. On the data product side the hash covers the commit, the repository, `allowEmpty`, `removeAll`, the retire targets and, per item, the planned action and reason, the stored state the plan was computed against (version, status, definition hash, repository, domain) and the new definition, owner, visibility, limits and column classifications. `apply` recomputes the plan and compares the hashes in constant time. A change to the body or to the stored catalog between `plan` and `apply` therefore rejects the apply; the client plans again and reviews the new plan. `expectedPreviousCommit`, `commitTimestamp` and `parentCommits` are not part of the hash.

**Commit ordering.** The source of a commit is its `repository`; without `repository` the data product side uses one default source and the HTTP API side one source per `sourceName`. Per source the gateway keeps the last applied commit, a sequence number, the last 64 applied commits and the last commit timestamp (see §3.4, item 4). The check runs in `plan` and in `apply`. Re-sending the current head commit is accepted. A commit from the history that has since been superseded (A → B → A) is stale, so a client that derives commit ids from the file content needs an id that is new per change.

**Rejection reasons.** A rejected commit answers `422` with problem `code` `PRODUCT_SYNC_REJECTED` or `HTTP_API_SYNC_REJECTED`, naming the side that rejected the commit (a mixed commit answers `HTTP_API_SYNC_REJECTED` for an HTTP API validation failure and `PRODUCT_SYNC_REJECTED` for the data product side and for the plan-hash checks of the combined plan); the problem extension `reason` carries the reason code (only codes from the tables below and the other closed reason sets, never input-derived text), `fileIndex` carries the index of the offending file when there is one (see §3.4 item 6), `detail` repeats both for humans, and nothing is written. The reasons of the plan-hash binding and the commit ordering:

| Reason | Cause |
|---|---|
| `PLAN_HASH_REQUIRED` | `apply` without `planHash` / `expectedPlanHash`, or with a blank value. |
| `PLAN_HASH_MISMATCH` | The sent hash differs from the hash of the plan `apply` computed (changed body or changed stored state). |
| `STALE_COMMIT` | The commit was applied before and has been superseded for the source, `commitTimestamp` is older than the last applied commit, or `parentCommits` does not contain the last applied commit. |
| `EXPECTED_PREVIOUS_COMMIT_MISMATCH` | `expectedPreviousCommit` differs from the last applied commit, is empty although a commit was applied, or is set although no commit was applied for the source. |
| `COMMIT_INVALID` | `commit`, `expectedPreviousCommit` or an entry of `parentCommits` is not a 7 to 64 character hexadecimal id. |

Other reasons (file, YAML, field and limit validation such as `PATH_INVALID`, `YAML_INVALID`, `FIELD_INVALID`, `EMPTY_COMMIT`, `REPOSITORY_MISMATCH`, `TOO_MANY_RETIREMENTS`) are reported the same way. A procedure declaration (`*.proc.yaml`) that breaks the procedure policy answers `PROCEDURE_POLICY_REJECTED`; a `mode: write` procedure on a PostgreSQL data source answers the dedicated `PROCEDURE_WRITE_DIALECT_UNSUPPORTED`, because write procedure products are supported on SQL Server and Databricks only (the check reads only the configured provider of the data source; a data source that procedures may not use keeps answering `PROCEDURE_POLICY_REJECTED`). Every rejection is audited (`ProductSyncRejected` / `HttpApiSyncRejected`; plan-hash rejections with `phase = "plan_verify"`).

Example: plan, review, then apply with the returned hash.

```bash
PLAN_HASH=$(curl -sS -X POST "$GW/api/v1/products/sync/apply?dryRun=true" -H "Authorization: Bearer $SYNC_TOKEN" \
  -H 'Content-Type: application/json' -d @commit.json | jq -r '.planHash')
jq --arg h "$PLAN_HASH" '. + {planHash: $h}' commit.json > apply.json
curl -sS -X POST "$GW/api/v1/products/sync/apply" -H "Authorization: Bearer $SYNC_TOKEN" \
  -H 'Content-Type: application/json' -d @apply.json
```

---

## 4. Usage Example

```bash
# Register an upstream microservice OpenAPI spec (the body is the OpenAPI JSON document)
curl -X POST "http://localhost:8080/api/v1/governance/catalog/ingest-openapi?domain=logistics&baseUrl=https://shipping.internal.corp/api/v1" \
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
- `Basic`: sends `Authorization: Basic base64(user:password)` (Git sync `auth.type: basic`, or `type: http` with `scheme: basic`). `secretRef` names the password and `auth.username` the user; without `username` the secret must hold `user:password`. The user name is not secret and must not contain `:` or control characters (at most 256 characters); a trailing line break of the secret file is ignored. The credential is built per request and never logged, audited or echoed; a secret that is not usable fails closed. `Basic` is not in the default cross-source `AllowedHttpAuthModes` list and must be listed explicitly for federated WebSQL reads.
- `OAuth2Password`: acquires access tokens with the OAuth2 resource owner password credentials grant (`grant_type=password`) for a technical user (Git sync `auth.type: oauth2_password` only, see section 5.3). The grant is deprecated in OAuth 2.1; use it only for upstream APIs that offer no other flow. Client credentials remain the recommended flow, and the mode is opt-in per source.

### 5.2 OAuth2 Token Acquisition, Caching & Security Rules

- **Credentials & Secret Namespace:** Only `TokenUrl`, `ClientId`, optional `Scope`, `ClientAuthMethod`, and `ExpirySkewSeconds` (default 60s) are stored on `HttpEndpointDescriptor.OAuth2`. The `client_secret` is vaulted exclusively in `IKeyVaultSecretProvider` under the server-managed datasource namespace `datasource:{domain}:` (`DatasourceSecretRefPolicy`) and never appears in descriptors, logs, audit records, or error messages (`SecretScrubber`).
- **Token Cache & Retry:** Access tokens are cached in memory per data source until `expires_in - ExpirySkewSeconds` with single-flight refresh (concurrent reads on a cold cache issue one token request), one forced refresh and retry on upstream HTTP `401` (failing closed on a second `401`), and exponential back-off on token endpoint failures.
- **Egress & SSRF Enforcement:** `TokenUrl` must be an absolute `https://` URL without user info or URI fragment, redirects (`3xx`) on token requests are rejected, and every call passes `EgressUrlPolicy` and `SsrfProtectionHandler`. The token host must either match the upstream data source host or be explicitly listed in `Gateway:Egress:TrustedInternalHosts` with `"OAuth2TokenEndpoints"` in `Gateway:Egress:TrustedIntegrations`.
- **Cross-Source Federation:** `OAuth2ClientCredentials` and `OAuth2Password` are not included in the default `Gateway:WebSql:CrossSource:AllowedHttpAuthModes` list (`None`, `StaticApiKey`, `ClientCredentials`) and must be explicitly listed before federated WebSQL queries may read an OAuth2-authenticated HTTP source.

### 5.3 OAuth2 Password Grant (`oauth2_password`) in Git Sync

A Git-synced `*.api.yaml` selects the password grant with `auth.type: oauth2_password`. Only non-secret settings are part of the definition:

```yaml
sourceName: crm
domain: acme
baseUrl: https://crm.example.com
auth:
  type: oauth2_password
  secretRef: datasource:acme:_gitsync:crm:idp
oauth2:
  tokenUrl: https://crm.example.com/realms/x/protocol/openid-connect/token
  clientId: crm-client
  username: technical-user                 # not secret
  clientAuthMethod: client_secret_post     # client_secret_basic (default) | client_secret_post | none
  scope: crm.read                          # optional
  expirySkewSeconds: 60                    # optional
```

- **Secrets:** `secretRef` names the user password. The client secret of a confidential client is read from the same namespace under the key `<key>-client-secret` (here `datasource:acme:_gitsync:crm:idp-client-secret`, mounted at `/run/secrets/autheris-datasource/acme/crm/idp-client-secret`); with `clientAuthMethod: none` (public client) only `client_id` is sent and no client secret is read. Because Git-sync keys have at most 64 characters, the key of a confidential client's `secretRef` has at most 50. Both references follow the Git-sync namespace rules (`datasource:{domain}:_gitsync:{sourceName}:`).
- **Validation (plan and apply):** plaintext `password`, `clientSecret` / `client_secret`, `refreshToken` or any other secret field anywhere in the file is rejected with `PLAINTEXT_SECRET_FORBIDDEN`; a missing `secretRef` with `SECRET_REF_REQUIRED`; a missing `tokenUrl`, `clientId` or `username`, an unknown `clientAuthMethod`, a disallowed token URL (section 5.2), and `username` on any other auth type with `OAUTH2_INVALID`; a reference outside the source's namespace or a key too long for the derived client secret key with `SECRET_REF_INVALID`. `clientAuthMethod: none` is accepted only for `oauth2_password`. A secret file that is missing at runtime fails closed at token acquisition; no token request is sent without the configured credentials.
- **Token request:** `grant_type=password`, `username`, `password` and the optional `scope`, with client authentication via HTTP Basic, form body (`client_id`, `client_secret`) or `client_id` only. The token is sent upstream as `Authorization: Bearer`.
- **Refresh tokens:** a `refresh_token` returned by the IdP is kept in memory next to the cached access token (never persisted, logged or audited). When the access token expires (or the upstream answers `401`), the gateway first sends `grant_type=refresh_token`; without a new refresh token in the answer the previous one is kept. If the IdP rejects the refresh, the cache entry is dropped and the password grant runs exactly once; if that fails too, the error enters the token endpoint back-off of section 5.2. Egress checks and the redirect ban apply to refresh requests as well.
- **Cache isolation:** cache entries are keyed by data source, auth mode, token URL, client ID, username, secret reference, scope and client authentication method.

### 5.4 Replacing Stored Credentials

Credentials stored by the API paths (registration `datasource:{domain}:{name}:...`, OpenAPI ingestion `datasource:{domain}:apikey|bearer|oauth2:{id}`, access planning `datasource:{domain}:{name}:auth_secret`, and the derived `<ref>-client-secret` of a password grant) are replaced in place through the generic secrets route; the reference, and with it every descriptor, stays unchanged.

```http
PUT /api/v1/catalog/secrets?dryRun=true          (learn the current version: answers exists and etag, never a value)
PUT /api/v1/catalog/secrets
If-Match: "<etag>"

{ "secretRef": "datasource:acme:oauth2:0123456789abcdef0123456789abcdef", "value": "<new client secret>" }
```

- **Who may replace:** the policy of the original write, `OpenApiPublish` for OpenAPI-ingestion references and `GovernanceAdmin` for registration and access-planning references, or a member of the owner group of the governance domain whose name equals the reference's domain (case-insensitive; no, or more than one, such domain, a domain without owner group, or degraded group resolution means no owner). A reference is replaced only through its own path: the stored row must belong to the domain the reference names (`409` otherwise), and the domain must pass `Gateway:DataSources:Allowlist`.
- **Replace only:** these secrets are created by their registration path; without `If-Match` the route answers `409` when the secret exists and `400` otherwise. A stale `If-Match` answers `412`.
- **Rollback:** the replaced value is retained encrypted for 24 hours; `{ "secretRef": "...", "rollback": true }` with `If-Match` restores it (`409` when none is retained).
- **Effect on running sources:** the replacing replica drops its cached value and the OAuth2 tokens and back-offs acquired with the reference at once; every other replica does so on the invalidation message (Redis when enabled) and at the latest after 30 seconds. Declarative HTTP clients apply credentials per request and keep none.
- **Audit and secrecy:** `SECRET_WRITTEN` (`refKind` `registration`, `openApiIngestion` or `accessPlanning`, `action`, `authority` `policy|domainOwner`) is recorded fail closed before the write; no answer, log, audit record or invalidation message carries a value.
- Mounted Git-sync secrets (`_gitsync`) are not stored and cannot be written through the route; update the mounted file instead (operations runbook 10.1).
