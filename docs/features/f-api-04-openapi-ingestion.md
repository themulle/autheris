# F-API-04: Upstream Web API & Microservice Ingestion via OpenAPI

**Components:** [`GovernanceEndpoints.cs`](../../src/Autheris.Api/Endpoints/GovernanceEndpoints.cs), [`IOpenApiIngestionUseCase.cs`](../../src/Autheris.Application/Governance/IOpenApiIngestionUseCase.cs), [`OpenApiIngestionUseCase.cs`](../../src/Autheris.Application/Governance/OpenApiIngestionUseCase.cs), [`IOpenApiIngestionService.cs`](../../src/Autheris.Application/Catalog/Interfaces/IOpenApiIngestionService.cs), [`OpenApiIngestionService.cs`](../../src/Autheris.Application/Catalog/Services/OpenApiIngestionService.cs)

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
