# Extensions Architecture Overview

This document describes how optional integrations are packaged and loaded next to the Autheris core: the `Autheris.Extensions` project and the runtime modules under `modules/`.

---

## 1. Building blocks

| Part | Location | Purpose |
| :--- | :--- | :--- |
| `Autheris.Extensions` | [`src/Autheris.Extensions`](../../src/Autheris.Extensions) | Data catalog sync orchestration (`DataCatalogSyncService`, `DataCatalogSyncBackgroundService`), the OpenMetadata background sync registration, and the shared `BoundedHttpContent` helper for bounded outbound reads. |
| Runtime modules | [`modules/`](../../modules) | Optional features implementing `IAutherisModule` ([`src/Autheris.Modules.Abstractions`](../../src/Autheris.Modules.Abstractions/IAutherisModule.cs)). |

Registration of the extension services is a single call:

```csharp
services.AddGatewayExtensions(gatewayOptions, hostEnvironment);
```

[`ExtensionsServiceCollectionExtensions.cs`](../../src/Autheris.Extensions/ExtensionsServiceCollectionExtensions.cs) registers the shared `SsrfProtectionHandler` for outbound HTTP clients, the OpenMetadata sync job and background service when `Gateway:OpenMetadata:Enabled` is `true`, and the data catalog integration. The catalog background sync is only registered when `Gateway:Catalog:Enabled` is `true`. Every `Add*Integration` method is idempotent (`ExtensionRegistration.TryBegin`).

## 2. Runtime modules

Modules are signed assemblies loaded from `Gateway:Modules:Path` according to the ordered allowlist `Gateway:Modules:Enabled` (see [`ModuleLoader`](../../src/Autheris.Api/Hosting/ModuleLoader.cs)). Each module owns one or more configuration sections; configuring a section whose module is not enabled fails startup.

| Module id | Project | Configuration section | Guide |
| :--- | :--- | :--- | :--- |
| `dbt` | [`modules/Autheris.Modules.Dbt`](../../modules/Autheris.Modules.Dbt) | `Gateway:Dbt` | [dbt integration](dbt-integration-guide.md) |
| `lakehouse` | [`modules/Autheris.Modules.Lakehouse`](../../modules/Autheris.Modules.Lakehouse) | `Gateway:Lakehouse` | [Lakehouse](lakehouse-connector-guide.md) |
| `openmetadata` | [`modules/Autheris.Modules.OpenMetadata`](../../modules/Autheris.Modules.OpenMetadata) | `Gateway:OpenMetadata` | [Data catalog](data-catalog-guide.md) |
| `lineage` | [`modules/Autheris.Modules.Lineage`](../../modules/Autheris.Modules.Lineage) | see module | none |
| `events` | [`modules/Autheris.Modules.Events`](../../modules/Autheris.Modules.Events) | see module | none |

Modules register their services in `ConfigureServices` and their HTTP routes in `MapEndpoints` (for example `/api/v1/integrations/dbt/...`). Without the module, its routes answer `404`.

## 3. Outbound HTTP

Outbound clients of the extensions use `IHttpClientFactory` with the hardened outbound handlers (SSRF protection and the egress allowlist, see [`EgressAllowlist`](../../src/Autheris.Application/Security/EgressAllowlist.cs)). The Lakehouse integration never trusts internal-network exceptions because its target URLs come from producer data.

## 4. OData

OData v4 is served by the core (`/odata/...`, [`ODataEndpoints`](../../src/Autheris.Api/Endpoints/ODataEndpoints.cs)); it is not an extension. See [`f-api-03-odata-openapi.md`](../features/f-api-03-odata-openapi.md).
