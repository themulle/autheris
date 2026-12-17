# Extensions Architecture Overview

This document describes how optional integrations are packaged and loaded next to the Autheris core: the `Autheris.Extensions` project and the runtime modules under `modules/`.

---

## 1. Building blocks

| Part | Location | Purpose |
| :--- | :--- | :--- |
| `Autheris.Extensions` | [`src/Autheris.Extensions`](../../src/Autheris.Extensions) | Data catalog sync orchestration (`DataCatalogSyncService`, `DataCatalogSyncBackgroundService`) and the shared `BoundedHttpContent` helper for bounded outbound reads. It registers no module services. |
| Runtime modules | [`modules/`](../../modules) | Optional features implementing `IAutherisModule` ([`src/Autheris.Modules.Abstractions`](../../src/Autheris.Modules.Abstractions/IAutherisModule.cs)). |

Registration of the extension services is a single call:

```csharp
services.AddGatewayExtensions(gatewayOptions, hostEnvironment);
```

[`ExtensionsServiceCollectionExtensions.cs`](../../src/Autheris.Extensions/ExtensionsServiceCollectionExtensions.cs) registers the shared `SsrfProtectionHandler` for outbound HTTP clients and the data catalog integration. The catalog background sync is only registered when `Gateway:Catalog:Enabled` is `true`. Every `Add*Integration` method is idempotent (`ExtensionRegistration.TryBegin`).

## 2. Runtime modules

Modules are signed assemblies loaded from `Gateway:Modules:Path` according to the ordered allowlist `Gateway:Modules:Enabled` (see [`ModuleLoader`](../../src/Autheris.Api/Hosting/ModuleLoader.cs)). Each module owns one or more configuration sections; configuring a section whose module is not enabled fails startup.

| Module id | Project | Configuration section | Guide |
| :--- | :--- | :--- | :--- |
| `dbt` | [`modules/Autheris.Modules.Dbt`](../../modules/Autheris.Modules.Dbt) | `Gateway:Dbt` | [dbt integration](dbt-integration-guide.md) |
| `lakehouse` | [`modules/Autheris.Modules.Lakehouse`](../../modules/Autheris.Modules.Lakehouse) | `Gateway:Lakehouse` | [Lakehouse](lakehouse-connector-guide.md) |
| `openmetadata` | [`modules/Autheris.Modules.OpenMetadata`](../../modules/Autheris.Modules.OpenMetadata) | `Gateway:OpenMetadata` | [Data catalog](data-catalog-guide.md) |
| `lineage` | [`modules/Autheris.Modules.Lineage`](../../modules/Autheris.Modules.Lineage) | see module | none |
| `events` | [`modules/Autheris.Modules.Events`](../../modules/Autheris.Modules.Events) | see module | none |

Modules register their services in `ConfigureServices` and their HTTP routes in `MapEndpoints` (for example `/api/v1/integrations/dbt/...`). Without the module, its routes answer `404`. The `openmetadata` module also registers the periodic OpenMetadata permission sync (`OpenMetadataSyncBackgroundService`, one replica at a time under the cluster lease `catalog:openmetadata:sync`) when `Gateway:OpenMetadata:Enabled` is `true`.

### Module contract: in-tree and lockstep

Modules are built from this repository and released together with the host ([ADR-021](../adr/ADR-021-in-tree-lockstep-modules.md)). There is no third-party module ABI: modules compile against `Autheris.Modules.Abstractions`, `Autheris.Application` and `Autheris.Domain` of the same commit. The loader therefore accepts a module only when the manifest's `hostVersion` equals the host version exactly (major, minor, patch and pre-release; build metadata is ignored). The manifest field `abstractionsVersion` is still written and covered by the signature, but it is informational and not compared. Every host release, including a patch release, ships rebuilt and re-signed modules.

## 3. Outbound HTTP

Outbound clients of the extensions use `IHttpClientFactory` with the hardened outbound handlers (SSRF protection and the egress allowlist, see [`EgressAllowlist`](../../src/Autheris.Application/Security/EgressAllowlist.cs)). The Lakehouse integration never trusts internal-network exceptions because its target URLs come from producer data.

## 4. OData

OData v4 is served by the core (`/odata/...`, [`ODataEndpoints`](../../src/Autheris.Api/Endpoints/ODataEndpoints.cs)); it is not an extension. See [`f-api-03-odata-openapi.md`](../features/f-api-03-odata-openapi.md).
