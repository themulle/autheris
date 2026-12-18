# F-EXT-02: HTTP Plugin Tables (Declaration, Arguments & Sample Plugin)

**Components:** [`IHttpDataSourcePlugin.cs`](../../src/Autheris.Application/Plugins/IHttpDataSourcePlugin.cs), [`PluginTableDefinition.cs`](../../src/Autheris.Application/Plugins/PluginTableDefinition.cs), [`PluginTableArguments.cs`](../../src/Autheris.Application/Plugins/PluginTableArguments.cs), [`PluginHttpDataSourceExecutor.cs`](../../src/Autheris.Infrastructure/Plugins/PluginHttpDataSourceExecutor.cs), [`HttpApiSyncPluginParser.cs`](../../src/Autheris.Application/Catalog/Sync/HttpApiSyncPluginParser.cs), [`HttpApiSyncPluginTables.cs`](../../src/Autheris.Application/Catalog/Sync/HttpApiSyncPluginTables.cs), [`CatalogApiEndpoints.PluginDefinition.cs`](../../src/Autheris.Api/Endpoints/CatalogApiEndpoints.PluginDefinition.cs), sample [`samples/Autheris.Samples.WeatherPlugin`](../../samples/Autheris.Samples.WeatherPlugin/README.md)

---

## 1. Overview & Problem Statement

An HTTP data source plugin (`IHttpDataSourcePlugin`) is operator-supplied C# code that answers a table read with rows, for upstreams that a
declarative OpenAPI description cannot express (signed requests, multi-step calls, proprietary SDKs). Plugins are loaded from
`Gateway:Plugins:Directory` and pinned by SHA-256 in `Gateway:Plugins:TrustedPluginHashes` (see
[configuration guide 2.11](../configuration-guide.md#211-plugins-isolated-c-connectors) and [F-EXT-01](f-ext-01-generic-plugin-events-and-webhooks.md)).

A **plugin table** is the catalog entry that routes reads to a plugin: data source type `HttpPlugin`, the plugin name, its columns and keys,
and its **call contract**: the operation arguments the plugin accepts, the expected row count, the parallel calls of a join and the
per-call deadline. Plugin tables are declared through Git sync (`kind: plugin`) or the Catalog API (`kind: "plugin"`). Masks, row
policies, consents, classifications and audit apply to plugin rows exactly as to every other table.

---

## 2. Architecture & Component Wiring

| Part | Responsibility |
| :--- | :--- |
| `PluginTableDefinition` | Shared declaration rules (names, types, bounds, primary key); builds the call contract and the columns. Used by Git sync and the Catalog API. |
| Call contract | Stored as the table's `HttpEndpoint` descriptor without transport: `Name` = plugin name, no base URL, path, authentication or secret. Arguments are query-located parameters (an array argument has type `array` and its item type in `Format`); `ExpectedRows`, `MaxConcurrentRequests` (= `maxConcurrentCalls`), `Timeout` (= `timeoutSeconds`). |
| `HttpApiSyncPluginParser` / `HttpApiSyncPluginTables` | Parse `kind: plugin` files and reconcile them like declarative HTTP tables (create, update, unchanged, deactivate, retire, drift, plan hash). |
| `CatalogApiEndpoints.PutPluginDefinitionAsync` | `kind: "plugin"` of `PUT /api/v1/catalog/datasets/{datasetId}/definition`, with `?dryRun=true`. |
| `PluginTableArguments` | Binds the arguments of a call: only declared arguments, typed and validated. |
| `PluginHttpDataSourceExecutor` | Resolves the plugin, binds the arguments and calls `ExecuteAsync` with the SSRF-protected `IHttpClientFactory`. |

A plugin table without a call contract (written directly into the governance database before plugin tables could be declared) keeps
receiving its arguments unchanged.

---

## 3. Configuration & Usage

### 3.1 Git sync (`*.api.yaml`, `kind: plugin`)

A plugin declaration is a single `*.api.yaml` file without an OpenAPI specification. It is submitted with the other Git sync files
(`POST /api/v1/products/sync/apply`, plan with `?dryRun=true`).

```yaml
kind: plugin                    # default "http" (paired OpenAPI file)
sourceName: weather             # ownership scope, as for HTTP sources
domain: weather                 # optional, default "default"
schema: ext                     # optional, default sourceName
plugin: SampleWeatherPlugin     # default plugin of the tables
tags: [weather]
tables:
  forecast:
    plugin: SampleWeatherPlugin # optional per-table plugin
    description: Hourly temperature forecast per city
    expectedRows: 24            # 1 .. 1,000,000
    maxConcurrentCalls: 4       # 1 .. 16, default 4
    timeoutSeconds: 10          # 1 .. 120, default 30
    primaryKey: [city, hour]
    columns:
      - { name: city, type: string }
      - { name: hour, type: integer }
      - { name: temperature, type: number, description: Celsius }
      - { name: reporter, type: string, sensitive: true }
    arguments:
      - { name: city, type: string }
      - { name: cities, type: string, array: true }
      - { name: days, type: integer, required: true }
removeAll: false                # true deactivates all tables of the source when `tables` is empty
```

| Key | Rule |
| :--- | :--- |
| Root keys | `kind`, `sourceName`, `domain`, `schema`, `plugin`, `tags`, `tables`, `removeAll`. Transport keys (`baseUrl`, `auth`, `oauth2`, `secretRef`, `defaultPagination`) are unknown keys; plaintext secret keys are refused as for HTTP sources. |
| Table name | `^[a-z][a-z0-9_]{0,62}$`, unique per file. |
| Column | `name` (`^[A-Za-z_][A-Za-z0-9_]{0,62}$`, unique), `type` (`string`, `integer`, `int32`, `int64`, `number`, `float`, `double`, `boolean`, `date`, `date-time`, `uuid`), optional `description`, `sensitive` (PII classification, like `x-sensitive` of an OpenAPI property). At most 256 columns. |
| Argument | `name` (same grammar, unique, not `limit`, `offset` or a reserved tenant/role name), `type` (`string`, `integer`, `number`, `boolean`, `date`, `date-time`), `required`, `array` (list of `type` values), `description`. At most 32 arguments. |
| `primaryKey` | Declared columns, at most 16. When present it replaces the stored key; when absent the stored key is kept. |
| Plugin | Must be loaded on the instance that plans or applies the commit; otherwise the commit is rejected with `PLUGIN_NOT_LOADED` (also when no plugin manager is available). |

Reconciliation follows declarative HTTP tables: Git-managed plugin tables are created, updated or left unchanged; a table that disappears
from its source is deactivated (plan hash required); `retire` works by source and repository. A table that is not Git-managed, owned by
another repository or deactivated by an administrator is reported as drift. An existing table of the other kind (declarative HTTP vs.
plugin) is reported as drift `DATA_SOURCE_TYPE_DIFFERS` and not changed. Updates go through the governance ratchet: masks,
classifications, required filters, minimum group size and discovery flags are kept; Git owns the plugin name, the call contract, the
columns and (when declared) the primary key. The plan hash covers the data source type, plugin name, arguments, expected rows,
concurrency, deadline, primary key and sensitive columns.

### 3.2 Catalog API

`PUT /api/v1/catalog/datasets/{datasetId}/definition` (policy `GovernanceAdmin`) with `kind: "plugin"`:

```json
{
  "schemaVersion": 1,
  "dataSource": "weather",
  "kind": "plugin",
  "columns": [
    { "name": "city", "nativeType": "string" },
    { "name": "hour", "nativeType": "integer" },
    { "name": "temperature", "nativeType": "number", "description": "Celsius" },
    { "name": "reporter", "nativeType": "string", "sensitive": true }
  ],
  "primaryKey": ["city", "hour"],
  "plugin": {
    "name": "SampleWeatherPlugin",
    "arguments": [
      { "name": "city", "type": "string" },
      { "name": "cities", "type": "string", "array": true },
      { "name": "days", "type": "integer", "required": true }
    ],
    "expectedRows": 24,
    "maxConcurrentCalls": 4,
    "timeoutSeconds": 10
  }
}
```

- `columns[].nativeType` takes the plugin column type; the rules of 3.1 apply. Indexes are not supported.
- `?dryRun=true` validates the definition (including that the plugin is loaded) and answers `status: "VALID"` without writing or
  auditing. `dryRun` on a `table` or `view` definition is refused with `400`.
- The data source must pass the data-source allowlist; no SQL connection is needed.
- A dataset of another kind answers `400`; a Git-managed plugin table answers `409` (change it in the repository).
- A replacement keeps the governance ratchet; the declared columns replace the stored ones.
- Every write is audited as `CatalogKeyDefinitionChanged` with `kind: "plugin"`, the plugin name and the counts (no values).

### 3.3 Arguments at execution

The gateway hands a declared plugin table only its declared arguments, normalized: `string` as `string`, `integer` as `long`, `number`
as `double`, `boolean` as `bool`, `date` as `DateOnly`, `date-time` as `DateTimeOffset`, and an `array` argument as `object[]` of such items.
Undeclared arguments are dropped. A value that does not parse as the declared type, a list for a scalar argument, more than 100 values,
more than 1024 characters or a control character fails the read before the plugin is called; a missing required argument fails with
`HTTP_REQUIRED_ARGUMENT_MISSING`. Messages name the argument, never the value.

Arguments come from the read channel: GraphQL field arguments, WebSQL predicates and join keys (section 5) and the arguments of the REST
data API read.

### 3.4 Writing a plugin

The sample [`samples/Autheris.Samples.WeatherPlugin`](../../samples/Autheris.Samples.WeatherPlugin/README.md) shows the project file, the
plugin class, publishing, the SHA-256 hash for `TrustedPluginHashes`, configuration and the sync declaration. Rules:

- Reference `Autheris.Application` and `Autheris.Domain` of the same release with `Private="false"` and `ExcludeAssets="runtime"`;
  the host provides both ([ADR-021](../adr/ADR-021-in-tree-lockstep-modules.md): no ABI across releases, rebuild per release).
- `Name` is the plugin name a table references. Plugins are created through the host service provider, so constructor parameters
  such as `IConfiguration` are injected.
- Use `PluginExecutionContext.HttpClientFactory` for outbound HTTP: it always returns the SSRF-protected client.
- Return raw rows; row policies, masks, limits and audit are applied by the gateway. Do not put upstream bodies or argument values into
  exception messages.

---

## 4. Security, Zero-Trust & Fail-Closed Behavior

- **Trust:** declaring a table never loads code. The plugin must already be loaded through the trusted plugin directory; an unknown
  plugin is refused at declaration (sync plan and apply, Catalog API including dry-run) and at execution.
- **No transport in declarations:** plugin declarations carry no URL, header, authentication or secret; outbound HTTP of the plugin stays
  on the SSRF-protected client.
- **Argument injection:** only declared, typed and bounded arguments reach the plugin (3.3).
- **Catalog writes:** the Catalog API requires `GovernanceAdmin`; Git sync requires the sync identity; the Catalog API cannot overwrite
  a Git-managed table; every update keeps the governance ratchet and is audited.
- **Row governance:** plugin rows pass the same row-filter, masking and response-size steps as connector rows.
- **Execution limits:** every plugin call runs in a per-plugin bulkhead (16 concurrent calls per gateway instance, circuit after 4
  abandoned calls, 30 s cooldown) with a deadline (`timeoutSeconds`, default 30 s; 30 s for plugin tables without a call contract). A
  refused call (bulkhead or open circuit) answers `HTTP_UPSTREAM_ERROR` with status 503, a deadline overrun 504, any other plugin failure
  502 (or the status of an `HttpRequestException` thrown by the plugin); the plugin's exception message is logged, never returned.

---

## 5. Cross-Source Joins

Declared plugin tables take part in cross-source federation like declarative HTTP tables ([F-DATA-02](f-data-02-governed-websql.md),
[F-GOV-19](f-gov-19-cross-source-graphql-relations.md)) when their plugin is listed in `Gateway:WebSql:CrossSource:AllowedPlugins`:

```json
"WebSql": {
  "CrossSource": {
    "Enabled": true,
    "AllowedPlugins": [ "SampleWeatherPlugin" ]
  }
}
```

- **Opt-in (fail closed):** the list is empty by default. A plugin table whose plugin is not listed, or a plugin table without a call
  contract, is denied in WebSQL exactly as before (the same answer as an unknown table) and refused as a GraphQL cross-source relation
  (`CROSS_SOURCE_RELATION_NOT_ENABLED`); staging re-checks the list before any call.
- **WebSQL:** the plugin table is staged into DuckDB through the plugin executor. Equality and `IN` predicates on an argument are pushed
  down as arguments (`WHERE f.city = 'Berlin'`, `WHERE f.cities IN ('Berlin', 'Köln')` for an `array` argument).
- **Key binding:** a join on an argument (`JOIN weather.ext.forecast f ON f.city = c.city`) binds the governed join keys of the other
  table: one call per distinct key, or batches of up to `min(DynamicKeySet:MaxKeySetBatchSize, 100)` keys for an `array` argument that is
  also a column. Only keys the caller sees in clear are bound (driving key column `Clear`, plugin key column `Clear` when it is a column),
  after row policies and masks of the driving table; rows are attributed to their requested key (a row echoing another key is dropped).
  More than `MaxKeySetKeys` keys or `MaxKeySetBatches` batches fail a required argument with `LIMIT_EXCEEDED` before any call; an optional
  argument falls back to the plain read. Calls run at most `maxConcurrentCalls` at a time. The source-read audit records `keyCount`,
  `batchCount` (calls) and the target column, never key values. The HTTP auth-mode and `CompleteResponse` checks of declarative HTTP
  tables do not apply (no transport is declared).
- **Cost:** a statement over one plugin table is priced at (and delivers at most) `expectedRows`; a key-bound join adds
  `calls * QueryCost:CostPerSingleRowLookup` when the driving table has a row hint (dry-run analysis and admission alike).
- **GraphQL:** declared plugin tables are exposed in the GraphQL catalog schema with their arguments, like declarative HTTP tables, and
  are read through the plugin executor. A cross-source relation to or from a plugin table needs `AllowedPlugins` in addition to the
  relation's `AllowCrossDataSource`; parent keys are bound per key as for declarative HTTP children.
- **OLAP:** the OLAP endpoint ([F-DATA-03](f-data-03-duckdb-olap.md#34-http-plugin-tables)) stages a federated plugin table with the
  same rules: a request that names one is cross-source, needs `Olap` among the cross-source transports, and is staged through the shared
  federated staging (argument pushdown, key binding, key-set bounds, bulkhead, deadline, masks, row policies, source-read audit) within
  the OLAP budgets. Unlisted and undeclared plugin tables are rejected as before.
