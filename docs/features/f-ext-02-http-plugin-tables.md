# F-EXT-02: HTTP Plugin Tables (Declaration, Arguments & Sample Plugin)

**Components:** [`IHttpDataSourcePlugin.cs`](../../src/Autheris.Application/Plugins/IHttpDataSourcePlugin.cs), [`PluginTableDefinition.cs`](../../src/Autheris.Application/Plugins/PluginTableDefinition.cs), [`PluginTableArguments.cs`](../../src/Autheris.Application/Plugins/PluginTableArguments.cs), [`PluginTableConfiguration.cs`](../../src/Autheris.Application/Plugins/PluginTableConfiguration.cs), [`ScopedPluginSecrets.cs`](../../src/Autheris.Infrastructure/Plugins/ScopedPluginSecrets.cs), [`PluginActivator.cs`](../../src/Autheris.Infrastructure/Plugins/PluginActivator.cs), [`SecretEndpoints.cs`](../../src/Autheris.Api/Endpoints/SecretEndpoints.cs), [`DefaultEnvironmentSecretProvider.PluginStore.cs`](../../src/Autheris.Infrastructure/Security/DefaultEnvironmentSecretProvider.PluginStore.cs), [`PluginHttpDataSourceExecutor.cs`](../../src/Autheris.Infrastructure/Plugins/PluginHttpDataSourceExecutor.cs), [`HttpApiSyncPluginParser.cs`](../../src/Autheris.Application/Catalog/Sync/HttpApiSyncPluginParser.cs), [`HttpApiSyncPluginTables.cs`](../../src/Autheris.Application/Catalog/Sync/HttpApiSyncPluginTables.cs), [`CatalogApiEndpoints.PluginDefinition.cs`](../../src/Autheris.Api/Endpoints/CatalogApiEndpoints.PluginDefinition.cs), sample [`samples/Autheris.Samples.WeatherPlugin`](../../samples/Autheris.Samples.WeatherPlugin/README.md)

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
| Call contract | Stored as the table's `HttpEndpoint` descriptor without transport: `Name` = plugin name, no base URL, path or authentication. Arguments are query-located parameters (an array argument has type `array` and its item type in `Format`); `ExpectedRows`, `MaxConcurrentRequests` (= `maxConcurrentCalls`), `Timeout` (= `timeoutSeconds`), `PluginSettings` (merged settings) and `PluginSecretRefs` (secret names to references, never values). |
| `PluginTableConfiguration` | Rules of settings and secret references (section 3.4), shared by Git sync and the Catalog API. |
| `ScopedPluginSecrets` | The per-call `IPluginSecrets` of `PluginExecutionContext.Secrets`. |
| `PluginActivator` | Creates plugin types with their own configuration section and the allow-listed plugin services (section 3.5). |
| `HttpApiSyncPluginParser` / `HttpApiSyncPluginTables` | Parse `kind: plugin` files and reconcile them like declarative HTTP tables (create, update, unchanged, deactivate, retire, drift, plan hash). |
| `CatalogApiEndpoints.PutPluginDefinitionAsync` | `kind: "plugin"` of `PUT /api/v1/catalog/datasets/{datasetId}/definition`, with `?dryRun=true`. |
| `PluginTableArguments` | Binds the arguments of a call: only declared arguments, typed and validated. |
| `PluginHttpDataSourceExecutor` | Resolves the plugin, binds the arguments and calls `ExecuteAsync` with the SSRF-protected `IHttpClientFactory`, the declared settings and the scoped secrets. |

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
settings:                       # optional, non-secret (section 3.4)
  baseUrl: https://weather.example.com
secrets:                        # optional, references only (section 3.4)
  apiKey: datasource:weather:_plugin:weather:apikey
tags: [weather]
tables:
  forecast:
    plugin: SampleWeatherPlugin # optional per-table plugin
    description: Hourly temperature forecast per city
    settings: { units: metric } # optional, overrides source settings with the same key
    secrets: {}                 # optional, overrides source secrets with the same name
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
| Root keys | `kind`, `sourceName`, `domain`, `schema`, `plugin`, `settings`, `secrets`, `tags`, `tables`, `removeAll`. Transport keys (`baseUrl`, `auth`, `oauth2`, `secretRef`, `defaultPagination`) are unknown root keys (a base URL the plugin needs is a plain setting); plaintext secret keys are refused as for HTTP sources (names under `secrets` are exempt, their values must be references). |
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
columns, the settings, the secret references and (when declared) the primary key. The plan hash covers the data source type, plugin
name, arguments, expected rows, concurrency, deadline, primary key, sensitive columns and, when declared, the settings and secret
references (references only).

**Declared governance (#1940).** A plugin table takes the governance keys of declarative HTTP tables ([F-API-04 §3.3 item 5](f-api-04-openapi-ingestion.md)),
through the same code path and with the same rules (governance role of the sync identity, tighten only, consent manifest rules and
four-eyes rule, plan hash, atomicity, audit): `owner`, `classification` and `consent` on the table, and `classification`, `pii` and
`maskingRule` inline on a column of the `columns` list. The table `description` stays the plugin table description.

```yaml
tables:
  forecast:
    owner: S-1-5-21-1000-WEATHER-OWNERS
    classification: internal
    columns:
      - { name: reporter, type: string, pii: true, maskingRule: redact, classification: confidential }
    consent:
      - { granteeType: group, granteeRef: S-1-5-21-1000-PLANNERS, effect: Allow, validUntil: "2027-06-30T00:00:00Z", description: Capacity planning reads the forecast daily }
```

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
    "timeoutSeconds": 10,
    "settings": { "baseUrl": "https://weather.example.com", "retries": 3 }
  }
}
```

- `columns[].nativeType` takes the plugin column type; the rules of 3.1 apply. Indexes are not supported.
- `?dryRun=true` validates the definition (including that the plugin is loaded) and answers `status: "VALID"` without writing or
  auditing. `dryRun` on a `table` or `view` definition is refused with `400`.
- The data source must pass the data-source allowlist; no SQL connection is needed.
- A dataset of another kind answers `400`; a Git-managed plugin table answers `409` (change it in the repository).
- A replacement keeps the governance ratchet, merged with the stored state inside the write transaction; the declared columns replace the
  stored ones. Display names, localized texts, roles and custom meta of a column that stays are kept.
- A definition (this kind and `table`/`view`) that would remove a column carrying a classification (global or local scope) or a mask
  override answers `409` and lists the columns. Setting `acknowledgeProtectionRemoval: true` allows the removal; the audit entry then lists
  the removed protections (`removedProtections`).
- `plugin.settings` follows section 3.4; values are JSON scalars (numbers and booleans are stored as their JSON text, `null` as empty).
  `plugin.secrets` is refused with `400`: plugin secrets are declared through Git sync only, so an API caller can never bind the
  operator-mounted credentials of a source.
- Every write is audited as `CatalogKeyDefinitionChanged` with `kind: "plugin"`, the plugin name and the counts (no values).

### 3.3 Arguments at execution

The gateway hands a declared plugin table only its declared arguments, normalized: `string` as `string`, `integer` as `long`, `number`
as `double`, `boolean` as `bool`, `date` as `DateOnly`, `date-time` as `DateTimeOffset`, and an `array` argument as `object[]` of such items.
Undeclared arguments are dropped. A value that does not parse as the declared type, a list for a scalar argument, more than 100 values,
more than 1024 characters or a control character fails the read before the plugin is called; a missing required argument fails with
`HTTP_REQUIRED_ARGUMENT_MISSING`. Messages name the argument, never the value.

Arguments come from the read channel: GraphQL field arguments, WebSQL predicates and join keys (section 5) and the arguments of the REST
data API read.

### 3.4 Settings and scoped secrets

**Settings** are non-secret scalar values handed to the plugin as `PluginExecutionContext.Settings` (read-only, case-insensitive keys,
string values; YAML scalars as written). Source-level `settings` and the table's `settings` are merged per table, the table winning per key.

| Rule | Value |
| :--- | :--- |
| Key | `^[A-Za-z][A-Za-z0-9_.-]{0,63}$`, unique (case-insensitive) |
| Count | at most 32 per table after merging |
| Value | scalar, at most 1024 characters, no control characters |
| Plaintext secrets | a key naming a credential (`password`, `token`, `apiKey`, `clientSecret`, `connectionString`, or ending in `Password`, `Secret`, `ApiKey`, `PrivateKey`, ...) or a value shaped like one (bearer or basic token, JWT, URL with credentials, `password=...`, AWS access key, a `datasource:` reference) is refused: Git sync `PLAINTEXT_SECRET_FORBIDDEN`, Catalog API `400` |

**Secrets** are declared as `secrets: { <name>: <reference> }` (Git sync only, source level and per table, merged like settings; at most
16, names follow the key grammar). A reference must lie in one of the two plugin namespaces of the declaring source:

```text
datasource:{domain}:_plugin:{sourceName}:{key}        mounted file (operator-provisioned)
datasource:{domain}:_pluginstore:{sourceName}:{key}   server-managed row (uploaded through the API, replaceable)
key: ^[a-z0-9][a-z0-9_-]{0,63}$ (lower case)
```

- **Mounted file (`_plugin`):** provisioned by the operator as a file at
  `{secrets directory}/autheris-datasource/{domain}/_plugin/{sourceName}/{key}` (default `/run/secrets/autheris-datasource/...`; same
  file rules as Git-sync secrets, see operations runbook 10.1: lower case, at most 16 KiB, not empty, trailing line breaks trimmed, links
  must stay inside the mount). The file is read on every resolution (no cache), so a Kubernetes Secret update (atomic swap of the
  `..data` link) takes effect without a restart.
- **Server-managed row (`_pluginstore`):** stored encrypted in the governance table `datasource_secrets` with the same AES-256-GCM
  scheme, key-encryption key (`datasource-secret-kek`) and reference-bound authenticated data as every datasource secret (runbook 10.1).
  It is written only through the secrets route (section 3.4.1) and can be replaced in place or rolled back. Each replica caches a
  resolved value for at most 30 seconds; a replacement is announced to every replica (Redis when enabled), which drop their entry at
  once, and the 30-second bound covers a lost announcement.

The two namespaces use different segments, so a mounted file and a stored row can never shadow each other, and neither can reach a
declarative HTTP source's secrets (`_gitsync`) or server-managed datasource secrets. A reference into another source, another domain, the
Git-sync namespace of HTTP sources (`_gitsync`), a server-managed datasource secret or an operator configuration key is refused with
`SECRET_REF_INVALID`; the message names the secret name, never the reference. `_plugin` references can never be written at runtime and
cannot be bound by any API registration path, and declarative HTTP sources cannot reference them (their namespace is `_gitsync`):
credentials of a declarative HTTP source are bound to its base URL, while plugin code chooses the destination itself, so the two sets stay
apart. A domain or source name with characters outside `[a-z0-9_-]` cannot hold plugin secrets.

At execution the plugin reads `context.Secrets.Get("<name>")` (UTF-8 text without trailing line break), `GetBytes`, `TryGet`,
`Contains` or `Names`. Only names declared for the table resolve. Every reference is re-checked against the table's own domain and Git
source before it is read, so a table that is not Git-managed, or a stored reference outside its namespace, never resolves. An undeclared
name, a missing or unreadable file throws `PluginSecretUnavailableException` (the message names the secret name only); unhandled, the
gateway answers the fixed `HTTP_UPSTREAM_ERROR` 502. Secret values are resolved per call, never logged, audited, cached by the accessor,
returned or part of `ToString`.

#### 3.4.1 Uploading and replacing server-managed plugin secrets

Server-managed secrets are written through one generic route, `PUT /api/v1/catalog/secrets` (authenticated; body at most 64 KiB). The
write privilege is decided per reference kind (owner path). Server-managed plugin secrets
(`datasource:{domain}:_pluginstore:{sourceName}:{key}`) need `GovernanceAdmin` and are the only kind the route creates. The same route
replaces and rolls back the other stored datasource secrets (registration, OpenAPI ingestion, access planning; F-API-04 section 5.4 and
operations runbook 10.1).

```http
PUT /api/v1/catalog/secrets
Content-Type: application/json
If-Match: "3f2a..."                      (only to replace; omit to create)

{ "secretRef": "datasource:weather:_pluginstore:meteo:apikey", "value": "<api key>" }
```

| Case | Answer |
| :--- | :--- |
| Created (no `If-Match`, the secret does not exist) | `200` `{ secretRef, kind: "pluginStore", action: "create", etag, status: "SAVED" }`, header `ETag` |
| Replaced (`If-Match` equals the current version) | `200` `{ secretRef, kind: "pluginStore", action: "replace", etag, status: "SAVED" }`, header `ETag` |
| Rolled back (`"rollback": true`, no `value`, `If-Match` equals the current version) | `200` `{ ..., action: "rollback", etag }`: the retained previous value is current again |
| Rollback without `If-Match` | `428 PRECONDITION_REQUIRED` |
| Rollback, but no previous value is retained (never replaced, or older than 24 hours) | `409 CONFLICT` |
| Create, but the secret exists | `409 CONFLICT` |
| Replace, but the secret is missing or `If-Match` is stale | `412 PRECONDITION_FAILED` |
| `?dryRun=true` | `200` `{ kind, exists, etag, previousRetainedUntil, status: "VALID" }` after the same checks (and the `ETag` header when the secret exists); nothing written or audited |
| A reference of an unsupported kind (mounted `_plugin` or `_gitsync` files, anything outside `datasource:`), a domain outside `Gateway:DataSources:Allowlist`, a value that is empty or larger than 16 KiB (UTF-8), a weak or multiple `If-Match` | `400` (the message never echoes the reference or value) |
| Caller without the policy of the reference kind (`GovernanceAdmin` for plugin secrets) | `403`, before any store access |
| No usable key-encryption key or store failure | `503` "Datasource secret storage is unavailable." |

To learn the current version before a replace, send the write with `?dryRun=true`: the answer carries `exists` and `etag` and never a
value. The ETag is a digest of the stored ciphertext (a fresh nonce per write), not of the value.

- **Write-only:** no answer, log or audit record carries the value.
- **Audit (fail closed):** every write records `SECRET_WRITTEN` (reference, `refKind`, `action` `create|replace|rollback`, `authority`;
  decision `ALLOW`) before the row is written; if the audit sink fails, nothing is written. A write that loses a race after its audit
  record is recorded again with decision `DENY`.
- **Rotation:** replace the value in place with `If-Match` (optimistic concurrency); the declaration and the reference stay unchanged.
  The replaced value is retained (encrypted) for 24 hours and can be restored with `"rollback": true`; afterwards it is purged. A
  versioned key (`apikey-2027`) plus a declaration change also works and keeps the old value until the commit is applied. Mounted
  secrets are rotated by updating the file (no `subPath` mount, see runbook 10.1).

### 3.5 Plugin configuration and services

A plugin type (data source plugin, event listener, action handler) is created with a restricted service provider. It offers:

| Service | Value |
| :--- | :--- |
| `IConfiguration` | a detached copy of `Gateway:Plugins:Settings:<Name>` (empty when absent), where `<Name>` is `IHttpDataSourcePlugin.Name`, `IPluginActionHandler.ActionName` or, for a pure event listener, the type name; keys are relative (`Gateway:Plugins:Settings:SampleWeatherPlugin:BaseUrl` is `configuration["BaseUrl"]`) |
| `ILoggerFactory`, `ILogger<T>` | the host logging |
| `IHttpClientFactory` | the SSRF-protected client (any client name) |
| `TimeProvider` | the host time provider |
| `IServiceProvider` | the restricted provider itself |

Nothing else resolves: not the host configuration, not `IKeyVaultSecretProvider`, not options or other host services. Because the name is
known only after construction, a type whose section exists is constructed twice (once to read its name, once with its section);
constructors must be free of side effects. A constructor that cannot be satisfied falls back to the parameterless constructor (a warning
names the type); without one the type is not loaded.

`Gateway:Plugins:AllowHostServices` (default `false`) is a deprecated compatibility switch for plugins written before #1935: when `true`
plugins are created through the host service provider as before (full configuration, unrestricted secret provider) and every plugin load
logs a warning. Migrate by reading configuration from the plugin section and credentials from declared secrets, then remove the switch.
`Gateway:Plugins:Settings` is operator configuration: a value placed there reaches every table of that plugin; per-source values and
credentials belong into the declaration.

### 3.6 Writing a plugin

The sample [`samples/Autheris.Samples.WeatherPlugin`](../../samples/Autheris.Samples.WeatherPlugin/README.md) shows the project file, the
plugin class, publishing, the SHA-256 hash for `TrustedPluginHashes`, configuration and the sync declaration. Rules:

- Reference `Autheris.Application` and `Autheris.Domain` of the same release with `Private="false"` and `ExcludeAssets="runtime"`;
  the host provides both ([ADR-021](../adr/ADR-021-in-tree-lockstep-modules.md): no ABI across releases, rebuild per release).
- `Name` is the plugin name a table references. Constructor parameters are limited to the plugin services of section 3.5; an
  `IConfiguration` parameter receives the plugin's own section `Gateway:Plugins:Settings:<Name>`.
- Read per-source values from `PluginExecutionContext.Settings` and credentials from `PluginExecutionContext.Secrets` (section 3.4); one
  plugin can then serve several sources with different upstreams and credentials (the sample declares two).
- Use `PluginExecutionContext.HttpClientFactory` for outbound HTTP: it always returns the SSRF-protected client.
- Return raw rows in a fixed order where the upstream has one: pages follow the order of the rows
  ([F-GOV-21](f-gov-21-declared-table-keys-and-read-ordering.md#54-http-plugin-and-lakehouse-tables)).
- Row policies, masks, limits and audit are applied by the gateway. Do not put upstream bodies or argument values into
  exception messages.

---

## 4. Security, Zero-Trust & Fail-Closed Behavior

- **Trust:** declaring a table never loads code. The plugin must already be loaded through the trusted plugin directory; an unknown
  plugin is refused at declaration (sync plan and apply, Catalog API including dry-run) and at execution.
- **No transport in declarations:** plugin declarations carry no authentication mode, header or plaintext secret; a base URL is a plain
  setting the plugin interprets. Outbound HTTP of the plugin stays on the SSRF-protected client.
- **Least privilege for plugin code (#1935):** a plugin receives its own configuration section and the secrets declared for the table it
  serves, nothing else of the host's configuration or secret store (sections 3.4, 3.5). This is a contract, not a sandbox: plugin code
  runs in-process with full trust, so trust still rests on hash pinning in `TrustedPluginHashes`.
- **Argument injection:** only declared, typed and bounded arguments reach the plugin (3.3).
- **Catalog writes:** the Catalog API requires `GovernanceAdmin`; Git sync requires the sync identity; the Catalog API cannot overwrite
  a Git-managed table; every update keeps the governance ratchet and is audited.
- **Row governance:** plugin rows pass the same row-filter, masking and response-size steps as connector rows.
- **Execution limits:** every plugin call runs in a per-plugin bulkhead (16 concurrent calls per gateway instance, circuit after 4
  abandoned calls, 30 s cooldown) with a deadline (`timeoutSeconds`, default 30 s; 30 s for plugin tables without a call contract). A
  refused call (bulkhead or open circuit) answers `HTTP_UPSTREAM_ERROR` with status 503, a deadline overrun 504, any other plugin failure
  502 (or the status of an `HttpRequestException` thrown by the plugin); the plugin's exception message is logged, never returned.

---

### 4.1 Several replicas

- **Plugin binaries:** every replica loads plugins from its own `Gateway:Plugins:Directory`; the DLLs and `TrustedPluginHashes` must be
  identical on every pod (bake them into the image or mount a read-only volume). A replica without the plugin answers plugin tables with
  an error and refuses their declaration.
- **Declarations:** Git-sync plan and apply (and the Catalog API, including dry run) check that the plugin is loaded on the replica that
  serves the request; with identical images this holds on every replica.
- **Secrets:** mounted plugin secrets must be mounted on every replica; server-managed plugin secrets live in the governance database and
  are visible to every replica, which must all use the same `datasource-secret-kek`; a replaced value is announced to every replica
  through the shared event bus (Redis when enabled) and served by every replica within 30 seconds even when the announcement is lost
  (per-replica cache bound).
- **Limits:** the per-plugin bulkhead (16 concurrent calls, circuit after abandoned calls) and `maxConcurrentCalls` count per replica; the
  cluster-wide ceiling is the value times the replica count.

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
