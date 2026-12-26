# Configuration Guide – GraphQL Enterprise Gateway

This guide is a complete, field-tested reference of all configuration options of the **GraphQL Enterprise Gateway**, including validation rules, security invariants, environment variables, Kubernetes configuration and profiles (development vs. production).

An automatically generated, complete reference of all bound configuration keys is available in the [Configuration Reference](reference/configuration.md).

---

## 1. Configuration Architecture

The configuration is based on the .NET 11 options pattern (`IOptions<GatewayOptions>`) with strict validation at application startup (**fail-fast** via `ValidateOnStart()`).

### 1.1 Hierarchy & Load Order
Configuration values are evaluated in the following priority (later sources override earlier ones):
1. **`appsettings.json`**: Base configuration for default settings.
2. **`appsettings.{Environment}.json`**: Environment-specific overrides (e.g. `appsettings.Development.json` or `appsettings.Production.json`).
3. **Environment variables**: Container and host configuration (syntax: double underscores `Gateway__Section__Property`).
4. **Secrets provider**: `*KeyVaultRef` and `*Ref` options hold secret *names*. `DefaultEnvironmentSecretProvider` resolves `file:/run/secrets/<name>` from a mounted file (only a non-empty regular file inside the secrets directory, also after resolving links; a FIFO, socket, device or empty or whitespace-only file is refused as missing) and every other name from configuration or environment variables (also upper-cased with `:` -> `__` and `-` -> `_`; for an `https://<vault>.vault.azure.net/secrets/<name>` URI only `<name>` is used). No Key Vault, KMS or HSM is contacted; an external vault needs a custom `IKeyVaultSecretProvider`.

### 1.2 Startup Validation & Security Invariants
When the host starts (`Program.cs`), `GatewayServiceCollectionExtensions.AddGatewayOptions` performs recursive DataAnnotation and semantic security checks. If a condition fails, the startup process aborts immediately with a `ValidationException`:

| Rule ID | Check | Failure condition |
| :--- | :--- | :--- |
| **NF-HA-01a** | `ShutdownTimeoutSeconds >= QueryTimeoutSeconds + 10` | Shutdown must have at least 10 seconds more buffer than the longest query timeout. |
| **NF-HA-01b** | `TerminationGracePeriodSeconds >= DrainDelaySeconds + ShutdownTimeoutSeconds + 10` | The kubelet grace period must cover the entire drain and shutdown cycle. |
| **NF-SEC-01** | `environment.IsDevelopment() \|\| !Authentication.EnableTestAuthHandler` | The `TestAuthHandler` (header-based SID impersonation) is **strictly forbidden** outside `Development`. |
| **NF-SEC-03** | Outside Development: `!string.IsNullOrWhiteSpace(HmacSecretKeyVaultRef)` and not equal to the test defaults | HMAC salts must come from a secure secret store in staging/production. |
| **NF-SEC-04** | Outside Development: BasicAuth users must use the salted PBKDF2 format (`$pbkdf2$...`) | Plaintext and unsalted SHA-256 passwords are forbidden in staging/production and are rejected at runtime with `401 Unauthorized`. |
| **R-DEP-2** | Outside Development: Secret keys (`DataMasking.HmacSecretKeyVaultRef`, `GovernanceDb.AuditHmacKeyVaultRef`, `Authentication.ForwardAuth.SharedSecret`) must be at least 32 bytes in UTF-8 representation | Cryptographic keys shorter than 32 UTF-8 bytes are rejected fail-closed during startup validation. |
| **R-API-1** | Outside Development: all `DANGER:` bypass flags strictly prohibited; ITSM webhooks are verified with per-instance secrets only | Any `DANGER:` flag causes an immediate `ValidationException` process startup crash outside `Development`. |

> [!IMPORTANT]
> **Secret Key Format and Requirements (R-DEP-2 & Arch 6)**:
> Startup and runtime validation checks the **UTF-8 byte count** of the resolved secret text string (`byteCount >= 32`).
> - **Entropy Warning**: A string of 32 hexadecimal characters (`[0-9a-fA-F]{32}`) occupies 32 ASCII/UTF-8 bytes, but represents only **16 bytes (128 bits) of cryptographic entropy**, which is insufficient for production HMAC master and audit keys.
> - **Recommended Practice**: Provide secrets as Base64-encoded strings representing at least **32 cryptographically random bytes** (256 bits of raw entropy, yielding >= 44 Base64 ASCII characters) or generate at least 32 raw random characters.

---

## 2. Complete Reference of the Configuration Sections (`Gateway:*`)

All gateway-specific options live under the root node `"Gateway"`. An automatically generated table of all options and their source files is available in the [Configuration Reference](reference/configuration.md).

### 2.1 `HighAvailability` (High Availability & Graceful Shutdown)

Controls traffic draining during rolling deployments and pod terminations.

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `DrainDelaySeconds` | `int` | `1 .. 30` | `5` | Wait time after the SIGTERM signal arrives before active connections are closed (lets the K8s endpoints controller propagate the unready state). |
| `QueryTimeoutSeconds` | `int` | `5 .. 120` | `30` | Maximum permitted execution time of a GraphQL request. |
| `ShutdownTimeoutSeconds` | `int` | `10 .. 180` | `40` | Maximum time granted to active requests to finish normally. |
| `TerminationGracePeriodSeconds` | `int` | `20 .. 300` | `60` | Kubelet pod grace period corridor that avoids an abrupt SIGKILL. |

The Helm chart renders these four keys as `Gateway__HighAvailability__*` from `gateway.drainDelaySeconds`, `gateway.shutdownTimeoutSeconds`, `gateway.queryTimeoutSeconds` and `terminationGracePeriodSeconds`. The chart default `gateway.queryTimeoutSeconds` is 20 (the application default is 30). The chart renders only values inside the ranges above and enforces the stricter NF-HA-01b `TerminationGracePeriodSeconds >= 2 * DrainDelaySeconds + ShutdownTimeoutSeconds + 10`, because the `preStop` sleep also consumes the drain time; the render fails otherwise. See [f-ops-02](features/f-ops-02-high-availability-kubernetes-helm.md) section 5.2.

```json
"HighAvailability": {
  "DrainDelaySeconds": 5,
  "QueryTimeoutSeconds": 30,
  "ShutdownTimeoutSeconds": 40,
  "TerminationGracePeriodSeconds": 60
}
```

---

### 2.2 `Authentication` (Multi-Protocol Identity, ForwardAuth & Kerberos)

The gateway supports a flexible, multi-track authentication concept with automatic protocol selection (**Smart Dynamic Scheme Selector**). It combines Kubernetes Ingress ForwardAuth, Microsoft Entra ID (Azure AD), AD FS, HTTP Basic Authentication and Windows Kerberos.

#### 2.2.1 Base Settings & Kerberos / Negotiate

Inbound Kerberos/Negotiate authentication is **experimental**: it is not tested end to end (no KDC-backed integration test).

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Domain` | `string` | Valid FQDN | `"CORP.LOCAL"` | Active Directory domain. |
| `ServicePrincipalName` | `string` | SPN format | `"HTTP/gql-gateway.corp.local"` | Kerberos service principal name for SPNEGO/Negotiate. |
| `RequireKerberosOnly` | `bool` | `true \| false` | `true` | Enforces Kerberos: `NTLM` Authorization headers are not routed to Negotiate, and identities authenticated by Negotiate with an authentication type other than Kerberos (e.g. NTLM) are rejected. `PersistNtlmCredentials`/`PersistKerberosCredentials` are always disabled so credentials never carry over on shared upstream connections. |
| `EnableTestAuthHandler` | `bool` | `true \| false` | `false` | Enables the `X-Test-User-Sid` header for simulating identities (**allowed in Development only!**). |

#### 2.2.2 `Authentication.ForwardAuth` (Kubernetes / Traefik Ingress)
When the gateway runs in Kubernetes, authentication can be delegated to the upstream ingress controller (e.g. **Traefik Ingress**) via ForwardAuth (e.g. Authelia, Keycloak Gatekeeper, Authentik, OAuth2-Proxy). Traefik terminates SSL, checks the user session cookie or JWT and forwards the verified identity attributes via HTTP headers:

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Enabled` | `bool` | `true \| false` | `false` | Enables the ForwardAuth authentication scheme. |
| `UserHeader` | `string` | Header name | `"X-Forwarded-User"` | Header carrying the user identifier (user name or user SID). |
| `EmailHeader` | `string` | Header name | `"X-Forwarded-Email"` | Header carrying the user's email address. |
| `GroupsHeader` | `string` | Header name | `"X-Forwarded-Groups"` | Comma-separated list of group SIDs or group names. |
| `RolesHeader` | `string` | Header name | `"X-Forwarded-Roles"` | Comma-separated list of roles (e.g. `GovernanceAdmin,DataOwner`). |
| `SharedSecretHeader` | `string` | Header name | `"X-Forwarded-Secret"` | Header for the pre-shared secret between ingress and gateway. |
| `SharedSecret` | `string` | Secret token | `""` | Pre-Shared Secret for ForwardAuth validation. Outside Development, mandatory if `SharedSecretKeyVaultRef` is unset, and must be at least 32 UTF-8 bytes long (`Encoding.UTF8.GetByteCount >= 32`). Recommended: Base64 string of >= 32 cryptographically random bytes (256 bits). |
| `SharedSecretKeyVaultRef` | `string` | Secret name | `""` | Secret name, resolved from a mounted file (`file:/run/secrets/...`), configuration or environment (see section 1, secrets provider). |
| `RequireTrustedProxy` | `bool` | `true \| false` | `true` | **Zero-Trust**: Requires that requests originate from an IP in `TrustedNetworks` or `TrustedProxies`. |
| `TrustedProxies` | `List<string>` | IP addresses | `[]` | Fixed IP addresses of the trusted Traefik pods / proxies. |
| `TrustedNetworks` | `List<string>` | CIDR blocks | `["127.0.0.1/32", "::1/128"]` | Allowed subnets (e.g. Kubernetes pod CIDR `"10.244.0.0/16"`). |

#### 2.2.3 `Authentication.BasicAuth` (HTTP Basic Authentication & Login API)
Enables direct authentication via `Authorization: Basic <base64>` for GraphQL queries as well as a dedicated endpoint `/api/v1/auth/login`:

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Enabled` | `bool` | `true \| false` | `false` | Enables HTTP Basic Auth and the login endpoint `/api/v1/auth/login`. |
| `Users` | `List<BasicAuthUserConfig>` | Array | `[]` | List of configured user accounts. |
| `Users[].Username` | `string` | Text | `""` | Unique user name for Basic Auth. |
| `Users[].Password` | `string` | PBKDF2 / plaintext | `""` | In production: salted PBKDF2 string in the format `$pbkdf2$<iterations>$<saltBase64>$<hashBase64>`. Plaintext is allowed **in `Development` only**! |
| `Users[].PasswordHashSha256` | `string` | 64-hex SHA256 | `""` | Deprecated unsalted SHA-256 hash (allowed **in `Development` only**; forbidden in production). |
| `Users[].Roles` | `List<string>` | Role array | `[]` | Assigned roles (`DataConsumer`, `DataOwner`, `GovernanceAdmin`). |
| `Users[].UserSid` | `string` | SID format | `""` | Mapped Windows user SID (e.g. `S-1-5-21-CONSUMER-1`). |
| `Users[].GroupSids` | `List<string>` | SID array | `[]` | Mapped Windows group SIDs. |
| `SuccessCacheSeconds` | `int` | `>= 0` | `30` | Lifetime of a verified-credential marker; spares the password hash on repeated requests. `0` disables it. |
| `MarkerKeyRef` | `string?` | Secret reference | `null` | Secret (via the key vault secret provider) that keys the **cluster-shared** verified marker in Redis (HMAC bound to the credential version). Unset: the marker is per replica. See [F-AUTH-DX](features/f-auth-dx-basic-auth-session.md#behaviour-and-security). |

> [!IMPORTANT]
> **Security invariant for production**:
> - Outside the `Development` environment, unsalted SHA-256 hashes (`PasswordHashSha256`) and plaintext passwords (`Password`) are rejected without exception (`401 Unauthorized`).
> - Passwords must use the PBKDF2 format: `$pbkdf2$<iterations>$<salt>$<hash>` (e.g. `$pbkdf2$600000$c2FsdHNhbHQ=$...`).
> - **Timing attack protection**: If a requested user name does not exist, the gateway performs a dummy PBKDF2 computation with the same iteration count in the background, so attackers cannot enumerate valid user names via timing measurements. All hash comparisons use `CryptographicOperations.FixedTimeEquals`.

#### 2.2.4 `Authentication.EntraId` & `Authentication.Adfs` (JWT Bearer)
Supports modern OIDC/OAuth2 bearer tokens from Microsoft Entra ID (Azure AD) and Active Directory Federation Services (AD FS):

- **EntraId**:
  - `Enabled` (`bool`): Enables bearer validation against Microsoft Entra ID.
  - `Instance` (`string`, default: `"https://login.microsoftonline.com/"`): Entra ID login instance.
  - `TenantId` (`string`): Entra ID tenant ID (GUID).
  - `ClientId` (`string`): Application client ID.
  - `Audience` (`string`): Expected token audience (e.g. `"api://gql-gateway"`).
- **Adfs**:
  - `Enabled` (`bool`): Enables bearer validation against AD FS.
  - `MetadataAddress` (`string`): Federation metadata URL of AD FS.
  - `Audience` (`string`): Relying party identifier.
- **EnterpriseClaimsTransformation**:
  - Automatically normalizes Entra ID (`oid`, `preferred_username`, `groups` GUIDs/SIDs) and AD FS claims (`onprem_sid`, `primarysid`, `primarygroupsid`, `roles`) into the canonical `ClaimTypes.PrimarySid`, `ClaimTypes.GroupSid` and `ClaimTypes.Role`.

```json
"Authentication": {
  "Domain": "CORP.LOCAL",
  "ServicePrincipalName": "HTTP/gql-gateway.corp.local",
  "RequireKerberosOnly": true,
  "GroupCacheTtlMinutes": 5,
  "EnableTestAuthHandler": false,
  "ForwardAuth": {
    "Enabled": true,
    "UserHeader": "X-Forwarded-User",
    "GroupsHeader": "X-Forwarded-Groups",
    "RolesHeader": "X-Forwarded-Roles",
    "SharedSecretHeader": "X-Forwarded-Secret",
    "SharedSecretKeyVaultRef": "GQL-FORWARD-AUTH-SECRET",
    "RequireTrustedProxy": true,
    "TrustedNetworks": [
      "127.0.0.1/32",
      "::1/128",
      "10.244.0.0/16"
    ]
  },
  "BasicAuth": {
    "Enabled": true,
    "Users": [
      {
        "Username": "service-analyst",
        "Password": "$pbkdf2$600000$ZXhhbXBsZXNhbHQxMjM0NQ==$dGVzdGhhc2hiYXNlNjQ=",
        "Roles": ["DataConsumer"],
        "UserSid": "S-1-5-21-CONSUMER-1",
        "GroupSids": ["S-1-5-21-FINANCE-ANALYSTS"]
      }
    ]
  },
  "EntraId": {
    "Enabled": true,
    "TenantId": "72f988bf-86f1-41af-91ab-2d7cd011db47",
    "ClientId": "a820c78a-f326-4d1d-91b4-2195f1342618",
    "Audience": "api://gql-gateway"
  }
}
```

---

#### 2.2.5 `Authentication:Realms:Scim:MassChangeProtection` (SCIM mass-deprovisioning guard)
Throttles SCIM-originated user deprovisioning (PUT/PATCH `active=false` and DELETE on `/scim/v2/{realm}/Users`) so a compromised or buggy IdP token cannot deactivate every user at once. The guard counts distinct users locked by SCIM per realm within the window, using the shared lock table (cluster-wide). Admin and manual locks are never counted or blocked. A repeat on an already-locked user is neither counted again nor blocked. Group deletes are not counted.

| Key | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Enabled` | `bool` | `true \| false` | `true` | `false` is an explicit opt-out and logs a startup warning. |
| `MaxDestructiveOperations` | `int` | 1 - 100000 | `100` | Distinct users SCIM may lock per realm within the window. |
| `WindowMinutes` | `int` | 1 - 1440 | `60` | Sliding window length. |

Out-of-range values fail startup. Above the limit the endpoint answers `429` with a fixed SCIM error body and a `Retry-After` header (seconds until the oldest counted lock leaves the window); nothing is changed for the blocked user. The first block per realm and window writes the required audit event `SCIM_MASS_CHANGE_BLOCKED` (realm, count, limit, window only) and one warning log line. If the count query fails, the SCIM operation fails (fail closed); admin deprovisioning is unaffected. Concurrent nodes may overshoot the limit by at most the number of in-flight requests.

The same `Enabled` switch and `WindowMinutes` also govern the removal guard of privileged groups (owner groups of domains and data products, employee groups, groups mapped to a privileged right) on `/scim/v2/{realm}/Groups`. Removing rights is the safe direction, so an ordinary removal is applied and audited by the privileged-group audit event and notification. A change is quarantined (`409`, required audit event `SECURITY_MASS_MEMBERSHIP_REVOCATION_BLOCKED`) only when at least 5 members were removed from the group within the window and they exceed 10 percent of the members at the start of the window. The removals are counted per group across requests and replicas (shared cluster state), so many single `PATCH` removals add up; a blocked change is not counted. Deleting a privileged group and changing its `objectSid` count every member as removed. A quarantined change is released when the window has passed, or by the explicit opt-out `Enabled=false`. If the shared counter is unreachable, only the single request is evaluated.

### 2.3 `GovernanceDb` (Catalog & Consent Database)

Storage for metadata, grants, delegations, four-eyes approvals and audit logs.

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Provider` | `string` | `"PostgreSql"`, `"SqlServer"` | `"PostgreSql"` | Database driver for governance storage. Any other value (including `"Sqlite"`) makes startup fail (see `docs/operations/migration-simplification.md`). |
| `ConnectionString` | `string` | ADO.NET ConnStr | `""` | Connection string to the PostgreSQL or SQL Server governance DB. Required; a SQLite connection string is rejected at startup. |
| `CommandTimeoutSeconds` | `int` | `1 .. 60` | `15` | Timeout for governance SQL statements. |
| `EnableOutboxProcessor` | `bool` | `true \| false` | `true` | Starts the asynchronous outbox worker for invalidation events. |
| `SeedDemoData` | `bool` | `true \| false` | `true` | Initializes demo tables and default governance rules when the DB is empty. |
| `MigrationConnectionString` | `string` | ADO.NET ConnStr | unset | PostgreSQL / SQL Server only: separate role that runs the schema migrations (DDL). The runtime role then needs no DDL rights. |
| `Migrations:Mode` | `string` | `Apply`, `Verify`, `Skip` | `Apply` | How the versioned schema migrations are handled at startup (see below). `Skip` is rejected outside Development. |
| `Migrations:AllowNewerSchema` | `bool` | `true \| false` | `false` | When `false`, startup fails with `GOVERNANCE_SCHEMA_NEWER_THAN_BUILD` if the database holds migrations newer than the running build. When `true` (rollback aid), that one check is skipped with a warning per start (`GOVERNANCE_SCHEMA_NEWER_ALLOWED`); the checksums, history and shape of every step the build knows are still verified and no DDL runs, and `/health/ready` reports the newer schema as degraded instead of not ready. Set it only while every step the build does not know is additive and brings no access rule that this build would not enforce ([runbook](operations-runbook.md#4ac-governance-schema-upgrades-wp-arc-b-12-issue-388)). |
| `Migrations:LockTimeoutSeconds` | `int` | `10 .. 3600` | `300` | Upper bound for opening the migration connection and acquiring the cross-process schema lock. Exceeding it fails startup with `GOVERNANCE_MIGRATION_LOCK_TIMEOUT`. |
| `Migrations:StepLockTimeoutSeconds` | `int` | `1 .. 3600` | `30` | PostgreSQL `lock_timeout` / SQL Server `LOCK_TIMEOUT` inside one migration step (a timeout rolls the step back). |
| `Migrations:StepStatementTimeoutSeconds` | `int` | `10 .. 86400` | `900` | Statement timeout of one migration step: PostgreSQL `statement_timeout` and the client command timeout of every step statement (both engines). |
| `Migrations:RequireLeastPrivilege` | `bool` | `true \| false` | `false` | PostgreSQL / SQL Server: in `Mode=Verify` the runtime login is checked for write access to the migration history and DDL rights. `false` logs `GOVERNANCE_RUNTIME_LOGIN_PRIVILEGED`; `true` fails startup. |

**Schema migrations.** The governance schema is created and evolved by ordered migrations recorded in the table `autheris_schema_migrations` (`version`, `name`, `checksum`, `applied_at`, `applied_by`). Repository constructors run no DDL. A hosted service that is registered before every other hosted service runs the migrations once at startup, holding the existing cross-replica lock (PostgreSQL `pg_advisory_lock`, SQL Server `sp_getapplock`), and then initializes the store (audit chain tail and anchor verification, optional demo seed, audit processor start). Migration `0001` (`governance_base_v3`) is the frozen base of the complete governance schema (including `WEBHOOK_OUTBOX`, `autheris_cdc_watermarks`, and `CLOUDEVENT_SUBSCRIPTIONS`); every later schema change is a new ordered, forward-only step (`0002`, `0003`, ...) with a checksum over its SQL. `governance_base_v3` is the only supported base: databases created by an earlier build (base `baseline_governance_schema` or `governance_base_v2`) are not upgraded (they fail with `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE` before any statement runs, also with `AllowNewerSchema`) and must be recreated. Startup fails closed, with a governed error code, when a migration cannot be applied, when the history or a stored checksum differs from the build, when the database is newer than the build (unless `AllowNewerSchema`), when the schema shape drifts, or when the append-only audit trigger or truncate guard is missing or disabled after a step or the run (PostgreSQL, SQL Server).

- `Apply` (default): applies pending migrations automatically at startup. Without `MigrationConnectionString` the runtime login runs the DDL; in `Production` on PostgreSQL / SQL Server this logs `GOVERNANCE_MIGRATION_RUNTIME_DDL` once per start (and records a best-effort audit event after a successful apply). A login without DDL rights fails with `GOVERNANCE_MIGRATION_STEP_FAILED`: set `MigrationConnectionString` or use `--migrate-governance` plus `Mode=Verify`.
- `Verify`: changes nothing (no DDL, no write, no lock) and fails startup with `GOVERNANCE_SCHEMA_PENDING` while migrations are pending, or when the history, the schema shape or the audit trigger post-conditions do not match the build. Use it for replicas whose schema is migrated by a separate pipeline or init job, and for least-privilege runtime logins.
- `Skip`: neither inspects nor changes the schema (Development only).

The command-line jobs ignore `Migrations:Mode`: `Autheris.Api --migrate-governance` always applies (and logs that the mode is ignored; it uses `MigrationConnectionString` when set), `Autheris.Api --verify-governance` only verifies like `Mode=Verify`. Both exit `0` on success and `1` on failure and print the error code to stderr.

Per-step checks: before the first pending step the actual schema must equal the expected shape of the highest applied version; inside each step the shape of that version (including column nullability) is verified before its history row is written, so a step whose result differs from its declared shape rolls back. Exactly one process migrates at a time (PostgreSQL advisory lock, SQL Server application lock); the others wait up to `LockTimeoutSeconds`, then re-read the history and only verify. Error codes:

| Code | Meaning |
| :--- | :--- |
| `GOVERNANCE_SCHEMA_PENDING` | `Verify`: steps are pending. Run the migration job or start in `Apply`. |
| `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE` | The database was created by an earlier build (former base or former steps) or is foreign. Nothing was executed; recreate the database. |
| `GOVERNANCE_SCHEMA_DRIFT` | The schema differs from the expected shape of the applied (or just executed) version. |
| `GOVERNANCE_SCHEMA_CHECKSUM_MISMATCH` | A recorded checksum differs from the build (edited step or edited history row). |
| `GOVERNANCE_SCHEMA_HISTORY_GAP` / `_HISTORY_DUPLICATE` / `_HISTORY_RENAMED` | The history is not exactly `1..k`, has duplicate versions, or a name differs from the build. |
| `GOVERNANCE_SCHEMA_NEWER_THAN_BUILD` | The database holds steps the build does not know (older binary, rollback). |
| `GOVERNANCE_MIGRATION_STEP_FAILED` | A step failed (database error number or SQLSTATE only, no SQL text or row values) and was rolled back. |
| `GOVERNANCE_MIGRATION_LOCK_TIMEOUT` / `_LOCK_FAILED` | The schema lock was not acquired within `LockTimeoutSeconds` / could not be taken. |
| `GOVERNANCE_SCHEMA_NEWER_ALLOWED` (warning) | `AllowNewerSchema` is `true` and the database is newer. |
| `GOVERNANCE_MIGRATION_RUNTIME_DDL` (warning) | Production, `Apply`, no `MigrationConnectionString`. |
| `GOVERNANCE_RUNTIME_LOGIN_PRIVILEGED` (warning, failure with `RequireLeastPrivilege`) | `Verify`: the runtime login can write the migration history or run DDL. |
| `GOVERNANCE_UNSUPPORTED_COLLATION` | SQL Server: the database collation is not case-insensitive and accent-sensitive (`_CI_AS`, for example `SQL_Latin1_General_CP1_CI_AS`). Checked first in `Apply` and `Verify`; nothing was executed. |
| `GOVERNANCE_UNSUPPORTED_DEFAULT_SCHEMA` | SQL Server: the default schema of the login is not `dbo`. Checked first in `Apply` and `Verify`; nothing was executed. |
| `GOVERNANCE_DATA_INTEGRITY` | `Verify`: catalog natural keys (`TABLES`, `TABLE_COLUMNS`, `POLICY_EPOCHS`) have case-insensitive duplicates, or rows reference a missing catalog table, grant or request (a disabled or bypassed constraint). The message lists table/column names and counts only. |

**Database requirements (SQL Server).** The governance database must use a case-insensitive, accent-sensitive collation (`_CI_AS`), and the migration and runtime logins must have the default schema `dbo` (runtime statements name the governance objects without schema). The catalog natural key (source, schema, name) is case-insensitive on both engines: the unique keys are defined on the lower-cased identifiers (PostgreSQL expression indexes, SQL Server persisted `*_lc` columns), so two catalog objects or two columns of one object that differ only in case cannot be stored. Catalog children (columns, relations, keys, indexes, tags, settings, discovery artifacts, golden queries, domain assignments, policy epochs) reference `TABLES` by foreign key; grants, permission requests, protections and write policies restrict the delete of their table.

In `Apply` and `Verify` mode the actual schema is compared with the shape that the build expects; a deviation fails startup with a drift report (see [Operations Runbook, 4.ac](operations-runbook.md)). See [F-GOV-12](features/f-gov-12-multi-engine-governance-storage.md#versioned-schema-migrations) and the grants in [F-GOV-21](features/f-gov-21-declared-table-keys-and-read-ordering.md#62-governance-database).

Run the migrations as a one-off job with `Autheris.Api --migrate-governance`: it applies (or verifies, per `Migrations:Mode`) the migrations and exits with code `0` on success and `1` on failure, without serving requests.

```json
"GovernanceDb": {
  "Provider": "PostgreSql",
  "ConnectionString": "Host=postgres.internal;Port=5432;Database=autheris_governance;Username=autheris;SSL Mode=VerifyFull",
  "CommandTimeoutSeconds": 15,
  "EnableOutboxProcessor": true,
  "SeedDemoData": false
}
```

**SQL Server as governance DB:** `Provider = "SqlServer"` (aliases `MsSql`, `SqlServer`) creates the schema itself at startup (idempotent, serialized via `sp_getapplock`) and, like PostgreSQL, is permitted for cluster / multi-replica operation. Example:

```json
"GovernanceDb": {
  "Provider": "SqlServer",
  "ConnectionString": "Server=sql.corp.local;Database=autheris_governance;User Id=autheris_app;Password=<secret>;Encrypt=Mandatory;TrustServerCertificate=false",
  "MigrationConnectionString": "Server=sql.corp.local;Database=autheris_governance;User Id=autheris_migrator;Password=<secret>;Encrypt=Mandatory"
}
```

- Outside Development, the TLS policy requires `Encrypt=Mandatory` (or `Strict`) and `TrustServerCertificate=false`.
- `MigrationConnectionString` (optional) runs the DDL with a separate login; the runtime login then only needs `SELECT`/`INSERT`/`UPDATE`/`DELETE` (on `AUDIT_LOG_ENTRIES` only `SELECT`/`INSERT`) plus `EXECUTE` on `dbo.autheris_audit_purge_batch`, the owner-context procedure through which the audit retention purge deletes (`deploy/sql/governance-app-role.sqlserver.sql` grants exactly this). The runtime login needs no `DELETE` on the audit table.
- The audit log is append-only: an `INSTEAD OF` trigger blocks `UPDATE` and every `DELETE` outside the purge procedure (owner context, below the latest purge checkpoint), and an empty guard table with a foreign key blocks `TRUNCATE`. `GRANT_RECORDS` and `AUDIT_PURGE_CHECKPOINTS` reject `UPDATE`/`DELETE`, `CONSENT_EVENTS` rejects `UPDATE`. A table owner can remove the triggers, so the runtime login must not have DDL rights.
- Integration tests: `SqlServer*ContractTests` run against `AUTHERIS_TEST_MSSQL` (connection string of a server on which the login may create databases) or via Testcontainers (Docker).

---

### 2.4 `DataSources` (Backend Business Databases & RLS Pushdown)

Configures real relational database backends for the queried business data. Via `ISqlConnectionFactory` the gateway supports the providers `"SqlServer"`, `"PostgreSql"`, `"Oracle"` and `"Databricks"`. See [source-least-privilege-roles.md](operations/source-least-privilege-roles.md) for least-privilege source database role templates.

SQL table reads (GraphQL, OData, MCP, connectors) run through the governed SQL pipeline (`SqlTableReadExecutor`, the AST compiler and the dialect binder): the compiler **applies the row-level security policy and the column masks inside the statement sent to the database**. There is no synthetic-data fallback:

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `DataSources:Connections:{sourceName}:Provider` | `string` | `"SqlServer"`, `"PostgreSql"`, `"Oracle"`, `"Databricks"` | `""` (required) | Database driver for the target data source. Any other value fails with `NotSupportedException`. |
| `DataSources:Connections:{sourceName}:ConnectionString` | `string` | ADO.NET ConnStr | `""` | Connection string to the target database. DEP-7: outside Development, startup requires `SSL Mode=VerifyFull` (or `VerifyCA`) for PostgreSQL and `Encrypt=Mandatory`/`Strict` without `TrustServerCertificate=true` for SQL Server. |
| `DataSources:Connections:{sourceName}:Databricks:ExternalLinkPrefetchChunks` | `int` | `0 .. 8` | `3` | Databricks sources with `ResultDisposition = ExternalLinks` only: chunks of one result downloaded ahead of the chunk being read, in parallel; rows are still delivered in chunk order. Bodies are buffered in pooled memory, at most this many plus the one being read per result, and charged to the process-wide in-flight byte budget (when it is exhausted the result falls back to fewer chunks ahead, down to one at a time) and to `MaxStreamedBytes`. A link is requested only when its download starts. `0` streams one chunk at a time without buffering ahead. |
| `DataSources:Allowlist` | `string[]` | logical data source names | `[]` | Channel-neutral allowlist of data sources. A data source is enabled for every channel (REST, WebSQL, GraphQL, OData, MCP, Trino, ...) or for none. `WebSql:DefaultDataSourceName` is always enabled; every other source must be listed here (exact, case-insensitive match; no wildcards; blank entries are ignored). An empty list enables only the default data source. A `WebSql:DataSourceMappings` key or a catalog entry does not enable a source; a mapping key that is not enabled fails the start. With `SqlEndpoints:Procedures:Enabled`, `ConnectionName` and every `Procedures:AllowedDataSources` entry must be listed too, and the procedure login must hold EXECUTE-only grants. The removed keys `WebSql:AllowedDataSources`, `WebSql:TenantDataSourceAllowlist` and `WebSql:TenantDataSourceAllowlistMode` fail the start. Removals from the list apply live (a reload denies the source at once); an added source or a changed `WebSql:DefaultDataSourceName` needs a restart, and a reload with a wildcard or an oversize entry is rejected as a whole (the last good list stays). |

```json
"DataSources": {
  "Connections": {
    "finance": {
      "Provider": "SqlServer",
      "ConnectionString": "Server=sql-finance.corp.local;Database=FinanceDb;Integrated Security=SSPI;Encrypt=Mandatory;TrustServerCertificate=false;"
    },
    "hr": {
      "Provider": "PostgreSql",
      "ConnectionString": "Host=pg-hr.corp.local;Port=5432;Database=HrDb;Username=gql_app;Password=<secret>;SSL Mode=VerifyFull;"
    }
  }
}
```

#### 2.4.1 SQL Server Windows Authentication (NTLM / Kerberos) in Linux Containers

When connecting from a Linux container (`mcr.microsoft.com/dotnet/aspnet:11.0`) to an on-premises SQL Server that requires Active Directory Windows Authentication (`Integrated Security=true` / `Integrated Security=SSPI`), `Microsoft.Data.SqlClient` delegates authentication to GSSAPI (`libgssapi-krb5-2`) and the NTLM GSSAPI plugin (`gss-ntlmssp`).

The official Autheris container image (`Dockerfile`) pre-installs `libgssapi-krb5-2`, `gss-ntlmssp`, `krb5-user`, and `libkrb5-3`, registers `/etc/gss/mech.d/mech.ntlmssp.conf` (and `/etc/gss/mech`) with read permissions for the non-root container user (`10001:10001`), and provides `/app/data/gss` (`0700`) for runtime GSS state.

> [!CAUTION]
> **Active Directory Account Lockout Warning:**
> - **Never** pass a Windows domain account (`DOMAIN\user`) via `User ID=...;Password=...` without `Integrated Security=true`! `Microsoft.Data.SqlClient` sends `User ID` as a SQL Server login, which fails for AD accounts and increments the Active Directory bad-password counter until the service account is locked out.
> - Autheris detects and rejects domain-qualified `User ID` values without `Integrated Security=true` both at startup (`GatewayStartupValidator.ValidateSqlServerWindowsAuth`) and before opening any connection (`SqlServerWindowsAuthConfigurator.PrepareConnection`), **without attempting a network login**.

##### Option A: Per-Datasource `WindowsAuth` Configuration with Secret Reference (Recommended)

Configure `DataSources:Connections:<name>:WindowsAuth` with `Domain`, `Username`, and `PasswordRef` (pointing to a mounted container secret `file:/run/secrets/...` or a secret name resolved from configuration or environment). Autheris automatically enforces `Integrated Security=true`, resolves the secret, materializes a `0600`-restricted `NTLM_USER_FILE` in `/app/data/gss/ntlm_users`, and sets `NTLM_USER_FILE`, `NTLMUSER`, and `NETBIOS_DOMAIN_NAME`:

Optional per data source: `WindowsAuth.UseManagedNtlm` (`true` managed NTLM, `false` gss-ntlmssp; unset follows `DOTNET_System_Net_Security_UseManagedNtlm`, default managed) `WindowsAuth.DisableChannelBinding` (default `false`; `true` sends no TLS channel binding on the managed NTLM path. This weakens Extended Protection, is for diagnosis only, and logs a warning; see the operations runbook 9.6) and `LoginFailureCooldownSeconds` (default 300, `0` disables the login circuit breaker). See F-AUTH-04 sections 3.3 and 3.7.

```json
"DataSources": {
  "Connections": {
    "LweBi": {
      "Provider": "SqlServer",
      "ConnectionString": "Server=10.160.2.94,1433;Database=Reporting;Integrated Security=true;Encrypt=True;TrustServerCertificate=True;",
      "WindowsAuth": {
        "Mode": "Ntlm",
        "Domain": "LWEW2K",
        "Username": "lwesvcbidbreportread",
        "PasswordRef": "file:/run/secrets/lwe_bi_password"
      }
    }
  }
}
```

##### Option B: Pre-Mounted `NTLM_USER_FILE` (`DOMAIN:USER:PASSWORD`)

Mount a credentials file with permissions `0400` or `0600` owned by `10001:10001` where each line follows the `gss-ntlmssp` format `DOMAIN:USER:PASSWORD`:

```text
LWEW2K:lwesvcbidbreportread:<PASSWORD>
```

Docker Compose example:

```yaml
services:
  autheris:
    image: ghcr.io/themulle/autheris:latest
    environment:
      NTLM_USER_FILE: /run/secrets/ntlm_users
      Gateway__DataSources__Connections__LweBi__Provider: SqlServer
      Gateway__DataSources__Connections__LweBi__ConnectionString: "Server=10.160.2.94,1433;Database=Reporting;Integrated Security=true;Encrypt=True;TrustServerCertificate=True;"
      Gateway__DataSources__Connections__LweBi__WindowsAuth__Mode: Ntlm
      Gateway__DataSources__Connections__LweBi__WindowsAuth__NtlmUserFilePath: /run/secrets/ntlm_users
    secrets:
      - source: ntlm_users
        target: /run/secrets/ntlm_users
        uid: "10001"
        gid: "10001"
        mode: 0400

secrets:
  ntlm_users:
    file: ./secrets/ntlm_users
```

##### Option C: Kerberos (`krb5.conf` + Keytab)

When a Kerberos KDC is reachable and the SQL Server SPN (`MSSQLSvc/<fqdn>:1433@REALM`) is registered in Active Directory:

```json
"DataSources": {
  "Connections": {
    "LweBi": {
      "Provider": "SqlServer",
      "ConnectionString": "Server=sql-prod.lwe.local,1433;Database=Reporting;Integrated Security=true;Encrypt=Mandatory;TrustServerCertificate=false;",
      "WindowsAuth": {
        "Mode": "Kerberos",
        "KerberosConfigPath": "/etc/krb5.conf",
        "KerberosKeytabPath": "/run/secrets/sql_client.keytab",
        "ServicePrincipalName": "MSSQLSvc/sql-prod.lwe.local:1433@LWE.LOCAL"
      }
    }
  }
}
```

---

### 2.5 `Caching` (Two-Tier Caching & Multi-Instance Redis Clustering)

Controls the L1 in-memory cache, L2 Redis and the consistency check.

#### `Caching.L1MemoryCache`
| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `SizeLimitMb` | `int` | `16 .. 4096` | `512` | Maximum in-memory cache size in megabytes. The budget applies separately to the shared memory cache and to the consent decision cache, which has its own memory cache so that consent invalidation never evicts other cached data. |
| `DefaultTtlMinutes` | `int` | `1 .. 120` | `10` | Default validity of cached consent decisions. |

#### `Caching.Redis`
| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Configuration` | `string` | StackExchange.Redis ConnStr | `"localhost:6379,abortConnect=false"` | Redis host and connection parameters. |
| `InstanceName` | `string` | Prefix | `"Autheris:"` | Key prefix for multi-gateway clusters. |
| `InvalidationChannel` | `string` | Channel name | `"consent:invalidations"` | Redis pub/sub channel for epoch changes. |
| `ConnectTimeoutMs` | `int` | `100 .. 10000` | `2000` | Connection timeout in milliseconds. |
| `SyncTimeoutMs` | `int` | `100 .. 10000` | `1000` | Synchronous read/write timeout in ms. |

#### `Caching.EpochValidation`
| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `FailClosedOnSensitiveTables` | `bool` | `true \| false` | `true` | Zero-Trust: If the epoch store is unreachable, access to sensitive tables is blocked. |
| `DegradedMaxStalenessSeconds` | `int` | `1 .. 300` | `30` | Maximum staleness for non-critical tables during a Redis outage. |
| `PipelinedMGetEnabled` | `bool` | `true \| false` | `true` | Reads the epochs of several tables as concurrent single-key `GET`s pipelined over one connection (no multi-key `MGET`, so it works on Redis Cluster without `CROSSSLOT`). `false` reads them one after another. |
| `LocalStalenessBudgetMilliseconds` | `int` | `0 .. 250` | `150` | How long a replica may reuse an epoch read from Redis for **non-sensitive** tables of Autheris-enforced sources. Always 0 for highly sensitive tables and delegated sources; `0` disables the budget. See [F-OPS-02, section 4.5](features/f-ops-02-high-availability-kubernetes-helm.md#45-replica-aware-request-features). |
| `MaxLocalEpochEntries` | `int` | — | `50000` | Upper bound of locally cached epochs for the staleness budget. |

```json
"Caching": {
  "L1MemoryCache": {
    "SizeLimitMb": 512,
    "DefaultTtlMinutes": 10
  },
  "Redis": {
    "Configuration": "redis-cluster.corp.local:6379,abortConnect=false,ssl=true",
    "InstanceName": "AutherisProd:",
    "InvalidationChannel": "consent:invalidations",
    "ConnectTimeoutMs": 2000,
    "SyncTimeoutMs": 1000
  },
  "EpochValidation": {
    "FailClosedOnSensitiveTables": true,
    "DegradedMaxStalenessSeconds": 30,
    "PipelinedMGetEnabled": true,
    "LocalStalenessBudgetMilliseconds": 150
  }
}
```

---

### 2.5 `RateLimiting` (DDoS & Abuse Protection)

Combines pre-authentication IP limiting with token-bucket consumption per Windows user SID.

#### `RateLimiting.PreAuthIpRateLimit`
| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `PermitLimit` | `int` | `1 .. 100000` | `100` | Maximum allowed requests per IP address within the window. |
| `WindowSeconds` | `int` | `1 .. 3600` | `60` | Time window in seconds for the IP rate limit. |
| `QueueLimit` | `int` | `>= 0` | `0` | Queue size before rejection with `HTTP 429`. |

#### `RateLimiting.PostAuthSidRateLimit`
| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `TokenBucketCapacity` | `int` | `10 .. 100000` | `500` | Maximum token capacity per authenticated user SID. |
| `TokensPerSecond` | `int` | `1 .. 10000` | `50` | Refill rate of the token bucket per second. |

#### `RateLimiting.ClientTiers` (GraphQL Pre-Execution Cost & Quota Defense)

Controls the [`CostAndQuotaMiddleware`](../src/Autheris.GraphQL/Interceptors/CostAndQuotaMiddleware.cs) ([`F-PERF-13`](features/f-perf-13-cost-and-quota-rate-limiting.md)) for the dynamic assignment of callers to quota tiers (`Free`, `Standard`, `Enterprise`, `Internal`) before GraphQL execution.

| Property | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `RoleTierMappings` | `Dictionary<string, string>` | `{}` | Maps user roles (claims) to tiers (e.g. `"FinanceAdmins": "Enterprise"`). |
| `ApiKeys` | `Dictionary<string, string>` | `{}` | Maps registered API keys (`X-API-Key`) to tiers. |
| `TierLimits` | `Dictionary<string, ClientTierLimitOverride>` | Default values per tier | Allows overriding the default limits per tier. |

##### `ClientTierLimitOverride` Parameter
| Property | Type | Default (Standard / Enterprise) | Description |
| :--- | :--- | :--- | :--- |
| `MaxCostPerQuery` | `int?` | `250` / `1000` | Maximum permitted static AST cost points per single query (fail-fast on overrun with `QUERY_COST_QUOTA_EXCEEDED`). |
| `MaxComplexityDepth` | `int?` | `10` / `20` | Maximum nesting depth of the GraphQL selection. |
| `MaxTokensCapacity` | `int?` | `1000` / `10000` | Maximum capacity of the distributed token bucket. |
| `TokenRefillRatePerSecond` | `double?` | `20.0` / `200.0` | Refill rate of cost points per second. |
| `ExposeCostExtensions` | `bool?` | `true` | Enables returning `extensions.cost` in the GraphQL response. |

```json
"RateLimiting": {
  "PreAuthIpRateLimit": {
    "PermitLimit": 100,
    "WindowSeconds": 60,
    "QueueLimit": 0
  },
  "PostAuthSidRateLimit": {
    "TokenBucketCapacity": 500,
    "TokensPerSecond": 50
  },
  "ClientTiers": {
    "RoleTierMappings": {
      "FinanceSuperUser": "Enterprise",
      "AnalyticsService": "Standard"
    },
    "ApiKeys": {
      "ak_live_partner_abc123": "Enterprise"
    },
    "TierLimits": {
      "Standard": {
        "MaxCostPerQuery": 300,
        "MaxTokensCapacity": 2000,
        "TokenRefillRatePerSecond": 30.0
      }
    }
  }
}
```

> [!TIP]
> **Resilience & High Availability (Failover)**:
> In multi-pod environments `RedisRateLimiterService` uses Redis for cross-instance rate limiting. Should the Redis cluster fail or report connection problems, the gateway switches **automatically and transparently** to the local `InMemoryRateLimiterService`. Requests are not blocked, and the gateway stays protected against DoS attacks.
> 
> **Performance on hot paths**:
> The local `InMemoryRateLimiterService` maintains IP and bucket counters via atomic `Interlocked.Increment` / `Interlocked.Decrement` operations to completely avoid deadlocks and lock contention on `ConcurrentDictionary.Count`.


---

### 2.6 `GraphQL` (Engine & Query Protection)

Controls Hot Chocolate 16 parameters, complexity limits and anti-CSRF checks.

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `EndpointPath` | `string` | URL path | `"/graphql"` | Relative endpoint path for GraphQL queries. |
| `MaxAllowedExecutionDepth` | `int` | `1 .. 25` | `10` | Maximum query depth to prevent cyclic DoS queries. |
| `MaxAllowedComplexity` | `int` | `100 .. 10000` | `1500` | Maximum static query cost budget. |
| `Subscriptions:Enabled` | `bool` | `true \| false` | `false` | Enables the GraphQL subscription root type together with the in-memory provider (start-time setting, restart required). Only when `true` are the root type and the in-memory provider registered; when `false` the schema contains no `Subscription` type and subscription documents fail validation. The WebSocket transport for queries and mutations stays authenticated. Read-only tokens may never execute subscriptions. |
| `EnableIntrospection` | `bool` | `true \| false` | `false` | Schema introspection (`__schema`). Disable in production! |
| `PersistedQueriesOnly` | `bool` | `true \| false` | `false` | Allows only pre-registered hash-based queries. |
| `EnableBananaCakePop` | `bool` | `true \| false` | `false` | Nitro Banana Cake Pop GraphQL IDE in the browser. Disable in production! |
| `MaxResponseRows` | `int` | `100 .. 100000` | `5000` | Maximum permitted row count in the response budget. |
| `MaxResponseBytes` | `long` | `1 MB .. 100 MB` | `10485760` (10 MB) | Maximum byte budget for GraphQL responses. |
| `TrustedOrigins` | `List<string>` | URLs / `"*"` | `[]` | CORS and anti-CSRF allowlist for `Origin`/`Referer` headers. |
| `TrustedDocumentsDirectory` | `string` | Directory path | `""` | Global allowlist of `*.graphql` / `*.gql` documents (hashed over the normalized document). Required and must exist when `PersistedQueriesOnly=true`, unless `AppScopedTrustedDocuments.Enabled=true` (then it may be empty). |
| `AppScopedTrustedDocuments.Enabled` | `bool` | `true \| false` | `false` | Runtime-managed, app-scoped trusted documents (see below). Requires `PersistedQueriesOnly=true`; startup fails otherwise. |
| `AppScopedTrustedDocuments.HeaderName` | `string` | HTTP token | `"X-Autheris-App"` | Request header that carries the app identity `<appId>/<version>`. |
| `AppScopedTrustedDocuments.MaxHashesPerVersion` | `int` | `1 .. 5000` | `500` | Maximum document hashes of one app version. |
| `AppScopedTrustedDocuments.MaxActiveVersionsPerApp` | `int` | `1 .. 200` | `20` | Maximum active versions of one app. |
| `AppScopedTrustedDocuments.MaxAllowedOriginsPerApp` | `int` | `1 .. 50` | `10` | Maximum allowed origins of one app. |
| `AppScopedTrustedDocuments.CacheRefreshSeconds` | `int` | `1 .. 60` | `5` | Interval in which each instance checks the store for changes made by other instances. |

```json
"GraphQL": {
  "EndpointPath": "/graphql",
  "MaxAllowedExecutionDepth": 10,
  "MaxAllowedComplexity": 1500,
  "EnableIntrospection": false,
  "PersistedQueriesOnly": false,
  "EnableBananaCakePop": false,
  "MaxResponseRows": 5000,
  "MaxResponseBytes": 10485760,
  "TrustedOrigins": [
    "https://portal.corp.local",
    "https://analytics.corp.local"
  ]
}
```

#### App-scoped trusted documents

With `GraphQL:AppScopedTrustedDocuments:Enabled=true` an operator registers, per app version, the exact documents that app may run, without restarting the gateway. A request that carries the header `X-Autheris-App: <appId>/<version>` (`appId` `[a-z0-9][a-z0-9._-]{0,63}`, version `[A-Za-z0-9][A-Za-z0-9._+-]{0,63}`) is checked only against that app version:

- The document is identified by the SHA-256 of its exact source text (UTF-8 bytes, no normalization): any whitespace change is a different document. Requests with only a document id, an APQ `persistedQuery` extension, a client-supplied document hash or no source text are rejected.
- The request must carry exactly one `Origin` header that equals one of the origins registered for the app (scheme and host lower-cased, default port elided). A missing, `null` or duplicated `Origin` is rejected, also for server-to-server clients and for the WebSocket upgrade request.
- A request with the header never falls back to the global directory. Requests without the header use the global `TrustedDocumentsDirectory` as before. With the feature disabled the header is ignored.
- Every rejection returns the same `TRUSTED_DOCUMENT_REQUIRED` error; the reason is only logged at Debug level (reason code, app id and version, never document text).
- Multi-instance coherence: a write is effective on the instance that handled it before the call returns; other instances pick it up within `CacheRefreshSeconds` (default 5 s), so a retired version can stay usable on other instances for up to that interval. If the store cannot be read, requests with the app header are rejected.
- Apps are gateway-wide. Allowed origins are app-level: a PUT for any version replaces the origins of all versions of that app.

The admin API is mapped only while the feature is enabled and is meant to be reached from inside the cluster. The Helm chart's ingress denies the `/api/v1/admin/trusted-documents` and `/api/v1/admin/tokens` prefixes (and the prefix of the removed tenant registry, `/api/v1/admin/tenant-registry`) by default (`ingress.exposeAdmin: false`): each prefix is routed to an endpoint-less Service, so the controller answers 503 instead of forwarding it through the catch-all `/` path. The other routes under `/api/v1/admin` keep their exposure and are protected by their authorization policy. Only the boolean `true` exposes it (any other value keeps the deny); set it only on an internal-only ingress and keep the NetworkPolicy.

- nginx (`ingress.className: nginx`): the chart adds `nginx.ingress.kubernetes.io/use-regex: "true"` so the deny also matches `/API/V1/Admin/...`, `/api/v1//admin/...`, `/api/v1%2Fadmin/...` and a trailing slash (nginx matches the normalized URI). `use-regex` applies to the whole host: every Ingress object that shares a host with this one becomes case-insensitive regex, and all paths of this Ingress are treated as regex (a configured path with a regex metacharacter fails the render). Each deny prefix (for example `^/api/v1/admin/tokens`) also blocks longer sibling names such as `/api/v1/admin/tokens-archive`. A user annotation cannot switch `use-regex` off while the deny is rendered. `ingress.nginxCaseInsensitiveAdminDeny: false` opts out: the deny then stays a case-sensitive prefix and mixed-case variants are blocked only by the application. The chart never renders snippet annotations.
- Other controllers (for example Traefik): path prefix matching is case-sensitive, so `/API/V1/ADMIN/TOKENS` is forwarded to the gateway; encoded-slash handling is controller- and version-specific. Also block the three prefixes case-insensitively at the public edge.
- The ingress does not cover `merge_slashes off` or operator snippets, hosts not listed in `ingress.hosts`, or any path that bypasses this Ingress (LoadBalancer or NodePort Service, port-forward, Gateway API, other Ingress objects). The application authorization is the actual control: the routes require the `GatewayAdmin` role and reject unauthenticated callers regardless of path case, trailing slash, encoded slash or double slash.

The admin API requires the `GatewayAdmin` role plus a delegated scope; every change is audited (`TRUSTED_DOCUMENTS_REPLACED`, `TRUSTED_DOCUMENTS_RETIRED`):

| Method and path | Scope | Result |
| :--- | :--- | :--- |
| `PUT /api/v1/admin/trusted-documents/{appId}/{version}` body `{"hashes":[...],"allowedOrigins":[...]}` | `trusted-documents:write` | `200 {added, removed, unchanged}`; replaces the hash set and origins of the version; `400` invalid input, `409` retired version or version limit, `413` body over 1 MiB |
| `DELETE /api/v1/admin/trusted-documents/{appId}/{version}` | `trusted-documents:write` | `204` (also when already retired), `404` unknown version; retired versions are never reactivated |
| `GET /api/v1/admin/trusted-documents/{appId}` | `trusted-documents:read` or `write` | `200` origins and versions with status and hash count, `404` unknown app |

> [!IMPORTANT]
> **Anti-CSRF preflight protection**: Every incoming POST or GET request to `/graphql` requires the header `GraphQL-Preflight: 1` or `X-Requested-With`. Browser requests without this header are rejected with `HTTP 400 Bad Request`.

---

### 2.7 `DataMasking` (Cryptographic Pseudonymization & Masking)

Configures deterministic pseudonymization (`HMAC_SHA256`) and masking caches.

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `HmacKeyId` | `string` | Identifier | `"key-2026-q1"` | Key ID to support key rotations. |
| `HmacSecretKeyVaultRef` | `string` | Secret-Name | `"DEV_INSECURE_...` | Secret name, resolved from a mounted file, configuration or environment. Outside Development, must resolve to at least 32 UTF-8 bytes. |
| `MaskingCacheTtlHours` | `int` | `1 .. 168` | `24` | Validity period of the cache for precomputed masking rules. |

> [!NOTE]
> **Key Entropy & Length (R-DEP-2)**: The HMAC masking master key must contain >= 32 UTF-8 bytes outside Development. 32 hexadecimal characters encode only 16 bytes of entropy and are only 32 ASCII bytes, which could be weak. Recommended practice is a Base64-encoded string derived from at least 32 cryptographically secure random bytes (256 bits of entropy).

```json
"DataMasking": {
  "HmacKeyId": "key-2026-q1",
  "HmacSecretKeyVaultRef": "GQL-GATEWAY-HMAC-SECRET-KEY",
  "MaskingCacheTtlHours": 24
}
```

---

### 2.8 `Audit` (Tamper-Evident HMAC-SHA256 Audit Hash Chain)

Logs data accesses in an HMAC-SHA256 hash chain (`AUDIT_LOG_ENTRIES`). Without the secret HMAC key (from a mounted secret file, configuration or environment), a change made directly in the governance database is found by the chain verification.

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `TierBAggregationWindowSeconds` | `int` | `1 .. 3600` | `60` | Aggregation interval for non-critical tier-B bulk accesses. |
| `AuditLogRetentionDays` | `int` | `1 .. 7300` | `3650` (10 years) | Retention period for audit logs. Set it to the period your organization has to keep them. |
| `VerifyHashChainIntervalHours` | `int` | `1 .. 168` | `24` | Cyclic background integrity check of the entire audit chain using timing-safe `FixedTimeEquals`. |
| `HmacSecretKeyVaultRef` | `string` | Secret name | `"GQL-GATEWAY-AUDIT-HMAC-SECRET"` | Secret name of the HMAC key of the audit chain. Outside Development, must resolve to at least 32 UTF-8 bytes (recommended: Base64 of >= 32 random bytes). |
| `ElasticsearchSinkUrl` | `string` | URL | `""` | Optional secondary sink for SIEM systems (Splunk / Elasticsearch). |

```json
"Audit": {
  "TierBAggregationWindowSeconds": 60,
  "AuditLogRetentionDays": 3650,
  "VerifyHashChainIntervalHours": 24,
  "HmacSecretKeyVaultRef": "GQL-GATEWAY-AUDIT-HMAC-SECRET",
  "ElasticsearchSinkUrl": "https://siem.corp.local:9200"
}
```

---

### 2.9 `ReverseProxy` (Forwarded Headers & Proxy Networks)

Protects against IP spoofing behind load balancers (K8s Ingress, F5, Envoy, NGINX).

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Enabled` | `bool` | `true \| false` | `true` | Enables evaluation of `X-Forwarded-For` and `X-Forwarded-Proto`. |
| `KnownNetworks` | `List<string>` | CIDR notation | `["127.0.0.1/32", "::1/128"]` | Trusted IP networks (e.g. internal pod subnet). A configured list replaces the default entirely (no merging). Loopback is always trusted for `X-Forwarded-*` headers, so an empty array (`[]`) is treated as not configured and logs a startup warning. |
| `KnownProxies` | `List<string>` | IP addresses | `[]` | Fixed IP addresses of upstream reverse proxies. |

```json
"ReverseProxy": {
  "Enabled": true,
  "KnownNetworks": [
    "127.0.0.1/32",
    "::1/128",
    "10.244.0.0/16"
  ],
  "KnownProxies": [
    "10.0.1.50"
  ]
}
```

---

### 2.11 `Plugins` (Isolated C# Connectors)

Manages dynamic C# extensions (`IHttpDataSourcePlugin`) in isolated `AssemblyLoadContext` instances.

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Directory` | `string` | Directory path | `"plugins"` | Relative or absolute path to the plugin folder containing DLLs. |
| `Settings:<Name>` | section | any keys | *(none)* | #1935: the plugin's own configuration, injected as its `IConfiguration` (a detached copy with relative keys). `<Name>` is the data source plugin name, the action name of an action handler, or the type name of a pure event listener. Read raw; not an options property. |
| `AllowHostServices` | `bool` | | `false` | #1935, deprecated compatibility switch: `true` creates plugins through the host service provider as before (full host configuration, unrestricted `IKeyVaultSecretProvider`, every host service) and logs a warning on every plugin load. Default: plugins receive only their `Settings:<Name>` section, logging, the SSRF-protected `IHttpClientFactory` and `TimeProvider`. |

```json
"Plugins": {
  "Directory": "/var/gql-gateway/plugins",
  "Settings": {
    "SampleWeatherPlugin": { "BaseUrl": "https://weather.example.com" }
  }
}
```

Per-source values and credentials belong into the plugin table declaration, not into `Settings:<Name>`: a `kind: plugin` declaration
carries a non-secret `settings` map and a `secrets` map of references into the operator-provisioned namespace
`datasource:{domain}:_plugin:{sourceName}:{key}` (file `/run/secrets/autheris-datasource/{domain}/_plugin/{sourceName}/{key}`). The plugin
reads them through `PluginExecutionContext.Settings` and `PluginExecutionContext.Secrets`, which resolves only the secrets declared for
the table it serves (F-EXT-02 section 3.4).

Plugin tables route catalog tables to an `IHttpDataSourcePlugin`. They are declared through Git sync (`kind: plugin` in `*.api.yaml`) or
the Catalog API (`kind: "plugin"`), carry declared operation arguments, and only declared, validated arguments reach the plugin. Every
plugin call runs in a per-plugin bulkhead with a deadline. Plugin tables join other tables in WebSQL and GraphQL cross-source relations
only when their plugin is listed in `Gateway:WebSql:CrossSource:AllowedPlugins` (default empty). See
[F-EXT-02 HTTP plugin tables](features/f-ext-02-http-plugin-tables.md) and the sample plugin in
[`samples/Autheris.Samples.WeatherPlugin`](../samples/Autheris.Samples.WeatherPlugin/README.md) (project references, packaging,
SHA-256 for `TrustedPluginHashes`, configuration and the sync declaration).

#### `Gateway:ExtensibilityPipeline` (Interceptor failure policy)

| Property | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `IngressFailurePolicy` | `FailClosed \| FailOpen` | `FailClosed` | An ingress interceptor that throws or times out denies the request (HTTP 503) when fail-closed; it is skipped when fail-open. |
| `EgressFailurePolicy` | `FailClosed \| FailOpen` | `FailOpen` | An egress interceptor failure is logged and skipped when fail-open; with fail-closed the failure propagates and the response is not delivered. |
| `InterceptorTimeoutMs` | `int` | `5000` | Per-interceptor time budget in milliseconds (1-600000). |

Plugin action handlers are limited to 30 seconds per execution; in-flight actions are drained (up to 5 seconds) on shutdown. `IHttpDataSourcePlugin` has no `ConfigureServices` member; plugins receive services through constructor injection.

---

### 2.12 `DataSources.Http` (SSRF Protection & Egress Security for REST)

Declarative HTTP data sources (`DeclarativeHttpDataSourceExecutor`) are subject to strict zero-trust egress rules to protect against server-side request forgery (SSRF):

- **DNS & IP validation**: Before every HTTP call the target host name is resolved via DNS. Loopback addresses (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`) and private networks per RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are rejected.
- **Cloud metadata protection**: Host names such as `metadata.google.internal` and `kubernetes.default.svc` are explicitly blocked.
- **Hop-by-hop redirect validation**: Automatic following of HTTP redirects is disabled in the HTTP client (`AllowAutoRedirect = false`). For status codes 301, 302, 307 and 308 the executor re-validates the `Location` header step by step (maximum 5 hops) to rule out SSRF via open redirects.

---

### 2.13 `Catalog` (Catalog Visibility & GDPR Classification)

Governs catalog visibility, documentation precedence and the tag vocabulary used by metadata ingestion. There is no
connection to an external data catalog any more (see [ADR-010](adr/ADR-010-data-catalog-abstraction-and-sensitivity-classification.md));
metadata is maintained through the Catalog API, GraphQL/REST administration or the dbt module.

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `MaxTagsPerDataset` | `int` | `1 .. 256` | `32` | Maximum number of catalog tags per dataset across all sources. |
| `DocumentationSourcePrecedence` | `List<string>` | Source names | *(see defaults)* | Precedence of documentation sources; a lower-ranked source never overwrites a higher-ranked description. |

> [!NOTE]
> **GraphQL catalog**: The administrator view of the GraphQL `catalog` covers every catalogued table for `GatewayAdmin` and `GovernanceAdmin`. `accessStatus` is computed from the caller's consents. The removed key `Catalog:SharedTables` fails the start.

> [!NOTE]
> **`AllowAuthenticatedCatalogDiscovery` is deprecated and has no effect.** Every non-administrator (GraphQL, REST, MCP) sees only the tables and columns its consents allow; the flag no longer widens the catalog. A start-up warning is logged when it is set.

#### Removed: OpenSchema

The `Gateway:OpenSchema` and `Gateway:Catalog:OpenSchema` keys were removed (OD-19). Setting either key triggers application startup failure via `LegacySwitchGuard`. Anonymous catalog access is not supported; authenticated users discover the catalog by default ("visible unless hidden"). Objects and columns can be explicitly hidden using `PATCH /api/v1/catalog/datasets/{datasetId}/catalog-settings` with `{"hidden":true}`, and the legacy `visibility` tier is ignored.

> [!NOTE]
> **Sensitivity Classification Ranking (D-4 & ADR-010)**:
> The gateway evaluates table sensitivity across a defined ratchet ranking:
> `PUBLIC` / `LOW` (rank 0) < `NORMAL` / `INTERNAL` (rank 1) < `MEDIUM` (rank 2) < `CONFIDENTIAL` (rank 3) < `HIGH` (rank 4) < `RESTRICTED` / `SECRET` (rank 5).
> - **High-Sensitivity Threshold**: A table is treated as highly sensitive (`Table.IsSensitivityHigh = true` / `IsHighlySensitive`) if its sensitivity is **`CONFIDENTIAL` or higher** (rank >= 3), or if it has an unknown classification (fail-closed, e.g. `PII`).
> - Tables classified as `MEDIUM` are **not** treated as high-sensitivity.
> - High-sensitivity triggers mandatory Four-Eyes approval (`RequiresFourEyes = true`), shorter consent cache TTL, and fail-closed behavior in degraded mode.

```json
"Catalog": {
  "MaxTagsPerDataset": 32,
  "AllowAuthenticatedCatalogDiscovery": false
}
```

---

### 2.14 `Insecure` (Pragmatic Onboarding & Third-Party System Integration)

For quick PoCs, integration tests, external webhook systems or third-party connectors, security checks can be relaxed via configuration. To make risks transparent, all parameters are prefixed by security impact:

- **`warn_` (medium impact)**: Relaxes limits and network protection.
- **`danger_` (critical impact)**: Completely disables authentication, authorization or certificate checks.

> [!CAUTION]
> **Production & Staging Warning (DANGER Switches)**:
> All `danger_`-prefixed switches, as well as flags reclassified as `DANGER:` (such as `warn_allow_unmasked_ai_access`, `warn_mock_external_systems_if_unreachable`, `warn_auto_approve_access_requests`, `warn_disable_rate_limiting`, `warn_allow_unsigned_s3_requests`, `warn_ignore_webhook_timestamp_tolerance`, and `WebSql.MaxAffectedRows <= 0` with DML enabled), **strictly abort application startup outside of the `Development` environment** (`ValidationException` fail-fast).

| Property | Type | Default | Security level | Description |
| :--- | :--- | :--- | :--- | :--- |
| `danger_allow_anonymous_access` | `bool` | `false` | **CRITICAL** | Allows GraphQL queries without any authentication (anonymous user). |
| `danger_bypass_consent_checks` | `bool` | `false` | **CRITICAL** | Bypasses the zero-trust consent check (`ALLOW` for all tables). |
| `danger_bypass_dbt_cloud_webhook_signature` | `bool` | `false` | **CRITICAL** | Development only: skips the HMAC digest check of the dbt Cloud webhook while still requiring a signature header; size cap and replay store still apply. Ignored outside Development. |
| `danger_allow_untrusted_certificates` | `bool` | `false` | **CRITICAL** | Accepts self-signed or expired SSL/TLS certificates on outgoing HTTP calls. |
| `warn_allow_all_cors_origins` | `bool` | `false` | **WARN** | Sets `Access-Control-Allow-Origin: *` and disables the CSRF preflight. |
| `warn_disable_rate_limiting` | `bool` | `false` | **WARN** | Disables IP- and SID-based rate limiting (no `429 Too Many Requests`). |
| `warn_relaxed_query_limits` | `bool` | `false` | **WARN** | Disables AST depth and complexity limits for deeply nested queries. |

There is no global webhook bypass: the former `danger_bypass_webhook_signature_validation` and `danger_allow_anonymous_webhooks` keys fail startup when present. Product sync and virtual-filter config sync webhooks have no bypass at all.

```json
"Insecure": {
  "warn_allow_all_cors_origins": true,
  "warn_disable_rate_limiting": true,
  "danger_bypass_dbt_cloud_webhook_signature": false,
  "danger_allow_untrusted_certificates": false
}
```

---

### 2.14a `Dev` (Development-only switches)

`Gateway:Dev` groups the development conveniences (class A) and development security switches (class B). Security bypasses stay in `Insecure` (class C). Everything in `Dev` is **Development only**: outside Development a non-default value is a startup error. Detailed developer guide: [developer-guide.md#3-developer-options-gatewaydev](developer-guide.md#3-developer-options-gatewaydev).

| Property | Type | Default | Class | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Preset` | `string` | `Standard` | A/B | `Standard`, `Quickstart` (adds `warn_allow_all_cors_origins`, `warn_enable_introspection`, `warn_auto_approve_access_requests`) or `Strict` (no test auth, no introspection). The former `Gateway:Profile` key was removed and fails startup. |
| `Banner` | `bool` | `true` | A | Startup banner with links and personas. |
| `VerboseErrors` | `bool` | `true` | A | Diagnostic `problem+json` for 403 and unhandled exceptions. |
| `PersonaLogin` | `bool` | `true` | A | `/api/v1/dev/personas` and `/api/v1/dev/login/{persona}`. |
| `Info` | `bool` | `true` | A | `/api/v1/dev/info` (effective configuration without secrets). |
| `DemoData` | `bool?` | preset | A | Seed demo catalog data. Alias of `GovernanceDb.SeedDemoData`. |
| `TestAuthHandler` | `bool?` | preset | B | Header-based test identities. Alias of `Authentication.EnableTestAuthHandler`. |
| `Tooling:BananaCakePop` | `bool?` | preset | A | Alias of `GraphQL.EnableBananaCakePop` in Development. |
| `Tooling:Introspection` | `bool?` | preset | B | Alias of `GraphQL.EnableIntrospection` in Development. |

Precedence per switch: explicit `Dev` value, then an explicitly set legacy key (deprecated, logged at startup), then the preset default. A `Dev` value that contradicts its legacy key fails the start. Do not set the legacy keys in the base `appsettings.json`: an explicit value there defeats the preset default. `GraphQL.EnableIntrospection` and `GraphQL.EnableBananaCakePop` remain regular options in every environment; only the `Dev:Tooling:*` aliases are Development-only.

---

### 2.15 `Identity & M2M Service-Accounts`

Supports hybrid identity migration and machine-to-machine access for background jobs:

- **Abstraction layer (`IIdentityProvider`)**: Enables parallel operation of on-prem Active Directory (Kerberos) and Microsoft Entra ID (Azure AD / OIDC) without code changes to business components.
- **Service accounts & M2M access**: Authentication via OAuth2 client credentials or mutual TLS (mTLS). In the gateway the caller is represented as a service principal with an `SP-<client_id>` SID and receives dedicated, time-limited consents with a technical justification.
- **Single governance domain**: A deployment is one governance domain; there is no tenant dimension. Row restrictions of customer tables are expressed as per-table row filters, access-profile row scopes, virtual filters or caller attribute predicates.

---

### 2.16 `Mcp` (Enterprise Model Context Protocol Server & AI Data Guardrails)

Exposes authorized GraphQL persisted queries as typed tools for autonomous AI agents (Anthropic Claude, AutoGen, LangChain) over standards-compliant Server-Sent Events (SSE) and JSON-RPC 2.0.

| Property | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `Mcp:Enabled` | `bool` | `true \| false` | `false` | Enables the MCP server (streamable HTTP at `Mcp:EndpointPath`, official MCP C# SDK, stateless). |
| `Mcp:EndpointPath` | `string` | URL path | `"/mcp"` | Path of the MCP endpoint (streamable HTTP). |
| `Mcp:MaxTokensPerCall` | `int` | `256 .. 128000` | `4096` | Maximum token budget per tool call; prevents context window overflows. |
| `Mcp:MaxResultRows` | `int` | `1 .. 10000` | `100` | Maximum `query_sql` page size (a larger `page.size`, or a call without `page`, is run at this size before execution and the result carries `_meta.pageSizeCapped: true` when an explicit size was reduced; `next` stays valid) and upper limit of result rows for `query_dataset`, `call_procedure`, `sample_rows` and `invoke_api` data reads, of the changes `get_changes` returns per call, and of the groups of `query_metrics` (its `limit` is lowered to this value before the metric query runs; without a positive `limit` this value applies). A smaller `limit` in the request is kept, a larger one never raises the limit; an invalid `limit` (0, negative, not an integer) is rejected. If rows of those tools were truncated, the result carries `truncated: true` and `rowCap`. `sample_rows` additionally stays limited to 20 rows. It no longer applies to `query_graphql`. A value `<= 0` falls back to `100`. |
| `Mcp:AllowedOperations` | `string[]` | GraphQL operations | `[]` | Allowlist of approved queries. |

> `warn_allow_unmasked_ai_access` and `danger_bypass_mcp_auth` live exclusively under `Insecure` (ADR-012, phase 4).

The server is stateless: every request runs with the identity of its own HTTP request, there are no MCP sessions and no legacy SSE transport (`/mcp/sse`, `/mcp/message`) any more. If Entra ID or AD FS is enabled, the gateway publishes the OAuth metadata (RFC 9728) at `/.well-known/oauth-protected-resource<EndpointPath>` with these issuers as authorization servers; 401 responses of the MCP endpoint point to it via `WWW-Authenticate: Bearer resource_metadata=…`. This way MCP clients find out without further configuration where to obtain a token.

The dataset tools `search_catalog`, `describe_dataset`, `query_graphql` and `sample_rows` ([F-AI-11](features/f-ai-11-mcp-dataset-tools.md)) are always registered and need no entry in `AllowedOperations`. Agents preferably query data with `query_graphql`. Every MCP tool is decided by the Access Decision Point; consent, row filters and masking apply in every case.

```json
"Mcp": {
  "Enabled": true,
  "EndpointPath": "/mcp",
  "MaxTokensPerCall": 4096,
  "MaxResultRows": 100,
  "AllowedOperations": [
    "query_customers",
    "query_invoices"
  ]
}
```

### 2.17 `DuckDbOlap` & `ArrowExport` (In-Memory OLAP & Arrow IPC Streaming)

| Key | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `DuckDbOlap:Enabled` | `bool` | `true \| false` | `false` | Enables the embedded in-memory DuckDB vector engine (`F-DATA-03`). |
| `DuckDbOlap:MaxMemory` | `string` | e.g. `"512MB"`, `"2GB"` | `"256MB"` | Maximum RAM quota per DuckDB session (`PRAGMA max_memory`). |
| `DuckDbOlap:MaxThreads` | `int` | `1 .. 8` | `2` | Maximum thread count for parallel SIMD execution. |
| `DuckDbOlap:MaxStagedRowsPerTable` | `int` | `1000 .. 5000000` | `250000` | Upper limit of staged rows per temporary source table. |
| `DuckDbOlap:MaxResultRows` | `int` | `1 ..` | `50000` | Upper limit of the rows of an OLAP result; a smaller `limit` in the request is kept. |
| `DuckDbOlap:QueryTimeoutSeconds` | `int` | `1 .. 300` | `60` | Timeout for analytical in-memory DuckDB queries; it also covers authorization and the source reads of the request. |
| `DuckDbOlap:MaxTempDirectorySize` | `string` | e.g. `"256MB"`, `"0B"` | `"256MB"` | Maximum size of the session spill directory (`PRAGMA max_temp_directory_size`). Authoritative for all DuckDB sessions; `WebSql:CrossSource:MaxTempDirectorySize` was removed. |
| `DuckDbOlap:MaxTableCount` | `int` | `1 ..` | `10` | Maximum distinct tables of one request. |
| `DuckDbOlap:MaxTotalStagedRows` | `int` | `1 ..` | `500000` | Maximum staged rows across all tables of one request. |
| `DuckDbOlap:MaxStagedBytesPerTable` | `long` | `1 ..` | `67108864` | Maximum estimated bytes staged from one table (every request). |
| `DuckDbOlap:MaxTotalStagedBytes` | `long` | `1 ..` | `67108864` | Maximum estimated bytes staged by one request (every request). |
| `DuckDbOlap:MaxConcurrentQueries` | `int` | `1 .. 64` | `2` | Cap on concurrent OLAP requests per replica. |
| `DuckDbOlap:MaxSqlLength` | `int` | `1 ..` | `32768` | Maximum length of the client SQL text. |
| `ArrowExport:Enabled` | `bool` | `true \| false` | `false` | Enables the binary zero-copy Apache Arrow export (`F-DATA-04`). |
| `ArrowExport:BatchSize` | `int` | `100 .. 100000` | `10000` | Row count per streamed Arrow RecordBatch. |
| `ArrowExport:MaxRowsPerExport` | `int` | `1000 .. 10000000` | `1000000` | Maximum row count per export operation. |

Every DuckDB session of the gateway (cross-source statements, OLAP requests, the table cache) runs in the time zone UTC, independent of the zone of the host or container (`TZ`). In these sessions `current_date`, `LOCALTIMESTAMP`, and casts, `date_trunc` and `EXTRACT` of values with time zone therefore give UTC results.

```json
"DuckDbOlap": {
  "Enabled": true,
  "MaxMemory": "1GB",
  "MaxThreads": 2,
  "MaxStagedRowsPerTable": 250000,
  "QueryTimeoutSeconds": 30
},
"ArrowExport": {
  "Enabled": true,
  "BatchSize": 10000,
  "MaxRowsPerExport": 1000000
}
```


#### `WebSql:CrossSource` (federation switch and limits)

| Key | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `WebSql:CrossSource:Enabled` | `bool` | `true \| false` | `false` | Federation switch. When `false`, requests that join several data sources are denied on every transport, including OLAP. |
| `WebSql:CrossSource:AllowedTransports` | `string[]` | `WebSql`, `Trino`, `Rest`, `Mcp`, `ArrowExport`, `SqlEndpoints`, `AsyncJob`, `Olap` (case-insensitive) | `["WebSql", "Trino"]` | Transports that may run cross-source queries. A configured list replaces the default entirely (list every transport you need); an empty list allows none. `Olap` is never implied: add it explicitly to allow cross-source requests on `POST /api/v1/olap/query`. An unknown or blank name aborts the start. A start-up warning is logged when `Olap` is listed while `Enabled` is `false`. |
| `WebSql:CrossSource:MaxTableCount` | `int` | `1 ..` | `5` | Maximum distinct tables of a cross-source request. |
| `WebSql:CrossSource:MaxStagedRowsPerTable` / `MaxTotalStagedRows` | `int` | `1 ..` | `50000` / `200000` | Row budgets of the SQL federation. |
| `WebSql:CrossSource:MaxStagedBytesPerTable` / `MaxTotalStagedBytes` | `long` | `1 ..` | `33554432` / `134217728` | Byte budgets; the OLAP endpoint uses the smaller of these and the `DuckDbOlap` values for cross-source requests. |
| `WebSql:CrossSource:TimeoutSeconds` | `int` | `1 ..` | `30` | Timeout of the SQL federation. |
| `WebSql:CrossSource:MaxParallelSourceReads` | `int` | `1 .. 16` | `4` | Upper bound on source reads run concurrently by one staging request; independent reads run in parallel up to this bound, `1` reads one source at a time. |
| `WebSql:CrossSource:AllowNonEquiJoins` | `bool` | `true \| false` | `false` | Permits cross joins and non-equi joins in cross-source statements (SQL federation and OLAP). |

`WebSql:CrossSource:MaxMemory` and `WebSql:CrossSource:MaxTempDirectorySize` were removed; they never had an effect. Use `DuckDbOlap:MaxMemory` and `DuckDbOlap:MaxTempDirectorySize`. A start-up warning is logged when the old keys are still present. Non-positive limits, an unparsable `DuckDbOlap:MaxMemory` or `MaxTempDirectorySize`, `MaxConcurrentQueries` below 1, and `MaxThreads` outside `1 .. 8` abort the start.

### 2.19 `WebSql` (Governed SQL & Trino REST Protocol)

Autheris accepts read-only SQL in the Trino grammar over HTTP, on its own endpoint and through the Trino client protocol. A subset of Trino is supported; the tested clients and the known differences are listed below and in [F-DATA-02](features/f-data-02-governed-websql.md).

| Property | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `WebSql:Enabled` | `bool` | `false` | Enables the WebSQL and Trino statement endpoints. |
| `WebSql:DefaultDataSourceName` | `string` | `"default"` | Default data source when no catalog/data source is specified explicitly. |
| `WebSql:DefaultMaxRows` | `long` | `1000` | Rows of a query without `LIMIT` (`POST /api/v1/sql`). |
| `WebSql:MaxAllowedRows` | `long` | `10000` | Upper limit for an explicit `LIMIT` (`0` = no upper limit). |
| `WebSql:ExecutionTimeoutSeconds` | `int` | `30` | Maximum timeout for query execution in the backend. |
| `WebSql:AllowDml` | `bool` | `false` | Allows write operations (`INSERT`, `UPDATE`, `DELETE`) based on explicitly approved write rules (`WriteRules`) in consents/access profiles. Startup fails unless `WebSql:MaxAffectedRows` is greater than 0, and a cluster-wide idempotency store (`Caching:Redis:Enabled = true`) is configured. DML on `/api/v1/sql` requires the `Idempotency-Key` header. |
| `WebSql:MaxAffectedRows` | `long` | `1000` | Maximum permitted row count for DML; exceeding it triggers an automatic rollback. |
| `WebSql:RejectUnfilteredDml` | `bool` | `true` | Prevents unfiltered `UPDATE`/`DELETE` statements (`WHERE 1=1`, `WHERE true`). |
| `WebSql:DataSourceMappings` | `Dictionary<string, string>` | `{}` | Logical data source name (catalog `source_name`) to `DataSources:Connections` key, one hop. A dbt database enabled as `WebSql:DefaultDataSourceName` or in `DataSources:Allowlist` without an entry here takes the connection of its `Dbt:DatabaseMappings` entry (see below). |

```json
"WebSql": {
  "Enabled": true,
  "DefaultDataSourceName": "default",
  "DefaultMaxRows": 1000,
  "MaxAllowedRows": 10000,
  "ExecutionTimeoutSeconds": 30,
  "AllowDml": false,
  "MaxAffectedRows": 1000,
  "RejectUnfilteredDml": true
}
```

#### Memory of finished statement results

A finished result of an asynchronous or Trino statement stays in the memory of its replica until it expires (`WebSql:StatementRetentionMinutes`, default 5), so that the client can fetch its pages. The gateway limits this memory; the limits are fixed:

| Limit | Value | Reason |
| :--- | :--- | :--- |
| One result | 64 MiB | The limit of every buffered result. |
| All results of one user | 192 MiB | Three results of the largest size, or the 10 statements of `WebSql:MaxConcurrentSessionsPerUser` with up to 19 MiB each. A BI tool with one service account can run several statements in parallel. |
| All results of a replica | 256 MiB | Separate from the 512 MiB for running requests. While others need room, one user keeps only an equal part (see below). |

When a limit is reached, or a user has more finished and running statements than `WebSql:MaxConcurrentSessionsPerUser`, older results are released in this order: results the client got to the last page, then results that are not in use, and last results in use. A result is in use for two minutes after it finished and after each fetched page. One exception keeps a single account from holding its full share while others need room: when the results of another user do not fit, an account that holds more than an equal part (256 MiB divided by the accounts with results) gives way first, down to that part, even while its client is paging. The newest result is never released. A client that asks for a released result gets the state `FAILED` with the error `WEBSQL_RESULT_RELEASED` and has to run the statement again. Every release is logged as a warning and counted in `autheris_websql_results_released_total` with the labels `reason` (`memory`, `sessions`) and `paging` (`True` when a client was still fetching). If results are released while a client is paging, lower the row limits of the transport, run fewer statements in parallel, use a service account per tool, or raise `WebSql:MaxConcurrentSessionsPerUser` when the reason is `sessions`.

#### Data-changing statements (DML) checklist

A WebSQL `INSERT`, `UPDATE` or `DELETE` passes these checks in order; each refusal writes a `WEBSQL_DML_REJECTED` audit record whose `denyCode` names the check (the HTTP response keeps its fixed message):

| Requirement | Refusal (`denyCode`) |
| :--- | :--- |
| `WebSql:AllowDml = true` | `DML_DISABLED` |
| The token is not marked read-only and carries the capability scope **`Sql.Write`** in `scp` (Entra) or in the RFC 9068 `scope` claim (realm, ADFS). The scope is a capability, not a data scope. | `READ_ONLY_TOKEN` (403 `SQL_POLICY_VIOLATION`) |
| A canonical user identity and an `Idempotency-Key` header (1 to 128 ASCII characters); the idempotency store is reachable | `IDENTITY_REQUIRED`, `IDEMPOTENCY_KEY_REQUIRED`, `IDEMPOTENCY_CONFLICT`, `IDEMPOTENCY_UNAVAILABLE` |
| The request's data source is allowed and resolves to a connection (`WebSql:DataSourceMappings`) | `DATA_SOURCE_NOT_ALLOWED`, `DATA_SOURCE_NOT_MAPPED` |
| The table is catalogued under the request's data source: its `source_name` equals the effective data source. dbt-synced tables carry the dbt database as `source_name`, so request that name (with its mapping), not the connection key. | `TABLE_SOURCE_MISMATCH`, `TABLE_NOT_REGISTERED`, `TABLE_INACTIVE` |
| No row policy reads the target table | `TARGET_READ_BY_ROW_POLICY` |
| An approved write rule (`WriteRule`) covers the operation and every written column | `WRITE_DENIED` with `policyReason` (for example `no_write_grant`) |
| The compiler's write rules (listed columns, no masked or write-protected column) | `COMPILE_REJECTED` with `policyReason` (for example `column_not_writable`) |
| The connection has a `WriteConnectionString` | `WRITE_CONNECTION_MISSING` |

`policyReason` is a closed rule code; no record carries a value, a column value or the statement text. DML is accepted on `POST /api/v1/sql` only; the Trino protocol and MCP `query_sql` refuse it (`DML_TRANSPORT_NOT_WIRED`).

A consent with write rules follows the request and approval workflow. Separation of duties refuses self-approval without exception, so a complete request-to-approval run needs a second user as approver; there is no configuration bypass.

#### dbt databases and `WebSql:DataSourceMappings`

The dbt sync registers tables under the dbt `database` as `source_name` and resolves the connection through `Dbt:DatabaseMappings`. WebSQL resolves the same name through `WebSql:DataSourceMappings`. When a dbt database is a data source the operator already enables (`WebSql:DefaultDataSourceName` or `DataSources:Allowlist`) and has no explicit WebSQL entry, the gateway derives `WebSql:DataSourceMappings:<database>` from the dbt mapping at startup and logs one Information line per derived entry (names only). An explicit WebSQL entry always wins. The derivation never adds a data source to the allowlist, never applies to a database that is itself a connection key, and skips a dbt target that is not an existing connection or is itself a mapping key (the startup warning then remains).

```json
"Dbt": { "DatabaseMappings": { "lwe_dap_dev": "kostentransparenz_dbx" } },
"DataSources": { "Allowlist": ["lwe_dap_dev"] }
```

#### Row Limits per Transport (`RowLimits`)

All SQL transports run through the same WebSQL pipeline. Without their own values, `WebSql:DefaultMaxRows` and `WebSql:MaxAllowedRows` apply; per transport, each of the two values can be overridden individually:

| Key | Transport | Additional upper limit |
|---|---|---|
| `RowLimits:Trino:DefaultMaxRows` / `:MaxAllowedRows` | Trino protocol (`POST /v1/statement`) | – |
| `RowLimits:Parquet:...` | WebSQL with `Accept: application/vnd.apache.parquet` | `ParquetEgress:MaxRowsPerFile` |
| `RowLimits:SqlEndpoints:...` | Declared SQL endpoints (`/api/v1/queries/...`) | – |
| `RowLimits:ArrowExport:...` | Arrow-Export (`POST /api/v1/export/arrow`) | `Arrow:MaxExportRows` |
| `RowLimits:AsyncJob:...` | Asynchronous query jobs (`POST /api/v1/jobs/query`) | – |

OData has its own entry that does not fall back to `WebSql`: `RowLimits:OData:DefaultMaxRows` (page size without `$top`, default 100) and `RowLimits:OData:MaxAllowedRows` (ceiling of `$top`, default 1000; 0 or less keeps 1000).

Results that reach the limit are reported as truncated: a `truncated` body flag and `X-Autheris-Truncated: true` on WebSQL (synchronous and asynchronous statements), procedures, SQL endpoints, REST data, OLAP, Arrow export and async jobs (status and download); for Parquet additionally `X-Export-Truncated`; OData sends the header only and keeps the standard payload. Trino reports the `AUTHERIS_ROW_LIMIT` warning, GraphQL `extensions.pagination.isTruncated`, MCP tools `truncated` with `rowCap`.

Answers with rows of a data product that could not be refreshed are marked too. A `live` or `onDemand` product whose reload fails answers with its last result for a limited time: until `maxStaleness` when the product sets it, otherwise 1 minute for `live` and 15 minutes after the ttl for `onDemand`; after that the read answers `503 PRODUCT_STALE`. Every HTTP answer with such rows carries the header `X-Autheris-Stale-As-Of` with the UTC load time of the oldest of them. The JSON bodies of WebSQL (synchronous and asynchronous statements), REST data, async jobs and MCP tools also carry it as `staleAsOf`, GraphQL as `extensions.staleAsOf`, and Trino as the warning `AUTHERIS_STALE_DATA`. The field and the header are absent when all rows are current. After a failed load reads wait before one of them loads again: 10 seconds, doubled with every failure up to 5 minutes; 1 to 15 minutes when waiting does not repair the cause (a definition that the source refuses, missing rights, a load limit). A changed definition is loaded at once.

```json
"RowLimits": {
  "Parquet": { "MaxAllowedRows": 1000000 },
  "Trino": { "DefaultMaxRows": 10000, "MaxAllowedRows": 100000 }
}
```

#### Trino Client Protocol (`/v1/statement`)

Trino clients connect to the gateway as to a Trino coordinator. The tested clients with their versions, the supported statements and the known differences from Trino are listed in [F-DATA-02, section 4.1](features/f-data-02-governed-websql.md#41-trino-client-protocol-post-v1statement). The channel is switched with `WebSql:Enabled`; it has no switch of its own.

- **Routes:**
  - `POST /v1/statement`: the statement in the request body as text.
  - `GET /v1/statement/executing/{id}/{token}` and `GET /v1/statement/queued/{id}/{token}`: the next result. Clients follow the absolute `nextUri` of the last response and do not build these paths themselves.
  - `DELETE` on the same two paths: cancels the statement (`204 No Content`).
- **Waiting for a result:** a response waits up to one second for the statement by default. `X-Trino-Wait-Timeout` or the query parameter `maxWait` changes this (at most 300 seconds). A statement that needs longer answers with the state `RUNNING` and a `nextUri`.
- **Request headers:**
  - `X-Trino-User`: Required by the protocol. It is not an identity: the caller is always the authenticated user.
  - `X-Trino-Catalog`: Default catalog (data source) of table names without a catalog, of `SHOW` statements and of `information_schema`.
  - `X-Trino-Schema`: Default schema of table names without a schema.
  - `X-Trino-Prepared-Statement`: The prepared statements of the client session. The gateway stores none. At most 64 statements and 16,384 encoded characters; above that `PREPARE` is refused and `EXECUTE IMMEDIATE` can be used. The web server accepts 32 KB for all headers of a request and refuses a larger request without a Trino error, so a login token of more than about 14 KB leaves less room for prepared statements.
  - `X-Trino-Source`: Recorded as `clientSource` (at most 128 characters) in the audit entry of the request, for every statement, and in the entry of a governed query on one data source. Other entries of the same statement (per table, across data sources, a refused write) do not repeat it. It is a label chosen by the client.
  - `X-Trino-Wait-Timeout`: How long a request waits for a synchronous result (e.g. `5s`, `500ms`, `1m`).
  - Every other `X-Trino-*` header (session properties, roles, transaction, time zone, client tags, spooled encodings) is accepted and has no effect.
- **Response headers:** `X-Trino-Added-Prepare`, `X-Trino-Deallocated-Prepare`, `X-Trino-Set-Catalog` and `X-Trino-Set-Schema` announce the session changes of `PREPARE`, `DEALLOCATE PREPARE` and `USE`.
- **Table names:** `<catalog>.<schema>.<table>`, `<schema>.<table>` or `<table>` with the session defaults. A statement may name another catalog than the session; tables of more than one catalog need `WebSql:CrossSource`. The catalog is removed before the statement is sent to the source.

### 2.20 `VirtualFilters` (Virtual Filters & Access Profiles)

Controls the management and cluster synchronization of relation-based row filters ([`F-GOV-09`](features/f-gov-09-virtual-filters.md)).

| Property | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `VirtualFilters:MaxRemovals` | `int` | `10` | Maximum number of bindings a GitOps sync may remove without `?force=true`. Removing widens the grantee's visibility rights; `0` disables the guard. |
| `VirtualFilters:GenerationCheckSeconds` | `int` | `5` | Interval in seconds at which a gateway instance reconciles the generation with the database. `0` checks on every access. |
| `RowFilters:SubqueryStrategy` | `enum` | `Exists` | SQL strategy for row-filter subqueries built as SQL text: `Exists` (`EXISTS (SELECT 1 ...)`), `InCorrelated` or `In`. Applies to the REST data API, OLAP and federated staging, governed aggregations, procedures and change detection. **No effect on the governed SQL compiler** (WebSQL, Trino protocol, Arrow IPC over HTTP, async jobs, SQL endpoints, MCP SQL tools), which always emits correlated policy subqueries; a non-default value is reported as a startup warning (`Configuration: Gateway:RowFilters:SubqueryStrategy ... has no effect ...`). |
| `Logging:LogGeneratedSql` | `bool` | `false` | Diagnostic switch for logging generated target SQL queries including RLS and virtual filter predicates. |

```json
"VirtualFilters": {
  "MaxRemovals": 10,
  "GenerationCheckSeconds": 5
},
"RowFilters": {
  "SubqueryStrategy": "Exists"
},
"Logging": {
  "LogGeneratedSql": false
}
```

---

### 2.21 `Governance:IndividualGrants` (Time-Bound Individual Grants)

Optional operator limits of individual grants (`User` / `ServicePrincipal` grantees and individual access profile assignments). There are **no compiled-in ceilings**: grants may be valid for multiple years. The overall maximum validity comes from the required `Governance:Grants:MaxDuration` setting (ISO-8601, for example `P5Y`; startup fails without it, `DefaultDuration` must not exceed it). A per-class value below can only **shorten** that maximum for its class; unset (`null`) means no class-specific limit, and a value below 1 aborts startup. Group and role grants take no class limit, but an explicit expiry is bounded by `MaxDuration` too. Details and error codes: [F-GOV-22](features/f-gov-22-time-bound-individual-grants.md).

| Key | Type | Range | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `RegularMaxDays` | `int?` | `>= 1` | unset | Regular data. Also the read-time clamp of user consents when set. |
| `SensitiveMaxDays` | `int?` | `>= 1` | unset | Sensitive / PII tables (unclassifiable tables count as sensitive). |
| `UnmaskedMaxDays` | `int?` | `>= 1` | unset | Individual `Unmasked` access. |
| `PrivilegedMaxDays` | `int?` | `>= 1` | unset | Individual privileged functional rights. |
| `ServicePrincipalMaxDays` | `int?` | `>= 1` | unset | Service principals as direct grantees. Also their read-time clamp when set. |
| `CustomerRegularMaxDays` | `int?` | `>= 1` | unset | Regular data for customer-realm users. |
| `AllowCustomerUnmasked` | `bool` | | `false` | Allows individual `Unmasked` grants in customer realms. |
| `AllowCustomerPrivileged` | `bool` | | `false` | Allows individual privileged grants in customer realms. |
| `RoleConversionHintAfterRenewals` | `int` | `1 .. 10` | `2` | Renewals after which a conversion to a group/role mapping is suggested. |
| `CampaignRequiredAfterRenewals` | `int` | `1 .. 10` | `3` | Renewals after which a direct extension is refused and a campaign decision is required. |

```json
"Governance": {
  "Grants": {
    "DefaultDuration": "P1Y",
    "MaxDuration": "P5Y",
    "DeclarativeMaxDuration": "P5Y"
  },
  "IndividualGrants": {
    "SensitiveMaxDays": 365,
    "UnmaskedMaxDays": 180
  }
}
```

### 2.22 Governance domain and catalog caller classes

A deployment is **one governance domain**; there is no tenant dimension and no configuration selects one. Every former tenancy key fails start-up on presence, whatever its value and spelling (for example `Gateway__Tenancy__DefaultTenantId`), and the message names its replacement. The full list is in [Upgrading to the single governance domain](operations-runbook.md#13-upgrading-to-the-single-governance-domain).

A request carrying an `X-Tenant-ID` header is rejected before authentication with `400 TENANT_HEADER_NOT_SUPPORTED` (the value is never echoed); the Envoy ext_authz check route is exempt because it forwards the headers of the checked upstream request.

**Identity realms.** Identity realms are read from `Authentication:Realms` once at start and registered in the realm registry. Changes to `Authentication:Realms` need an application restart: the realm registry is initialised once at start-up and is not reloaded. Every realm admits into the one governance domain. A realm that must admit only some directories or customers sets an admission filter:

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `Authentication:Realms:Realms:<id>:Admission:ClaimName` | `string` | unset | Claim whose value decides admission. Unset or empty disables the filter. |
| `Authentication:Realms:Realms:<id>:Admission:AllowedValues` | `string[]` | `[]` | Admitted claim values (exact, ordinal). A principal is admitted only when it carries exactly one distinct value of the claim and that value is listed; a missing, conflicting or unlisted value is denied (fail closed, the value is never echoed). A claim name without values, values without a claim name, or an empty value fail start-up. |
| `Authentication:Realms:AllowMixedAudiences` | `bool` | `false` | Explicit opt-in to configure a workforce realm (`EntraWorkforce`, `Adfs`, `Kerberos`, or the realm id `workforce-entra`) and a customer realm (`EntraExternalId`, `AzureAdB2C`, `Customer`) together. Both share the one governance domain; without the opt-in such a configuration fails start-up. |

**Roles.** `GatewayAdmin` is the platform administrator role; `TenantAdmin`, `PlatformAdmin` and `ClusterAdmin` are accepted as aliases. It does not imply `GovernanceAdmin`, the filter, caller-attribute, data-product, deputy-sync or consent-reviewer roles. Role values are matched unprefixed: a prefixed value (`x:Role`) grants nothing.

**Catalog caller classes.** Every catalog channel (REST `/api/v1/catalog/*`, GraphQL `catalog`, MCP tools and resources, `invoke_api`, Trino/Arrow/Iceberg metadata) decides the caller class from the authenticated principal only, through one resolver:

| Caller | Catalog view |
| :--- | :--- |
| `GatewayAdmin` | whole catalog |
| `GovernanceAdmin` (catalog owner) | whole catalog |
| Everybody else | consent path: tables and columns allowed by the caller's active consents |
| No principal, unauthenticated | nothing |

**Semantic metric catalog.** The in-memory semantic catalog (dbt semantic manifest, metric queries) holds the one semantic manifest of the deployment. `GET /api/v1/analytics/metrics` returns the full metric definition (filter template, type parameters, meta) only to `GovernanceAdmin` and `DbtAdmin`; everybody else gets name, type, label, description and unit, and only for metrics whose semantic models (ratio and derived inputs included) the caller can discover. This is the same decision as MCP `list_metrics` and `describe_metric`, also for agent tokens; without a discovery decision the list is empty (fail closed), and the `ETag` hashes the filtered list.

#### Behaviour notes

- Deployments with ReBAC enabled need a consent **and** a ReBAC permission to discover a dataset (intersection).
- `GET /api/v1/catalog/datasources` and its MCP equivalents are administrator-only.
- `AllowAuthenticatedCatalogDiscovery` has no effect.
- `sample_rows(synthetic: true)` needs the administrator view or an active table consent.
- Search recall is reduced for column-restricted callers.
- The semantic manifest import (`POST /api/v1/integrations/dbt/semantic-manifest`) replaces the semantic manifest of the deployment.

---

### 2.23 Owner keys in the dbt governance import

Per-table data owners do not exist; Data Governance assigns owner groups to containers (domains). A `POST /api/v1/integrations/dbt/governance` payload whose table item carries `owner`, `owners`, `group` or `groups` is rejected as a whole (`dbt_owner_import_disabled`); nothing is written. The former `Gateway:Dbt:ImportDataOwners` switch is removed and stops startup when configured. The manifest sync (`/sync`) keeps `meta.owner` only as a suggestion.

## 3. Deployment & Environment Variables

```bash
# ASP.NET Core Hosting & Environment
ASPNETCORE_ENVIRONMENT=Production
ASPNETCORE_URLS=http://+:5000

# High Availability
Gateway__HighAvailability__DrainDelaySeconds=5
Gateway__HighAvailability__QueryTimeoutSeconds=30
Gateway__HighAvailability__ShutdownTimeoutSeconds=40
Gateway__HighAvailability__TerminationGracePeriodSeconds=60

# Authentication & security
Gateway__Authentication__Domain=CORP.LOCAL
Gateway__Authentication__ServicePrincipalName=HTTP/gateway.corp.local
Gateway__Authentication__RequireKerberosOnly=true
Gateway__Authentication__EnableTestAuthHandler=false

# Governance database
Gateway__GovernanceDb__Provider=PostgreSql
Gateway__GovernanceDb__ConnectionString="Host=pg-ha.corp.local;Database=governance;Username=autheris_app;Password=<secret>;SSL Mode=VerifyFull"

# Caching & Redis Cluster
Gateway__Caching__Redis__Configuration="redis-ha.corp.local:6379,abortConnect=false,ssl=true,password=SecretRedisPass!"
Gateway__Caching__EpochValidation__FailClosedOnSensitiveTables=true

# Secrets & keys
Gateway__DataMasking__HmacKeyId=key-2026-q1
Gateway__DataMasking__HmacSecretKeyVaultRef=GQL-HMAC-SECRET-KEY

# GraphQL & origin security
Gateway__GraphQL__EnableIntrospection=false
Gateway__GraphQL__EnableBananaCakePop=false
Gateway__GraphQL__TrustedOrigins__0=https://bi.corp.local
Gateway__GraphQL__TrustedOrigins__1=https://portal.corp.local

```

### 3.2 Example Kubernetes Deployment & ConfigMap

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gql-gateway
  namespace: data-governance
spec:
  replicas: 3
  selector:
    matchLabels:
      app: gql-gateway
  template:
    metadata:
      labels:
        app: gql-gateway
    spec:
      terminationGracePeriodSeconds: 60
      containers:
        - name: gateway
          image: registry.corp.local/gql-gateway:latest
          ports:
            - containerPort: 5000
          resources:
            requests:
              cpu: "1000m"
              memory: "1Gi"
            limits:
              cpu: "4000m"
              memory: "2Gi"
          lifecycle:
            preStop:
              exec:
                command: ["/bin/sh", "-c", "sleep 5"]
          livenessProbe:
            httpGet:
              path: /health/live
              port: 5000
            initialDelaySeconds: 10
            periodSeconds: 10
            timeoutSeconds: 3
            failureThreshold: 3
          # pod-local conditions only; shared dependency outages never fail it (operations runbook, degradation model)
          readinessProbe:
            httpGet:
              path: /health/ready
              port: 5000
            initialDelaySeconds: 5
            periodSeconds: 3
            timeoutSeconds: 6
            failureThreshold: 1
          envFrom:
            - configMapRef:
                name: gql-gateway-config
            - secretRef:
                name: gql-gateway-secrets
```

### 3.3 Traefik Ingress & ForwardAuth Integration (Kubernetes)

When Autheris runs in Kubernetes behind **Traefik**, Traefik handles authentication (e.g. via Authelia, Keycloak or Authentik) and forwards the verified identity attributes to Autheris.

#### 3.3.1 Traefik ForwardAuth Middleware

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: forward-auth
  namespace: data-governance
spec:
  forwardAuth:
    address: https://auth.corp.local/api/verify
    trustForwardHeader: true
    authResponseHeaders:
      - X-Forwarded-User
      - X-Forwarded-Email
      - X-Forwarded-Groups
      - X-Forwarded-Roles
```

> [!SECURITY]
> **No tenant header**: Autheris has one governance domain and reads no tenant from the proxy. The removed keys `Authentication:ForwardAuth:TenantHeader`, `TrustUpstreamTenant` and `AllowedTenantIds` fail the start; the upstream proxy decides who is admitted. A client request that carries `X-Tenant-ID` is rejected with `400 TENANT_HEADER_NOT_SUPPORTED`.

#### 3.3.2 Traefik Shared-Secret Middleware (Anti-Spoofing)

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: gateway-shared-secret
  namespace: data-governance
spec:
  headers:
    customRequestHeaders:
      X-Forwarded-Secret: "<GENERATE_STRONG_SECRET>" # openssl rand -base64 32
```

#### 3.3.3 Traefik IngressRoute

```yaml
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: gql-gateway-ingress
  namespace: data-governance
spec:
  entryPoints:
    - websecure
  routes:
    - match: Host(`graphql.corp.local`) && PathPrefix(`/graphql`)
      kind: Rule
      middlewares:
        - name: forward-auth
        - name: gateway-shared-secret
      services:
        - name: gql-gateway
          port: 5000
  tls:
    secretName: corp-wildcard-tls
```

---

## 4. Configuration Profiles Compared

| Parameter | Development (`appsettings.Development.json`) | Production (`appsettings.Production.json`) |
| :--- | :--- | :--- |
| `Logging:LogLevel:Default` | `Debug` | `Information` / `Warning` |
| `Authentication:EnableTestAuthHandler` | `true` (allows test header) | `false` (**mandatory**) |
| `Authentication:RequireKerberosOnly` | `false` | `true` |
| `Authentication:ForwardAuth:Enabled` | `false` / `true` for tests | `true` (behind K8s Traefik Ingress) |
| `Authentication:ForwardAuth:RequireTrustedProxy` | `false` | `true` (validates Traefik pod CIDRs) |
| `GovernanceDb:Provider` | `PostgreSql` or `SqlServer` (connection string required) | `PostgreSql` or `SqlServer` (TLS with certificate validation) |
| `Caching:EpochValidation:FailClosed` | `false` | `true` (Zero-Trust Fail-Closed) |
| `GraphQL:EnableIntrospection` | `true` | `false` |
| `GraphQL:EnableBananaCakePop` | `true` (Nitro IDE in the browser) | `false` |
| `GraphQL:PersistedQueriesOnly` | `false` | `true` (recommended) |
| `DataMasking:HmacSecretKeyVaultRef` | `"DEV_INSECURE_TEST_KEY_ONLY"` | Secret name (**validated**) |
| `Audit:TierBAggregationWindowSeconds` | `5` seconds | `60` seconds |

---

## 5. Production Rollout Checklist

Before releasing a new production environment, verify the following items:

- [ ] **Auth security**: `Gateway:Authentication:EnableTestAuthHandler` is set to `false`.
- [ ] **ForwardAuth / Traefik trust**: In Kubernetes deployments `RequireTrustedProxy = true` is set, `TrustedNetworks` contains only the Traefik ingress pod CIDR and `SharedSecretKeyVaultRef` is configured.
- [ ] **Cryptography**: `Gateway:DataMasking:HmacSecretKeyVaultRef` resolves to a real secret (mounted file or environment) and not to dev defaults.
- [ ] **Introspection**: `Gateway:GraphQL:EnableIntrospection` and `EnableBananaCakePop` are set to `false`.
- [ ] **Zero-Trust fail-closed**: `Gateway:Caching:EpochValidation:FailClosedOnSensitiveTables` is `true`.
- [ ] **Anti-CSRF & CORS**: `Gateway:GraphQL:TrustedOrigins` contains only verified domains (no wildcard `*` in production!).
- [ ] **High availability**: K8s `terminationGracePeriodSeconds` is greater than `DrainDelaySeconds + ShutdownTimeoutSeconds + 10s`.
- [ ] **Proxy security**: `Gateway:ReverseProxy:KnownNetworks` restricts trusted IPs to the actual ingress controllers.
- [ ] **Real data sources**: `Gateway:DataSources` contains valid connection strings for production business databases.
