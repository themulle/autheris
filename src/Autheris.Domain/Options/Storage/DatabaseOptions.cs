using System.ComponentModel.DataAnnotations;

namespace Autheris.Domain.Options;

public sealed class SqlDataSourceOptions
{

    /// <summary>
    /// O10: Maximum number of concurrent table reads (OData, GraphQL, MCP, kernel) per user and table on each replica. Further
    /// requests get 429 with Retry-After instead of occupying another database worker and pool connection.
    /// 0 disables the limit.
    /// </summary>
    [Range(0, 1000)] public int MaxConcurrentReadsPerUserAndTable { get; init; } = 4;

    /// <summary>
    /// How long a read waits in process for a free slot of <see cref="MaxConcurrentReadsPerUserAndTable"/> before it gets
    /// 429 with Retry-After, in milliseconds. The wait holds no database worker and no pool connection. 0 means an
    /// immediate 429. The maximum is 10000.
    /// </summary>
    [Range(0, 10000)] public int TableReadWaitTimeoutMs { get; init; } = 2000;

    /// <summary>
    /// Per-source connection settings keyed by data source name (case-insensitive). Supports <c>ResultCacheTtlSeconds</c>
    /// (<c>0..3600</c>; default <c>0</c>) for WebSQL result cache lifetime per source — a per-request <c>resultCache.maxAgeSeconds</c>
    /// can shorten it, never extend it. Also supports <c>SqlServerVersion</c> (SQL Server: 2017|2019|2022; default 2017).
    /// </summary>
    public Dictionary<string, DataSourceConnectionOptions> Connections { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Channel-neutral allowlist of logical data source names (exact, case-insensitive; no wildcards). A data source is enabled for
    /// every channel (REST, WebSQL, GraphQL, OData, MCP, Trino and the rest) or for none: <c>WebSql:DefaultDataSourceName</c> is always
    /// enabled, every other source must be listed here. A <c>WebSql:DataSourceMappings</c> key, or a catalog entry does not
    /// enable a source. An empty list enables only the default data source.
    /// </summary>
    public List<string> Allowlist { get; init; } = [];

    /// <summary>
    /// WP-X0c: how long the column types and collations read from the database metadata are cached, in seconds.
    /// The hard maximum is 300; configuration can only lower it. A larger value fails the startup.
    /// </summary>
    [Range(1, 300)] public int CatalogCacheTtlSeconds { get; init; } = 300;

    /// <summary>Global settings of the declarative HTTP data sources (web-api tables).</summary>
    public HttpDataSourceOptions Http { get; init; } = new();

}

public sealed class DataSourceConnectionOptions
{
    public string Provider { get; init; } = string.Empty; // "SqlServer", "PostgreSql", "Oracle", "Databricks"
    public string ConnectionString { get; init; } = string.Empty;

    /// <summary>
    /// WebSQL result cache: time to live in seconds of cached results of this data source (0..3600). 0 (default) switches the cache off
    /// for the source. Needs <c>WebSql:ResultCacheMaxMegabytes</c> greater than 0 and <c>EnforcementMode</c> AutherisEnforced.
    /// A per-request <c>resultCache.maxAgeSeconds</c> can shorten this TTL, never extend it.
    /// </summary>
    public int ResultCacheTtlSeconds { get; init; } = 0;

    /// <summary>
    /// WebSQL result cache: tables (<c>schema.table</c>, case-insensitive) of this data source whose results may be cached. Empty means all
    /// tables of the source; a statement that reads any other table is not cached.
    /// </summary>
    public IReadOnlyList<string> ResultCacheTables { get; init; } = [];

    /// <summary>
    /// Dedicated connection string used exclusively for governed DML write statements. Read queries never use this connection string.
    /// </summary>
    public string? WriteConnectionString { get; init; }

    [Range(1, 300)] public int CommandTimeoutSeconds { get; init; } = 30;

    /// <summary>
    /// Issue #238: Policy enforcement mode (AutherisEnforced, Delegated, DelegatedDefenceInDepth).
    /// </summary>
    public EnforcementMode EnforcementMode { get; init; } = EnforcementMode.AutherisEnforced;

    /// <summary>
    /// Issue #132: Administrative co-location group identifier for SQL Server data sources
    /// hosted on the same physical database instance with symmetric credentials.
    /// </summary>
    public string? CoLocationGroup { get; init; }

    /// <summary>
    /// Issue #132: Optional explicit physical server name or host for identity verification (e.g. @@SERVERNAME).
    /// </summary>
    public string? ServerName { get; init; }

    /// <summary>
    /// SQL Server only: every session of this data source runs <c>SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED</c>
    /// ("dirty read"). Reads then neither wait for nor block writers (no shared locks), at the price of seeing uncommitted,
    /// possibly rolled back rows and occasionally missing or duplicating rows during page splits. Meant for analytical reads
    /// on busy operational databases; default false. Ignored by other providers (PostgreSQL has no dirty reads).
    /// </summary>
    public bool ReadUncommitted { get; init; }

    /// <summary>
    /// SQL Server only: circuit breaker against Active Directory / SQL login lockout. After a credential failure (error 18456, 18452, a rejected
    /// login or a credential-type NTLM failure) the factory refuses further connections of this data source, without contacting the server, for
    /// this many seconds (fail closed). The block is per credential identity (connection string + WindowsAuth settings): a changed configuration
    /// lifts it. Network, timeout and server state failures (shutdown, startup, failover, database unavailable, severity 20+) never open it.
    /// Each replica has its own breaker. <c>0</c> disables the breaker. Default 300.
    /// </summary>
    [Range(0, 86400)] public int LoginFailureCooldownSeconds { get; init; } = 300;

    /// <summary>
    /// Issue #124: operator/data-owner consent allowing dynamic key-set pushdown filters with the keys of another data source
    /// to be imported and executed against this target data source during cross-source WebSQL joins. Default false (fail closed).
    /// Joins between two tables of this data source use its own keys and need no consent.
    /// </summary>
    public bool AllowKeySetImport { get; init; } = false;

    /// <summary>
    /// Issue #129 (BC-129-03): the connection may serve the privileged caller attribute lookup (a fixed read of the registered attribute
    /// table under the gateway service identity). It must use a dedicated read-only login. Default false: attribute-table providers fail
    /// closed (<c>SOURCE_NOT_ALLOWED</c>).
    /// </summary>
    public bool CallerAttributeLookupAllowed { get; init; }

    /// <summary>
    /// Issue #129 (BC-129-03, F-8): the owner records that the lookup login is NOT dedicated (shares the governed login). Honoured only
    /// in Development; elsewhere it is ignored and the provider fails closed unless <see cref="CallerAttributeDedicatedLogin"/> is set.
    /// </summary>
    public bool CallerAttributeSharedLoginAcknowledged { get; init; }

    /// <summary>Issue #129 (BC-129-03): operator attestation that the connection's login is dedicated, read-only, SELECT on the attribute tables only.</summary>
    public bool CallerAttributeDedicatedLogin { get; init; }

    /// <summary>
    /// Oracle only: Key Vault reference of the database password. Outside Development the connection string
    /// must not contain a plaintext <c>Password</c>; the factory injects the resolved secret when it opens the connection.
    /// </summary>
    public string? PasswordKeyVaultRef { get; init; }

    /// <summary>
    /// Oracle only: permits non-TLS TCP connections (<c>tcp://</c>, <c>(PROTOCOL=TCP)</c>, or EZConnect) outside
    /// Development when set to <c>true</c>. Default <c>false</c> requires TCPS outside Development. Non-privileged account
    /// rules, plaintext password prohibition, and Key Vault secret requirements still apply. Ignored by other providers.
    /// </summary>
    public bool AllowTcp { get; init; }

    /// <summary>
    /// SQL Server only: engine major version 2017, 2019 or 2022 of this source; unset = 2017 (portable SQL). Selects syntax only
    /// (2022: native IS [NOT] DISTINCT FROM); masks and row filters keep identical semantics. Any other value, or the setting on
    /// another provider, fails startup. Kept as text on purpose: the configuration binder silently drops a dictionary entry whose
    /// numeric value does not parse, so a numeric type would hide a typo instead of failing startup.
    /// </summary>
    public string? SqlServerVersion { get; init; }

    /// <summary>
    /// WP-X0b: default schema pinned on every connection rental. PostgreSQL: <c>search_path = pg_catalog, &lt;schema&gt;, pg_temp</c>;
    /// Oracle: <c>CURRENT_SCHEMA</c>. SQL Server ignores it. Validated against <see cref="DefaultSchemaPolicy"/>; the
    /// value is only ever passed as a bound parameter and quoted by the database (<c>format('%I')</c>,
    /// <c>DBMS_ASSERT.ENQUOTE_NAME</c>), never concatenated on the client.
    /// </summary>
    public string? DefaultSchema { get; init; }

    /// <summary>
    /// WP-X0b: the connection factory refuses to hand out a PostgreSQL or Oracle connection of this data source unless
    /// <see cref="DefaultSchema"/> is set and valid (SQL_SOURCE_UNAVAILABLE, fail closed), and startup validation refuses the start
    /// for such a source. Default <c>true</c> since X1: the schema pin (<c>search_path</c>, <c>CURRENT_SCHEMA</c>) is what makes an
    /// unqualified table name resolve to the governed table. A source that no WebSQL path reaches may opt out with <c>false</c>; a
    /// WebSQL-reachable PostgreSQL or Oracle source always needs the schema. Other providers ignore the flag.
    /// </summary>
    public bool RequireDefaultSchema { get; init; } = true;

    /// <summary>Databricks only (WP-X0i): Statement Execution API settings. Required when<c>Provider</c> is databricks.</summary>
    public DatabricksDataSourceOptions? Databricks { get; init; }

    /// <summary>
    /// SQL Server only (Issue #102): Windows Authentication (NTLM via <c>gss-ntlmssp</c> or Kerberos via <c>libgssapi-krb5-2</c>)
    /// settings for Linux containers and non-domain hosts. Passwords are resolved exclusively via secret references or
    /// <c>NTLM_USER_FILE</c> and never placed into the connection string or logs.
    /// </summary>
    public SqlServerWindowsAuthOptions? WindowsAuth { get; init; }

    /// <summary>
    /// Returns a connection options copy configured to connect using the dedicated <paramref name="writeConnectionString"/>.
    /// </summary>
    public DataSourceConnectionOptions ForWriteExecution(string writeConnectionString)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(writeConnectionString);
        return new DataSourceConnectionOptions
        {
            Provider = Provider,
            ConnectionString = writeConnectionString,
            WriteConnectionString = WriteConnectionString,
            CommandTimeoutSeconds = CommandTimeoutSeconds,
            EnforcementMode = EnforcementMode,
            CoLocationGroup = CoLocationGroup,
            ServerName = ServerName,
            ReadUncommitted = false,
            LoginFailureCooldownSeconds = LoginFailureCooldownSeconds,
            AllowKeySetImport = AllowKeySetImport,
            CallerAttributeLookupAllowed = CallerAttributeLookupAllowed,
            CallerAttributeSharedLoginAcknowledged = CallerAttributeSharedLoginAcknowledged,
            CallerAttributeDedicatedLogin = CallerAttributeDedicatedLogin,
            PasswordKeyVaultRef = PasswordKeyVaultRef,
            AllowTcp = AllowTcp,
            SqlServerVersion = SqlServerVersion,
            DefaultSchema = DefaultSchema,
            RequireDefaultSchema = RequireDefaultSchema,
            Databricks = Databricks,
            WindowsAuth = WindowsAuth,
            ResultCacheTtlSeconds = ResultCacheTtlSeconds,
            ResultCacheTables = ResultCacheTables
        };
    }
}

/// <summary>Windows authentication mode for SQL Server data sources on Linux/Windows (Issue #102).</summary>
public enum SqlServerWindowsAuthMode
{
    /// <summary>Windows authentication helper disabled (standard SQL login or host-level ambient SSPI).</summary>
    None = 0,

    /// <summary>Automatic detection based on configured credentials (NTLM user file / Domain+Username+PasswordRef vs. Kerberos keytab/cache).</summary>
    Auto = 1,

    /// <summary>NTLM authentication via <c>gss-ntlmssp</c> (<c>NTLM_USER_FILE</c> in <c>DOMAIN:USER:PASSWORD</c> format).</summary>
    Ntlm = 2,

    /// <summary>Kerberos authentication via <c>libgssapi-krb5-2</c> (<c>krb5.conf</c> and keytab or credential cache).</summary>
    Kerberos = 3
}

/// <summary>
/// Issue #102: Windows authentication (NTLM / Kerberos) configuration for a SQL Server data source running in a container.
/// Ensures <c>Integrated Security=true</c> is used with GSSAPI (<c>gss-ntlmssp</c> / <c>libgssapi-krb5-2</c>) without storing
/// plaintext passwords in connection strings or configuration files.
/// </summary>
public sealed class SqlServerWindowsAuthOptions
{
    /// <summary>Authentication mechanism mode (<see cref="SqlServerWindowsAuthMode.Auto"/>, <see cref="SqlServerWindowsAuthMode.Ntlm"/>, or <see cref="SqlServerWindowsAuthMode.Kerberos"/>).</summary>
    public SqlServerWindowsAuthMode Mode { get; init; } = SqlServerWindowsAuthMode.Auto;

    /// <summary>Active Directory NetBIOS domain or realm name (for example <c>LWEW2K</c>).</summary>
    public string? Domain { get; init; }

    /// <summary>Active Directory service account user name without domain prefix (for example <c>lwesvcbidbreportread</c>).</summary>
    public string? Username { get; init; }

    /// <summary>
    /// Secret reference for the Active Directory password (for example <c>file:/run/secrets/lwe_bi_password</c> or a Key Vault secret name).
    /// Outside Development, plaintext passwords in configuration are rejected (fail closed).
    /// </summary>
    public string? PasswordRef { get; init; }

    /// <summary>
    /// Optional explicit path to a pre-mounted <c>NTLM_USER_FILE</c> in <c>DOMAIN:USER:PASSWORD</c> format (permissions <c>0400</c> or <c>0600</c>).
    /// When omitted and <see cref="Domain"/>, <see cref="Username"/>, and <see cref="PasswordRef"/> are set, Autheris materializes a restricted
    /// (<c>0600</c>) NTLM user file in its private GSS state directory (<c>/app/data/gss</c>).
    /// </summary>
    public string? NtlmUserFilePath { get; init; }

    /// <summary>Optional path to <c>krb5.conf</c> for Kerberos authentication (sets <c>KRB5_CONFIG</c> when specified).</summary>
    public string? KerberosConfigPath { get; init; }

    /// <summary>Optional path to a Kerberos client keytab file (sets <c>KRB5_CLIENT_KTNAME</c> when specified).</summary>
    public string? KerberosKeytabPath { get; init; }

    /// <summary>Optional path to a Kerberos credential cache file (sets <c>KRB5CCNAME</c> when specified).</summary>
    public string? KerberosCachePath { get; init; }

    /// <summary>Optional explicit SQL Server Service Principal Name (for example <c>MSSQLSvc/sqlhost.corp.local:1433@CORP.LOCAL</c>).</summary>
    public string? ServicePrincipalName { get; init; }

    /// <summary>
    /// Issue #102: selects the NTLM path. <c>true</c> uses .NET's built-in managed NTLM (<c>System.Net.Security.UseManagedNtlm</c>) with a
    /// per-connection <c>Microsoft.Data.SqlClient.SspiContextProvider</c> backed by <see cref="System.Net.Security.NegotiateAuthentication"/>
    /// (no native library needed). <c>false</c> never sets the switch and never creates the provider, so SqlClient uses the native
    /// GSSAPI stack (<c>gss-ntlmssp</c> / <c>NTLM_USER_FILE</c>). When not configured (<c>null</c>) the process environment variable
    /// <c>DOTNET_System_Net_Security_UseManagedNtlm</c> decides (<c>true</c>/<c>1</c> or <c>false</c>/<c>0</c>); when that is unset or invalid, managed NTLM is used.
    /// See <see cref="ManagedNtlmPolicy"/>.
    /// </summary>
    public bool? UseManagedNtlm { get; init; }

    /// <summary>
    /// Diagnosis only (default <c>false</c>): <c>true</c> makes the managed NTLM path send no TLS channel binding for this source. This weakens
    /// Extended Protection for Authentication (EPA): a server that requires EPA rejects the login (error 18452), and a server that allows it
    /// accepts a login that is no longer bound to the TLS session. Use it only to test whether channel binding causes a managed NTLM failure,
    /// then turn it off again. A warning is logged when it is on. It has no effect on TLS itself or on the native GSSAPI path.
    /// </summary>
    public bool DisableChannelBinding { get; init; }
}

/// <summary>
/// Issue #238: Governed enforcement mode for a data source connection.
/// </summary>
public enum EnforcementMode
{
    /// <summary>Autheris evaluates row filters, column masks, and table access controls directly (default).</summary>
    AutherisEnforced = 0,

    /// <summary>Autheris performs coarse admission; row-level security and column masking are delegated to the native source (e.g. Unity Catalog).</summary>
    Delegated = 1,

    /// <summary>Both Autheris policies and native data source policies are applied concurrently.</summary>
    DelegatedDefenceInDepth = 2
}

/// <summary>Authentication modes of the Databricks Statement Execution client.</summary>
public enum DatabricksAuthMode
{
    /// <summary>OAuth machine-to-machine (service principal client credentials).</summary>
    OAuthM2M = 0,

    /// <summary>Personal access token.</summary>
    Pat = 1,

    /// <summary>OAuth 2.0 On-Behalf-Of (OBO) token exchange for Azure Databricks (Issue #238).</summary>
    OAuthObo = 2
}

/// <summary>How the Databricks Statement Execution client receives query results.</summary>
public enum DatabricksResultDisposition
{
    /// <summary>JSON rows inside the API response, bounded by <see cref="DatabricksDataSourceOptions.ByteLimit"/> (default).</summary>
    Inline = 0,

    /// <summary>Arrow chunks downloaded from pre-signed cloud storage links and streamed row by row (opt-in).</summary>
    ExternalLinks = 1
}


/// <summary>
/// Issue #238: Configuration for Azure Databricks OAuth 2.0 On-Behalf-Of (OBO) token exchange.
/// </summary>
public sealed class DatabricksOboOptions
{
    /// <summary>Entra ID tenant ID (for authority URL resolution). When omitted, "common" or configured authority is used.</summary>
    public string? TenantId { get; init; }

    /// <summary>Application (client) ID of the Azure Databricks application registration.</summary>
    public string? ClientId { get; init; }

    /// <summary>Key Vault reference or secret value for the confidential client application.</summary>
    public string? ClientSecretRef { get; init; }

    /// <summary>Unsupported and rejected at startup; configure <see cref="ClientSecretRef"/> instead.</summary>
    [Obsolete("Databricks OBO client certificate assertions are not supported; configure ClientSecretRef instead.")]
    public string? ClientCertificateRef { get; init; }

    /// <summary>Azure Databricks resource scope (default: 2ff814a6-3304-4ab8-85cb-cd0e6f879c1d/.default).</summary>
    public string Scopes { get; init; } = "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d/.default";

    /// <summary>Optional custom Entra ID authority URL (e.g. for national clouds).</summary>
    public string? Authority { get; init; }
}

public sealed class DatabricksAuthOptions
{
    public DatabricksAuthMode Mode { get; init; } = DatabricksAuthMode.OAuthM2M;

    /// <summary>OAuth M2M: service principal application id.</summary>
    public string? ClientId { get; init; }

    /// <summary>OAuth M2M: secret reference of the service principal secret.</summary>
    public string? ClientSecretRef { get; init; }

    /// <summary>PAT mode: secret reference for the personal access token.</summary>
    public string? PatRef { get; init; }

    /// <summary>OAuth OBO settings (Issue #238).</summary>
    public DatabricksOboOptions? Obo { get; init; }

    /// <summary>Optional custom OAuth token endpoint for OAuthM2M mode.</summary>
    public string? TokenEndpoint { get; init; }
}

/// <summary>
/// Settings of one Databricks SQL warehouse data source. The default OAuth token endpoint is
/// <c>https://{Host}/oidc/v1/token</c>; an optional custom endpoint may be configured via <see cref="DatabricksAuthOptions.TokenEndpoint"/>.
/// </summary>
public sealed class DatabricksDataSourceOptions
{
    /// <summary>Exact workspace host name (no scheme, port, path or wildcard), for example <c>adb-123.azuredatabricks.net</c>.</summary>
    public string Host { get; init; } = string.Empty;

    public string WarehouseId { get; init; } = string.Empty;
    public string Catalog { get; init; } = "main";
    public string Schema { get; init; } = "default";
    public DatabricksAuthOptions Auth { get; init; } = new();

    /// <summary>Server-side wait per call; clamped to 5-50 seconds (09 item 6).</summary>
    public int WaitTimeoutSeconds { get; init; } = 30;

    /// <summary>Maximum inline result size in bytes (also bounds the response buffer).</summary>
    [Range(1024, 104857600)] public long ByteLimit { get; init; } = 26214400;

    /// <summary>Delay between status polls in milliseconds.</summary>
    [Range(10, 10000)] public int PollIntervalMilliseconds { get; init; } = 500;

    /// <summary>
    /// Result transfer of row-returning commands: <c>Inline</c> (default) or <c>ExternalLinks</c>, which streams Arrow chunks from
    /// pre-signed cloud storage links. <c>ExternalLinks</c> requires <see cref="ExternalLinkAllowedHosts"/>.
    /// </summary>
    public DatabricksResultDisposition ResultDisposition { get; init; } = DatabricksResultDisposition.Inline;

    /// <summary>
    /// Storage hosts that external links may point to: an exact host name (<c>acct.dfs.core.windows.net</c>) or a suffix with a
    /// leading dot (<c>.dfs.core.windows.net</c>). Links to any other host are refused.
    /// </summary>
    public IReadOnlyList<string> ExternalLinkAllowedHosts { get; init; } = [];

    /// <summary>Maximum bytes downloaded for one result with <c>ExternalLinks</c>; a larger result fails without partial data.</summary>
    [Range(1024d, 107374182400d)]
    public long MaxStreamedBytes { get; init; } = 1073741824;

    /// <summary>Maximum rows read for one result with <c>ExternalLinks</c>; a larger result fails without partial data.</summary>
    [Range(1d, 1000000000d)]
    public long MaxStreamedRows { get; init; } = 10000000;

    /// <summary>
    /// Chunks of one <c>ExternalLinks</c> result downloaded ahead of the chunk being read, in parallel and in pooled memory; rows are
    /// still delivered in strict chunk order. At most this many chunk bodies plus the one being read are held at once, charged
    /// to the process-wide in-flight byte budget; when that budget is exhausted the result falls back to fewer chunks ahead, down
    /// to one at a time. <c>0</c> streams one chunk at a time without buffering ahead.
    /// </summary>
    [Range(0, 8)]
    public int ExternalLinkPrefetchChunks { get; init; } = 3;

    /// <summary>Provisioning of approved grants as Unity Catalog privileges; null when the data source is not provisioning-managed.</summary>
    public DatabricksProvisioningOptions? Provisioning { get; init; }
}

/// <summary>WP-X0b, strict identifier rule for<see cref="DataSourceConnectionOptions.DefaultSchema"/>.</summary>
public static partial class DefaultSchemaPolicy
{
    // \z instead of $: in .NET "$" also matches before a trailing line feed.
    [System.Text.RegularExpressions.GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_$#]{0,127}\z", System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex Pattern();

    public static bool IsValid(string? schema) => schema is not null && Pattern().IsMatch(schema);
}

/// <summary>
/// Single rule that selects between managed NTLM and the native GSSAPI (<c>gss-ntlmssp</c>) path for SQL Server Windows authentication:
/// an explicit <see cref="SqlServerWindowsAuthOptions.UseManagedNtlm"/> wins; otherwise the environment variable
/// <see cref="EnvironmentVariableName"/> (<c>true</c>/<c>1</c>/<c>false</c>/<c>0</c>) decides; otherwise managed NTLM is used.
/// </summary>
public static class ManagedNtlmPolicy
{
    public const string EnvironmentVariableName = "DOTNET_System_Net_Security_UseManagedNtlm";

    public static bool Resolve(bool? configured, Func<string, string?>? getEnvVar = null)
    {
        if (configured is { } explicitValue)
        {
            return explicitValue;
        }

        string? raw = (getEnvVar ?? Environment.GetEnvironmentVariable)(EnvironmentVariableName)?.Trim();
        if (string.Equals(raw, "false", StringComparison.OrdinalIgnoreCase) || raw == "0")
        {
            return false;
        }

        return true;
    }
}
