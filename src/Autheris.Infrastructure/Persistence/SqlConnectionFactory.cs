using System.Data.Common;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Oracle.ManagedDataAccess.Client;

namespace Autheris.Infrastructure.Persistence;

public sealed class SqlConnectionFactory : ISqlConnectionFactory
{
    private readonly bool _requireOracleTcps;
    private readonly bool _productionSecrets;
    private readonly IKeyVaultSecretProvider? _secrets;
    private readonly IHostEnvironment? _environment;
    private readonly IServiceProvider? _services;
    private readonly Microsoft.Extensions.Logging.ILogger? _logger;
    private readonly SqlLoginCircuitBreaker _loginBreaker;
    private Autheris.Application.DataSources.IDataSourceOptionsResolver? _profileResolver;

    public SqlConnectionFactory()
        : this(null, null)
    {
    }

    /// <summary>Oracle connections must use TCPS everywhere except in Development.</summary>
    public SqlConnectionFactory(IHostEnvironment? environment)
        : this(environment, null)
    {
    }

    /// <summary>
    /// Oracle connections must use TCPS and a Key Vault password everywhere except in Development
    /// (<see cref="DataSourceConnectionOptions.PasswordKeyVaultRef"/>).<paramref name="services"/> resolves the Databricks REST
    /// client (WP-X0j); without it a Databricks data source is refused (fail closed).
    /// </summary>
    public SqlConnectionFactory(IHostEnvironment? environment, IKeyVaultSecretProvider? secrets, IServiceProvider? services = null, TimeProvider? timeProvider = null)
        : this(environment, secrets, services, timeProvider, requireOracleTcps: environment is null || !environment.IsDevelopment())
    {
    }

    internal SqlConnectionFactory(IHostEnvironment? environment, IKeyVaultSecretProvider? secrets, IServiceProvider? services, TimeProvider? timeProvider, bool requireOracleTcps)
    {
        _environment = environment;
        _secrets = secrets;
        _services = services;
        _logger = services?.GetService<Microsoft.Extensions.Logging.ILogger<SqlConnectionFactory>>();
        _loginBreaker = new SqlLoginCircuitBreaker(timeProvider, _logger);
        _requireOracleTcps = requireOracleTcps;
        _productionSecrets = environment is null || !environment.IsDevelopment();
    }

    /// <summary>RR-L5-01: Session settings required by the literal escaping in <c>DatabaseDialect.EscapeSqlLiteral</c>.</summary>
    public const string PostgreSqlSessionInitializationSql = "SET standard_conforming_strings = on";

    /// <summary>Dirty read for SQL Server sessions of data sources with <c>ReadUncommitted</c> (reads take no shared locks).</summary>
    public const string SqlServerReadUncommittedSql = "SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED";

    /// <summary>Test seam: creates the SQL Server driver connection instead of <see cref="SqlConnection"/>.</summary>
    internal Func<string, DbConnection>? SqlServerDriverConnectionFactory { get; init; }

    /// <summary>Test seam: clears the pool of a SQL Server driver connection (default <see cref="SqlClientPoolEvictor"/>).</summary>
    internal ISourcePoolEvictor? SqlServerPoolEvictor { get; init; }

    public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default) =>
        CreateOpenConnectionAsync(options, retryFailedProbe: true, ct);

    private async Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, bool retryFailedProbe, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (DataSourceProvider.Is(options.Provider, DatabaseDialect.Databricks))
        {
            // WP-X0j: no ADO.NET driver and no connection string; the facade sends every statement through the hardened REST client.
            var databricks = await CreateDatabricksConnectionAsync(options, ct).ConfigureAwait(false);
            return new MetadataGuardedConnection(databricks, DatabaseDialect.Databricks, rule => ReportViolation(DatabaseDialect.Databricks, rule));
        }

        if (string.IsNullOrWhiteSpace(options.ConnectionString))
        {
            throw new ArgumentException("Connection string cannot be empty for SQL data source.", nameof(options));
        }

        if (!DataSourceProvider.TryResolveDialect(options.Provider, out var dialect))
        {
            throw UnsupportedProvider(options.Provider);
        }

        // WP-X0b: checked on every rental and before any network traffic, so a reloaded or incomplete data source never
        // connects unpinned. A present value must always be valid, even when the source does not require one.
        bool schemaPinned = dialect is DatabaseDialect.PostgreSql or DatabaseDialect.Oracle;
        if (schemaPinned && options.DefaultSchema is not null && !DefaultSchemaPolicy.IsValid(options.DefaultSchema))
        {
            throw new SqlSourceUnavailableException("The data source default schema is invalid.");
        }

        if (schemaPinned && options.RequireDefaultSchema && string.IsNullOrWhiteSpace(options.DefaultSchema))
        {
            throw new SqlSourceUnavailableException("The data source requires a default schema and has none.");
        }

        string connectionString = options.ConnectionString;
        SspiContextProvider? sqlServerSspiProvider = null;
        if (dialect == DatabaseDialect.Oracle)
        {
            // validated before any network traffic.
            OracleConnectionStringPolicy.Validate(connectionString, requireTcps: _requireOracleTcps && !options.AllowTcp);
            connectionString = ResolvePassword(dialect, options, connectionString);
        }
        else if (dialect == DatabaseDialect.SqlServer)
        {
            // Lockout protection: while the login breaker is open nothing is resolved and the server is not contacted (fail closed).
            _loginBreaker.ThrowIfOpen(options);
            // Issue #102: validate and configure Managed NTLM (System.Net.Security.UseManagedNtlm) / GSSAPI (gss-ntlmssp / libgssapi-krb5-2) before opening.
            connectionString = SqlServerWindowsAuthConfigurator.PrepareConnection(options, _secrets, _environment, out sqlServerSspiProvider);
            connectionString = ResolvePassword(dialect, options, connectionString);
            LogAuthPathOnce(options);
        }
        else if (dialect == DatabaseDialect.PostgreSql)
        {
            connectionString = ResolvePassword(dialect, options, connectionString);
        }

        if (_requireOracleTcps && ConnectionTlsPolicy.ValidateDialect(dialect, connectionString, allowOracleTcp: options.AllowTcp) is { } tlsError)
        {
            throw new InvalidOperationException(tlsError);
        }

        // Pool size, default command timeout and (SQL Server) pool blocking period from the data source profile; the connection string wins.
        connectionString = ApplyProfile(dialect, options, connectionString);

        DbConnection connection = dialect switch
        {
            DatabaseDialect.SqlServer => SqlServerDriverConnectionFactory?.Invoke(connectionString) ?? CreateSqlServerConnection(connectionString, sqlServerSspiProvider),
            DatabaseDialect.PostgreSql => new Npgsql.NpgsqlConnection(WithNoTypeLoading(connectionString)),
            // CR-ADG-07: the raw driver connection never leaves this factory; every command is created with BindByName = true.
            DatabaseDialect.Oracle => new BindByNameOracleConnection(new OracleConnection(connectionString)),
            _ => throw UnsupportedProvider(options.Provider)
        };

        // SQL Server: a failure that leaves the session unusable (here or in any later command or read) clears the pool of the connection.
        var recovery = dialect == DatabaseDialect.SqlServer
            ? new SqlServerConnectionRecovery(ResolveDataSourceName(options, matchWriteConnection: true), SqlServerPoolEvictor, _services?.GetService<SourceConnectionFailureTracker>(), _logger)
            : null;

        var opened = false;
        try
        {
            try
            {
                await connection.OpenAsync(ct).ConfigureAwait(false);
            }
            catch (Exception openEx) when (dialect == DatabaseDialect.SqlServer)
            {
                var classified = HandleSqlServerOpenFailure(openEx, options, connection, sqlServerSspiProvider, recovery);
                if (ReferenceEquals(classified, openEx)) throw;
                throw classified;
            }

            if (dialect == DatabaseDialect.SqlServer)
            {
                _loginBreaker.RecordSuccess(options);
            }

            opened = true;

            if (connection is Npgsql.NpgsqlConnection pgConn)
            {
                // RR-L5-01: Row-filter literals are escaped for standard_conforming_strings = on (backslashes are
                // literal). Enforce that mode on every session instead of relying on the server default; with "off"
                // a trailing backslash would escape the closing quote (SQL injection).
                await using var initCmd = pgConn.CreateCommand();
                initCmd.CommandText = PostgreSqlSessionInitializationSql;
                await initCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

                if (options.DefaultSchema is not null)
                {
                    // WP-X0b: search_path = pg_catalog, <schema>, pg_temp; the schema is a bound value quoted by format('%I').
                    await using var pinCmd = pgConn.CreateCommand();
                    pinCmd.CommandText = SessionPinning.PostgreSqlSearchPathPinSql;
                    AddParameter(pinCmd, "@schema", options.DefaultSchema);
                    SessionPinning.EnsurePinned(await pinCmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as bool?, "search_path");
                }
            }

            if (connection is BindByNameOracleConnection)
            {
                // pinned and verified on every pool rental, so one caller's session state never reaches another.
                await using var pinCmd = connection.CreateCommand();
                pinCmd.CommandText = OracleSessionInitialization.PinAndVerifyBlock;
                await pinCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

                if (options.DefaultSchema is not null)
                {
                    // WP-X0b: the schema is bound; DBMS_ASSERT proves existence and quotes it inside the database.
                    await using var schemaCmd = connection.CreateCommand();
                    schemaCmd.CommandText = SessionPinning.OracleSchemaPinBlock;
                    AddParameter(schemaCmd, "schema", options.DefaultSchema);
                    await schemaCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }
            }

            if (dialect == DatabaseDialect.SqlServer)
            {
                // WP-X0b: ANSI options are pinned on every rental; pooled sessions are reset to the login defaults. This is also the
                // probe of a pooled session: one a cancelled or timed-out command left unusable fails here and is never handed out.
                await using var ansiCmd = connection.CreateCommand();
                ansiCmd.CommandText = SessionPinning.SqlServerAnsiPinSql;
                await ansiCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

                await using var verifyCmd = connection.CreateCommand();
                verifyCmd.CommandText = SessionPinning.SqlServerAnsiVerifySql;
                SessionPinning.EnsurePinned(Convert.ToInt32(await verifyCmd.ExecuteScalarAsync(ct).ConfigureAwait(false)) == 1, "ansi_options");
            }

            if (options.ReadUncommitted && dialect == DatabaseDialect.SqlServer)
            {
                // The ANSI pin above restored the default isolation level of the pooled session; the setting is applied on every open.
                await using var isolationCmd = connection.CreateCommand();
                isolationCmd.CommandText = SqlServerReadUncommittedSql;
                await isolationCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            // the raw driver connection never leaves this factory: every statement is checked for source metadata reads first.
            return WrapWithMetadataGuard(connection, dialect, recovery);
        }
        catch (Exception ex)
        {
            // a pooled session that fails its pinning commands must not be handed out again: its pool is cleared and the rental is retried
            // once with a fresh session. A rental the caller cancelled is not retried and only clears the pool for a broken session.
            var probeFailed = opened && recovery is not null && !ct.IsCancellationRequested;
            if (probeFailed)
            {
                recovery!.ObserveFailedProbe(connection, ex);
            }
            else if (connection.State != System.Data.ConnectionState.Closed)
            {
                recovery?.Observe(connection, ex);
            }

            await connection.DisposeAsync().ConfigureAwait(false);
            if (!probeFailed || !retryFailedProbe)
            {
                throw;
            }
        }

        return await CreateOpenConnectionAsync(options, retryFailedProbe: false, ct).ConfigureAwait(false);
    }

    private Exception HandleSqlServerOpenFailure(
        Exception openEx,
        DataSourceConnectionOptions options,
        DbConnection connection,
        SspiContextProvider? sqlServerSspiProvider,
        SqlServerConnectionRecovery? recovery)
    {
        var managedProvider = sqlServerSspiProvider as ManagedNtlmSspiContextProvider;
        var classified = SqlServerWindowsAuthConfigurator.ClassifyOpenException(
            openEx, options, managedNtlmUsed: managedProvider is not null, managedNtlmFailure: managedProvider?.LastFailure);
        _loginBreaker.RecordFailure(options, classified);
        if (managedProvider is not null && classified is SqlServerWindowsAuthException { Category: SqlServerWindowsAuthFailureCategory.NtlmNegotiation })
        {
            // The client could not build the NTLM token: drop the pool (rate-limited) and, with it, the shared provider of that
            // pool, so the next open starts from a fresh pool and provider and no state of this login is kept.
            if (recovery?.ObserveSspiFailure(connection, openEx) == true)
            {
                ManagedNtlmProviderCache.Shared.Invalidate(managedProvider);
            }
        }

        return classified;
    }

    /// <summary>Npgsql loads types from <c>pg_type</c>/<c>pg_catalog</c> on first open; that is a metadata read on Autheris's behalf and stays off.</summary>
    internal static string WithNoTypeLoading(string connectionString)
    {
        // the connection string keeps Npgsql's own pooling per connection string; the data-source builder would need a cached data source per string.
#pragma warning disable CS0618
        return new Npgsql.NpgsqlConnectionStringBuilder(connectionString) { ServerCompatibilityMode = Npgsql.ServerCompatibilityMode.NoTypeLoading }.ConnectionString;
#pragma warning restore CS0618
    }

    /// <summary>Wraps a driver connection in <see cref="MetadataGuardedConnection"/> wired to factory violation telemetry.</summary>
    internal DbConnection WrapWithMetadataGuard(DbConnection connection, DatabaseDialect dialect, SqlServerConnectionRecovery? recovery = null) =>
        new MetadataGuardedConnection(connection, dialect, rule => ReportViolation(dialect, rule), recovery);

    /// <summary>Warning and audit event for a blocked statement: dialect and rule id only, never the statement.</summary>
    private void ReportViolation(DatabaseDialect dialect, string rule)
    {
        _logger?.LogWarning("SourceMetadataReadBlocked: a statement for a {Dialect} data source was blocked by rule {Rule}.", dialect, rule);
        try
        {
            var writer = _services?.GetService<IAuditWriter>();
            _ = writer?.RecordBestEffortAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.SourceMetadataReadBlocked,
                Decision = "DENY",
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new { rule, dialect = dialect.ToString() })
            });
        }
        catch (Exception)
        {
            // best effort: the statement is blocked either way.
        }
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<DataSourceConnectionOptions, object> LoggedAuthPaths = new();

    /// <summary>Logs the SQL Server authentication path once per data source configuration (no secrets).</summary>
    private void LogAuthPathOnce(DataSourceConnectionOptions options)
    {
        if (_logger is null || !LoggedAuthPaths.TryAdd(options, new object()))
        {
            return;
        }

        _logger.LogInformation(
            "SQL Server data source authentication path: {AuthPath} (managed NTLM setting: {UseManagedNtlm}).",
            SqlServerWindowsAuthConfigurator.DescribeAuthPath(options),
            ManagedNtlmPolicy.Resolve(options.WindowsAuth?.UseManagedNtlm));

        if (options.WindowsAuth is { DisableChannelBinding: true })
        {
            _logger.LogWarning(
                "SQL Server data source {DataSource} has WindowsAuth:DisableChannelBinding=true: managed NTLM sends no TLS channel binding, which weakens Extended Protection for Authentication. Use it for diagnosis only and turn it off again.",
                ResolveDataSourceName(options, matchWriteConnection: true) ?? "unnamed");
        }
    }

    private async Task<DbConnection> CreateDatabricksConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct)
    {
        var settings = options.Databricks
            ?? throw new ArgumentException("A Databricks data source requires its Databricks section.", nameof(options));
        if (!DatabricksHostPolicy.IsValidHost(settings.Host))
        {
            throw new ArgumentException("The Databricks host must be one exact DNS name without scheme, port, path or wildcard.", nameof(options));
        }

        var client = _services?.GetService<DatabricksStatementExecutionClient>()
            ?? throw new NotSupportedException("The Databricks REST client is not registered; a Databricks data source cannot be opened.");

        // The client resolves the section by data source name; the options instance is the configured one, so find its name by identity.
        string? dataSourceName = ResolveDataSourceName(options, matchWriteConnection: false);

        var delegationContext = _services?.GetService<IDelegationContextProvider>()?.ResolveDelegationContext();
        var connection = new DatabricksDbConnection(client, settings, dataSourceName, delegationContext);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        return connection;
    }

    /// <summary>
    /// The configured name of <paramref name="options"/> in <c>Gateway:DataSources:Connections</c>: the entry it is (by identity, in the
    /// startup or the current configuration snapshot), else the one entry with the same provider and connection string (callers such as
    /// CDC hand over an entry of another snapshot) or, with <paramref name="matchWriteConnection"/>, whose write connection it was derived
    /// from. Null when no entry or more than one entry matches.
    /// </summary>
    private string? ResolveDataSourceName(DataSourceConnectionOptions options, bool matchWriteConnection)
    {
        var startup = _services?.GetService<IOptions<GatewayOptions>>()?.Value.DataSources.Connections;
        var current = _services?.GetService<IOptionsMonitor<GatewayOptions>>()?.CurrentValue.DataSources.Connections;
        if ((FindByIdentity(startup, options) ?? FindByIdentity(current, options)) is { } byIdentity)
        {
            return byIdentity;
        }

        var connections = current ?? startup;
        if (connections is null)
        {
            return null;
        }

        return FindUnique(connections, options, static c => c.ConnectionString)
            ?? (matchWriteConnection ? FindUnique(connections, options, static c => c.WriteConnectionString) : null);
    }

    private static string? FindByIdentity(Dictionary<string, DataSourceConnectionOptions>? connections, DataSourceConnectionOptions options)
    {
        if (connections is not null)
        {
            foreach (var (name, candidate) in connections)
            {
                if (ReferenceEquals(candidate, options))
                {
                    return name;
                }
            }
        }

        return null;
    }

    private static string? FindUnique(
        Dictionary<string, DataSourceConnectionOptions> connections, DataSourceConnectionOptions options, Func<DataSourceConnectionOptions, string?> connectionString)
    {
        string? found = null;
        foreach (var (name, candidate) in connections)
        {
            var candidateConnectionString = connectionString(candidate);
            if (!string.IsNullOrEmpty(candidateConnectionString) &&
                string.Equals(candidateConnectionString, options.ConnectionString, StringComparison.Ordinal) &&
                string.Equals(candidate.Provider, options.Provider, StringComparison.OrdinalIgnoreCase))
            {
                if (found is not null)
                {
                    return null;
                }

                found = name;
            }
        }

        return found;
    }

    /// <summary>
    /// The pool settings of the data source profile (<c>Gateway:DataSources:Configuration</c>); an unnamed source gets the <c>Defaults</c>
    /// profile. Without a resolver (bare construction) nothing is configured.
    /// </summary>
    internal string ApplyProfile(DatabaseDialect dialect, DataSourceConnectionOptions options, string connectionString) =>
        SourceConnectionStringTuning.Apply(dialect, connectionString, ResolvePoolSettings(options));

    private SourcePoolSettings ResolvePoolSettings(DataSourceConnectionOptions options)
    {
        var resolver = _profileResolver ??= _services?.GetService<Autheris.Application.DataSources.IDataSourceOptionsResolver>();
        if (resolver is null)
        {
            return default;
        }

        var name = ResolveDataSourceName(options, matchWriteConnection: true);
        var profile = resolver.Resolve(name);
        return new SourcePoolSettings(profile.MinPoolSize, profile.MaxPoolSize, (int)Math.Ceiling(profile.CommandTimeout.TotalSeconds));
    }

    /// <summary>
    /// CR-ADG-08: outside Development a plaintext password in the connection string is refused (fail closed);
    /// when configured, the password is resolved from the Key Vault reference and never logged.
    /// </summary>
    private string ResolvePassword(DatabaseDialect dialect, DataSourceConnectionOptions options, string connectionString)
    {
        bool plaintext = ConnectionSecretPolicy.HasPlaintextPassword(dialect, connectionString, _logger);
        if (_productionSecrets && plaintext)
        {
            string message = dialect == DatabaseDialect.Oracle
                ? "An Oracle connection string with a plaintext password is not permitted outside Development; use PasswordKeyVaultRef."
                : $"A {dialect} connection string with a plaintext password is not permitted outside Development; use PasswordKeyVaultRef.";
            throw new System.Security.SecurityException(message);
        }

        if (string.IsNullOrWhiteSpace(options.PasswordKeyVaultRef))
        {
            if (dialect == DatabaseDialect.Oracle && _productionSecrets)
            {
                throw new System.Security.SecurityException("An Oracle data source needs a Key Vault password reference outside Development.");
            }

            return connectionString;
        }

        string description = dialect == DatabaseDialect.Oracle ? "Oracle database password" : $"{dialect} database password";
        string password = SecretReferenceResolver.Resolve(_secrets, options.PasswordKeyVaultRef, _environment, allowPlaintextInDevelopment: false, logger: null, description)
            ?? throw new System.Security.SecurityException($"The {dialect} database password could not be resolved (fail-closed).");
        return ConnectionSecretPolicy.WithPassword(dialect, connectionString, password);
    }

    private static SqlConnection CreateSqlServerConnection(string connectionString, SspiContextProvider? sspiContextProvider)
    {
        var sqlConnection = new SqlConnection(connectionString);
        if (sspiContextProvider is not null)
        {
            sqlConnection.SspiContextProvider = sspiContextProvider;
        }

        return sqlConnection;
    }

    private static void AddParameter(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }

    private static NotSupportedException UnsupportedProvider(string? provider) =>
        new($"SQL provider '{provider}' is not supported. Supported providers are: 'SqlServer', 'PostgreSql', 'Oracle', 'Databricks'.");

    /// <summary>Readiness probe statement: a constant <c>SELECT 1</c> (<c>FROM DUAL</c> on Oracle) on an open governed connection.</summary>
    public static async Task PingAsync(DbConnection connection, DatabaseDialect dialect, int timeoutSeconds, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(connection);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = dialect == DatabaseDialect.Oracle ? "SELECT 1 FROM DUAL" : "SELECT 1";
        cmd.CommandTimeout = Math.Max(1, timeoutSeconds);
        _ = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Issue #132: Verifies physical SQL Server instance identity
    /// via SELECT @@SERVERNAME. Returns the runtime server name string.
    /// </summary>
    public static async Task<string?> VerifyServerIdentityAsync(DbConnection connection, string? expectedHost = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT @@SERVERNAME";
        var result = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return result as string ?? result?.ToString();
    }
}
