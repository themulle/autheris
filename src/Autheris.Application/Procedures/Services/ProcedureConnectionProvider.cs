namespace Autheris.Application.Procedures.Services;

using System;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// F-SQL-02 / ADR-018: Opens connections with the dedicated EXECUTE-only technical login. SQL Server, PostgreSQL (read table-valued
/// functions) and Databricks (stored procedures called with <c>CALL</c>).
/// </summary>
public sealed class ProcedureConnectionProvider
{
    private readonly ISqlConnectionFactory _connectionFactory;
    private readonly IOptions<GatewayOptions> _options;

    public ProcedureConnectionProvider(ISqlConnectionFactory connectionFactory, IOptions<GatewayOptions> options)
    {
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>Resolves the connection options for a declaration (data source name or the configured procedure connection).</summary>
    public DataSourceConnectionOptions Resolve(ProcedureDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(definition);

        string name = ResolveName(definition);

        var connections = _options.Value.DataSources?.Connections;
        if (connections == null || !connections.TryGetValue(name, out var conn) || !HasConnectionSettings(conn))
        {
            throw new InvalidOperationException($"No connection string is configured for the procedure data source '{name}'.");
        }

        // closed dialect set; the call-time check repeats the definition rules of the loader (defense in depth).
        string? rejection = CheckAdmission(_options.Value, name, definition);
        if (rejection != null)
        {
            throw new InvalidOperationException(rejection);
        }

        return conn;
    }

    /// <summary>the closed dialect set of procedure endpoints.</summary>
    public static bool IsAdmittedDialect(DatabaseDialect dialect) =>
        dialect is DatabaseDialect.SqlServer or DatabaseDialect.PostgreSql or DatabaseDialect.Databricks;

    /// <summary>Fixed rejection text; names the data source, never the connection string.</summary>
    public static string UnsupportedDialectMessage(string dataSourceName) =>
        $"Stored procedure endpoints support SQL Server, PostgreSQL and Databricks only (data source '{dataSourceName}').";

    /// <summary>
    /// Fixed rejection text of a write procedure on PostgreSQL. Write procedure products need SQL Server or Databricks: the PostgreSQL routine
    /// signature (OUT and VARIADIC arguments, overloads, SECURITY DEFINER) could only be verified by reading the source catalog, which Autheris
    /// never does. The text names no data source.
    /// </summary>
    public const string WriteDialectUnsupportedMessage = "Write procedures are supported on SQL Server and Databricks data sources only; PostgreSQL write procedures are not supported.";

    /// <summary>Fixed rejection text of a table-valued function on Databricks: only stored procedures (CALL) are admitted there.</summary>
    public const string DatabricksProcedureOnlyMessage = "Databricks procedure endpoints support stored procedures (kind: procedure) only.";

    /// <summary>Fixed rejection text of a Databricks data source whose configured catalog cannot name a procedure.</summary>
    public const string DatabricksCatalogInvalidMessage = "The Databricks catalog of a procedure data source must be a plain identifier other than 'system'.";

    /// <summary>
    /// Fixed rejection text of a Databricks procedure in session-context mode without a <c>user_sid</c> binding. Databricks has no session
    /// context, so the caller identity reaches the procedure only as a bound argument; without one it would be dropped silently.
    /// </summary>
    public const string DatabricksIdentityBindingRequiredMessage =
        "Databricks procedures with rls: session-context must bind the caller identity (context user_sid) to a procedure parameter.";

    /// <summary>Fixed rejection text of a declared parameter type the Databricks statement API cannot bind.</summary>
    public const string DatabricksParameterTypeUnsupportedMessage =
        "Databricks procedure parameters support int, bigint, bit, decimal/numeric, float, (n)varchar/(n)char, date, datetime, datetime2 and datetimeoffset only.";

    /// <summary>
    /// null when the data source exists with an admitted dialect (and, for PostgreSQL, the declared kind is a
    /// table-valued function in read mode; for Databricks, a stored procedure); otherwise the fixed rejection text. Shared by startup, loader and
    /// connection provider.
    /// </summary>
    public static string? CheckAdmission(GatewayOptions options, string dataSourceName, ProcedureKind? kind = null, ProcedureMode? mode = null)
    {
        if (!TryResolveAdmittedSource(options, dataSourceName, out var conn, out var dialect))
        {
            return UnsupportedDialectMessage(dataSourceName);
        }

        switch (dialect)
        {
            case DatabaseDialect.PostgreSql:
                if (mode == ProcedureMode.Write)
                {
                    return WriteDialectUnsupportedMessage;
                }

                return kind is { } k && k != ProcedureKind.TableValuedFunction
                    ? $"PostgreSQL procedure endpoints support table-valued functions only (data source '{dataSourceName}')."
                    : null;

            case DatabaseDialect.Databricks:
                if (!IsUsableDatabricksCatalog(conn.Databricks!.Catalog))
                {
                    return DatabricksCatalogInvalidMessage;
                }

                return kind == ProcedureKind.TableValuedFunction ? DatabricksProcedureOnlyMessage : null;

            default:
                return null;
        }
    }

    /// <summary>
    /// <see cref="CheckAdmission(GatewayOptions, string, ProcedureKind?, ProcedureMode?)"/> plus the rules that need the whole definition. On
    /// Databricks a session-context definition must bind the caller identity to a parameter, and every declared parameter type must have a
    /// Databricks statement parameter mapping, so an unbindable value is refused when the definition is admitted, not at call time.
    /// </summary>
    public static string? CheckAdmission(GatewayOptions options, string dataSourceName, ProcedureDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(definition);

        string? rejection = CheckAdmission(options, dataSourceName, definition.Kind, definition.Mode);
        if (rejection != null || !TryResolveAdmittedSource(options, dataSourceName, out _, out var dialect) || dialect != DatabaseDialect.Databricks)
        {
            return rejection;
        }

        if (definition.RlsMode == ProcedureRlsMode.SessionContext &&
            !definition.ContextBindings.Any(static b => b.Key == ProcedureContextKey.UserSid))
        {
            return DatabricksIdentityBindingRequiredMessage;
        }

        foreach (var parameter in definition.Parameters)
        {
            if (!IsDatabricksBindable(parameter.SqlType))
            {
                return DatabricksParameterTypeUnsupportedMessage;
            }
        }

        return null;
    }

    /// <summary>The dialect of the data source a definition runs on; false when it is not configured with an admitted dialect.</summary>
    public static bool TryResolveDialect(GatewayOptions options, ProcedureDefinition definition, out DatabaseDialect dialect)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(definition);
        string name = string.IsNullOrWhiteSpace(definition.DataSource) ? options.SqlEndpoints.Procedures.ConnectionName : definition.DataSource;
        return TryResolveAdmittedSource(options, name, out _, out dialect);
    }

    private static bool TryResolveAdmittedSource(GatewayOptions options, string dataSourceName, out DataSourceConnectionOptions conn, out DatabaseDialect dialect)
    {
        dialect = default;
        conn = null!;
        var connections = options.DataSources?.Connections;
        if (connections == null || string.IsNullOrEmpty(dataSourceName) || !connections.TryGetValue(dataSourceName, out var found) ||
            !DataSourceProvider.TryResolveDialect(found.Provider, out dialect) || !IsAdmittedDialect(dialect) || !HasConnectionSettings(found, dialect))
        {
            return false;
        }

        conn = found;
        return true;
    }

    /// <summary>A Databricks data source has no connection string; it is opened from its <c>Databricks</c> section.</summary>
    private static bool HasConnectionSettings(DataSourceConnectionOptions conn) =>
        DataSourceProvider.TryResolveDialect(conn.Provider, out var dialect)
            ? HasConnectionSettings(conn, dialect)
            : !string.IsNullOrWhiteSpace(conn.ConnectionString);

    private static bool HasConnectionSettings(DataSourceConnectionOptions conn, DatabaseDialect dialect) =>
        dialect == DatabaseDialect.Databricks ? conn.Databricks is not null : !string.IsNullOrWhiteSpace(conn.ConnectionString);

    private static bool IsUsableDatabricksCatalog(string? catalog) =>
        SqlIdentifierGuard.IsValidIdentifier(catalog) && !string.Equals(catalog, "system", StringComparison.OrdinalIgnoreCase);

    private static bool IsDatabricksBindable(string sqlType)
    {
        System.Data.DbType type;
        try
        {
            type = ProcedureInvoker.MapDbType(sqlType);
        }
        catch (ArgumentException)
        {
            return false;
        }

        return type is not (System.Data.DbType.Int16 or System.Data.DbType.Byte or System.Data.DbType.Single or System.Data.DbType.Guid);
    }

    public string ResolveName(ProcedureDefinition definition) =>
        string.IsNullOrWhiteSpace(definition.DataSource)
            ? _options.Value.SqlEndpoints.Procedures.ConnectionName
            : definition.DataSource;

    public async Task<(DbConnection Connection, DataSourceConnectionOptions Options)> OpenAsync(
        ProcedureDefinition definition,
        CancellationToken ct)
    {
        var options = Resolve(definition);
        var connection = await _connectionFactory.CreateOpenConnectionAsync(options, ct).ConfigureAwait(false);
        return (connection, options);
    }
}
