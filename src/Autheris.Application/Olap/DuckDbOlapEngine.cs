using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using DuckDB.NET.Data;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine.Ast.Emit;

namespace Autheris.Application.Olap;

/// <summary>The names under which a staged table is visible in the DuckDB session: the table name and, when distinct, the <c>domain_table</c> view.</summary>
public static class OlapStagedNames
{
    public static IReadOnlyList<string> For(OlapTableSource source)
    {
        ArgumentNullException.ThrowIfNull(source);
        var clean = DuckDbOlapEngine.SanitizeIdentifier(!string.IsNullOrWhiteSpace(source.StagingTableName) ? source.StagingTableName : source.Table.TableName);
        var names = new List<string> { clean };
        if (string.IsNullOrWhiteSpace(source.StagingTableName) && !string.IsNullOrWhiteSpace(source.Table.Domain))
        {
            var view = DuckDbOlapEngine.SanitizeIdentifier($"{source.Table.Domain}_{source.Table.TableName}");
            if (!string.Equals(view, clean, StringComparison.OrdinalIgnoreCase))
            {
                names.Add(view);
            }
        }

        return names;
    }
}

public sealed class DuckDbOlapEngine : IDuckDbOlapEngine
{
    /// <summary>Key of <see cref="Exception.Data"/> that carries one of the <c>Code*</c> values for limit failures (typed mapping, no message matching).</summary>
    public const string ErrorCodeKey = "OlapErrorCode";
    public const string CodeStagedRows = "STAGED_ROWS";
    public const string CodeCapacity = "CAPACITY";
    public const string CodeResultSize = "RESULT_SIZE";

    private static TException WithCode<TException>(TException ex, string code) where TException : Exception
    {
        ex.Data[ErrorCodeKey] = code;
        return ex;
    }

    private readonly DuckDbOlapOptions _options;
    private readonly ILogger<DuckDbOlapEngine>? _logger;
    private readonly SemaphoreSlim _concurrencySemaphore;
    internal string TempDirectoryRoot { get; init; } = System.IO.Path.GetTempPath();
    internal int AvailableConcurrencySlots => _concurrencySemaphore.CurrentCount;

    public DuckDbOlapEngine(
        IOptions<GatewayOptions> gatewayOptions,
        ILogger<DuckDbOlapEngine>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(gatewayOptions);
        _options = gatewayOptions.Value.DuckDbOlap ?? new DuckDbOlapOptions();
        _logger = logger;
        int maxConcurrent = Math.Clamp(_options.MaxConcurrentQueries > 0 ? _options.MaxConcurrentQueries : 4, 1, 64);
        _concurrencySemaphore = new SemaphoreSlim(maxConcurrent, maxConcurrent);
    }

    public DuckDbOlapEngine(
        DuckDbOlapOptions options,
        ILogger<DuckDbOlapEngine>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _logger = logger;
        int maxConcurrent = Math.Clamp(_options.MaxConcurrentQueries > 0 ? _options.MaxConcurrentQueries : 4, 1, 64);
        _concurrencySemaphore = new SemaphoreSlim(maxConcurrent, maxConcurrent);
    }

    public Task<OlapQueryResult> ExecuteGeneratedAsync(
        GeneratedOlapQuery query,
        IReadOnlyList<OlapTableSource> sources,
        int? limit = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);

        // 130 (BC-130-5d): a time zone slot is bound only by the production binder, which maps its value through the closed zone set. This path
        // binds BoundParameter.Value as it is (null for a client slot), so it refuses a zone slot until the federated binding exists (#131).
        if (query.Compiled == null && query.Parameters is not null)
        {
            foreach (var parameter in query.Parameters)
            {
                if (parameter.ZoneArgument)
                {
                    throw new InvalidOperationException("The compiled SQL contains a parameter that only the governed binder may bind.");
                }
            }
        }

        // Gateway-compiled SQL (all values bound): not client text, so the client-text floor and the client AST policy do not apply.
        return ExecuteCoreAsync(new OlapQueryRequest(query.Sql, sources, limit, query.Parameters, Compiled: query.Compiled, ClientValues: query.ClientValues), trustedGeneratedSql: true, ct);
    }

    public Task<OlapQueryResult> ExecuteOlapQueryAsync(
        OlapQueryRequest request,
        CancellationToken ct = default) => ExecuteCoreAsync(request, trustedGeneratedSql: false, ct);

    private async Task<OlapQueryResult> ExecuteCoreAsync(
        OlapQueryRequest request,
        bool trustedGeneratedSql,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.Sql);

        var sw = Stopwatch.StartNew();

        // 1. Early validation of SQL before any staging or connection allocation
        int? boundCount = request.Compiled?.Parameters.Length ?? request.Parameters?.Count;
        ValidateUserSql(request.Sql, request.Sources, boundCount, enforceTextFloor: !trustedGeneratedSql);

        // Enforce MaxStagedRowsPerTable limits before opening DuckDB
        if (request.Sources != null)
        {
            foreach (var src in request.Sources)
            {
                if (src.GovernedRows.Count > _options.MaxStagedRowsPerTable)
                {
                    throw WithCode(new InvalidOperationException(
                        $"MaxStagedRowsPerTable limit exceeded. Table '{src.Table}' has {src.GovernedRows.Count} rows, limit is {_options.MaxStagedRowsPerTable}."), CodeStagedRows);
                }
            }
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (_options.QueryTimeoutSeconds > 0)
        {
            cts.CancelAfter(TimeSpan.FromSeconds(_options.QueryTimeoutSeconds));
        }

        // SG-02: Concurrency throttle to prevent system-wide memory exhaustion
        var waitTimeout = TimeSpan.FromSeconds(Math.Min(10, _options.QueryTimeoutSeconds > 0 ? _options.QueryTimeoutSeconds : 10));
        if (!await _concurrencySemaphore.WaitAsync(waitTimeout, cts.Token).ConfigureAwait(false))
        {
            throw WithCode(new System.Security.SecurityException("OLAP engine is at maximum concurrent query capacity. Please retry later."), CodeCapacity);
        }

        // SG-01: Session-isolated temporary directory to prevent cross-session spill leakage
        var sessionTempDir = System.IO.Path.Combine(TempDirectoryRoot, "autheris_olap_" + Guid.NewGuid().ToString("N"));

        try
        {
            System.IO.Directory.CreateDirectory(sessionTempDir);
            // Completely transient in-memory database session
            using var connection = new DuckDBConnection("DataSource=:memory:");
            await connection.OpenAsync(cts.Token).ConfigureAwait(false);

            // 02 & SG-01: Sandbox isolation, session temp dir, disable external filesystem/network access, limit RAM & threads
            using (var setupCmd = connection.CreateCommand())
            {
                var maxMem = SanitizeMemoryString(_options.MaxMemory);
                var maxTempSize = SanitizeMemoryString(_options.MaxTempDirectorySize);
                int threads = Math.Clamp(_options.MaxThreads, 1, 8);
                var normalizedTempDir = sessionTempDir.Replace('\\', '/').Replace("'", "''", StringComparison.Ordinal);

                setupCmd.CommandText = BuildSetupSql(normalizedTempDir, maxTempSize, maxMem, threads);
                await setupCmd.ExecuteNonQueryAsync(cts.Token).ConfigureAwait(false);
            }

            // BC-OLAP-01/02: DuckDB's own parser decides what the text is (statement count, functions, tables, constructs).
            // Cross-source requests additionally get the function allowlist and the construct blocklist. Runs before any staging.
            if (!trustedGeneratedSql)
            {
                var inspection = OlapSqlInspector.Inspect(connection, request.Sql);
                OlapSqlPolicy.EnforceAll(inspection);
                if (request.CrossSource)
                {
                    var stagedNames = new List<string>();
                    foreach (var staged in request.Sources ?? [])
                    {
                        stagedNames.AddRange(OlapStagedNames.For(staged));
                    }

                    OlapSqlPolicy.EnforceCrossSource(inspection, stagedNames, request.AllowNonEquiJoins);
                }
            }

            // Stage all authorized source tables into the transient DuckDB session
            if (request.Sources != null)
            {
                foreach (var source in request.Sources)
                {
                    await StageTableAsync(connection, source, cts.Token).ConfigureAwait(false);
                }
            }

            var columns = new List<string>();
            var rows = new List<IReadOnlyList<object?>>();
            var truncated = false;

            using (var queryCmd = connection.CreateCommand())
            {
                if (request.Compiled != null)
                {
                    CompiledSqlBinders.For(TrinoSqlEngine.TargetSqlDialect.DuckDb).Bind(
                        queryCmd,
                        request.Compiled,
                        request.ClientValues ?? System.Collections.Frozen.FrozenDictionary<string, object?>.Empty);
                }
                else
                {
                    queryCmd.CommandText = request.Sql;
                    if (request.Parameters is { Count: > 0 } bound)
                    {
                        foreach (var parameter in bound)
                        {
                            if (parameter.Origin == ParameterOrigin.ClientNamed)
                            {
                                throw new InvalidOperationException("ClientNamed parameter slot cannot be bound without compiled binder.");
                            }
                            queryCmd.Parameters.Add(new DuckDBParameter(parameter.Name, parameter.Value ?? DBNull.Value));
                        }
                    }
                }

                // SQL2-9: DuckDB.NET checks the token only before it starts; Cancel() calls duckdb_interrupt and stops a
                // running query when the timeout fires or the caller aborts.
                using var interrupt = cts.Token.Register(static state => ((System.Data.Common.DbCommand)state!).Cancel(), queryCmd);
                using var reader = await queryCmd.ExecuteReaderAsync(cts.Token).ConfigureAwait(false);

                int fieldCount = reader.FieldCount;
                for (int i = 0; i < fieldCount; i++)
                {
                    columns.Add(reader.GetName(i));
                }

                // Gateway:DuckDbOlap:MaxResultRows (default 50 000) bounds every OLAP result.
                int maxResultRows = _options.MaxResultRows > 0 ? _options.MaxResultRows : 50000;
                int rowLimit = request.Limit.HasValue && request.Limit.Value > 0
                    ? Math.Min(request.Limit.Value, maxResultRows)
                    : maxResultRows;

                long maxResultBytes = _options.MaxResultBytes > 0 ? _options.MaxResultBytes : 32 * 1024 * 1024;
                long currentResultBytes = 0;

                while (await reader.ReadAsync(cts.Token).ConfigureAwait(false))
                {
                    if (rows.Count >= rowLimit)
                    {
                        // a row beyond the limit exists: the result is cut, never silently.
                        truncated = true;
                        break;
                    }

                    var row = new object?[fieldCount];
                    for (int i = 0; i < fieldCount; i++)
                    {
                        if (reader.IsDBNull(i))
                        {
                            row[i] = null;
                            currentResultBytes += 4;
                        }
                        else
                        {
                            var val = reader.GetValue(i);
                            row[i] = val;
                            if (val is string str)
                            {
                                currentResultBytes += (long)str.Length * sizeof(char);
                            }
                            else if (val is byte[] bytes)
                            {
                                currentResultBytes += bytes.Length;
                            }
                            else
                            {
                                currentResultBytes += 16;
                            }
                        }
                    }

                    if (currentResultBytes > maxResultBytes)
                    {
                        throw WithCode(new System.Security.SecurityException(
                            $"OLAP query result exceeded maximum allowed memory size of {maxResultBytes} bytes."), CodeResultSize);
                    }

                    rows.Add(row);
                }
            }

            sw.Stop();
            return new OlapQueryResult(columns, rows, rows.Count, sw.Elapsed, truncated);
        }
        finally
        {
            _concurrencySemaphore.Release();
            try
            {
                if (System.IO.Directory.Exists(sessionTempDir))
                {
                    System.IO.Directory.Delete(sessionTempDir, recursive: true);
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Failed to delete temporary OLAP spill directory {Path}", sessionTempDir);
            }
        }
    }

    /// <summary>
    /// Every DuckDB session of the gateway runs in UTC. Without it a session takes the zone of the host, and casts, date parts and the current date
    /// of values with time zone would differ between hosts.
    /// </summary>
    public const string SessionZoneSql = "SET TimeZone = 'UTC';";

    /// <summary>
    /// Sandbox statements: session temp directory and limits, extension autoinstall/autoload off (BC-OLAP-09c), no external access,
    /// the session zone, then the configuration is locked. The order matters: the locks come last.
    /// </summary>
    internal static string BuildSetupSql(string normalizedTempDir, string maxTempSize, string maxMem, int threads) =>
        $"SET temp_directory = '{normalizedTempDir}'; PRAGMA max_temp_directory_size = '{maxTempSize}'; SET autoinstall_known_extensions = false; SET autoload_known_extensions = false; SET enable_external_access = false; PRAGMA max_memory = '{maxMem}'; PRAGMA threads = {threads}; {SessionZoneSql} SET lock_configuration = true;";

    private static async Task StageTableAsync(
        DuckDBConnection connection,
        OlapTableSource source,
        CancellationToken ct)
    {
        var cleanTableName = SanitizeIdentifier(!string.IsNullOrWhiteSpace(source.StagingTableName) ? source.StagingTableName : source.Table.TableName);
        var columns = source.Metadata?.Columns != null && source.Metadata.Columns.Count > 0
            ? source.Metadata.Columns
            : InferColumns(source.GovernedRows);

        if (columns.Count == 0)
        {
            // Default dummy column if no columns known
            columns = [new TableColumn { ColumnName = "id", DataType = "int" }];
        }

        var colDefs = new List<string>(columns.Count);
        var duckTypes = new string[columns.Count];
        var seenCleanColNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int cIndex = 0; cIndex < columns.Count; cIndex++)
        {
            var c = columns[cIndex];
            var cleanColName = SanitizeIdentifier(c.ColumnName);
            if (!seenCleanColNames.Add(cleanColName))
            {
                throw new InvalidOperationException($"Column identifier collision detected in table staging: sanitized name '{cleanColName}' appears multiple times.");
            }
            bool isMasked = source.MaskedColumns != null && source.MaskedColumns.Contains(c.ColumnName);
            var duckType = isMasked ? "VARCHAR" : MapDuckDbType(c);
            duckTypes[cIndex] = duckType;
            colDefs.Add($"{DatabaseDialect.PostgreSql.QuoteIdentifier(cleanColName)} {duckType}");
        }
        var createTableSql = $"CREATE TABLE {DatabaseDialect.PostgreSql.QuoteIdentifier(cleanTableName)} ({string.Join(", ", colDefs)});";

        using (var createCmd = connection.CreateCommand())
        {
            createCmd.CommandText = createTableSql;
            await createCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

            // Also create domain-prefixed view if distinct and not using an explicit staging table name
            if (string.IsNullOrWhiteSpace(source.StagingTableName) && !string.IsNullOrWhiteSpace(source.Table.Domain))
            {
                var qualifiedViewName = SanitizeIdentifier($"{source.Table.Domain}_{source.Table.TableName}");
                if (!string.Equals(qualifiedViewName, cleanTableName, StringComparison.OrdinalIgnoreCase))
                {
                    using var viewCmd = connection.CreateCommand();
                    viewCmd.CommandText = $"CREATE VIEW {DatabaseDialect.PostgreSql.QuoteIdentifier(qualifiedViewName)} AS SELECT * FROM {DatabaseDialect.PostgreSql.QuoteIdentifier(cleanTableName)};";
                    await viewCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }
            }
        }

        if (source.GovernedRows.Count == 0)
        {
            return;
        }

        // Insert rows in batches
        const int batchSize = 250;
        var cleanColNames = columns.Select(c => SanitizeIdentifier(c.ColumnName)).ToList();

        for (int i = 0; i < source.GovernedRows.Count; i += batchSize)
        {
            var chunk = source.GovernedRows.Skip(i).Take(batchSize).ToList();
            var sqlBuilder = new StringBuilder();
            sqlBuilder.Append($"INSERT INTO {DatabaseDialect.PostgreSql.QuoteIdentifier(cleanTableName)} ({string.Join(", ", cleanColNames.Select(c => DatabaseDialect.PostgreSql.QuoteIdentifier(c)))}) VALUES ");

            using var insertCmd = connection.CreateCommand();
            int paramIndex = 1;

            for (int r = 0; r < chunk.Count; r++)
            {
                if (r > 0) sqlBuilder.Append(", ");
                sqlBuilder.Append('(');

                var row = chunk[r];
                for (int c = 0; c < columns.Count; c++)
                {
                    if (c > 0) sqlBuilder.Append(", ");
                    var colName = columns[c].ColumnName;
                    row.TryGetValue(colName, out var val);

                    sqlBuilder.Append($"$p{paramIndex}");

                    var p = insertCmd.CreateParameter();
                    p.ParameterName = $"p{paramIndex}";
                    p.Value = ConvertStagingValue(val, duckTypes[c]);
                    insertCmd.Parameters.Add(p);

                    paramIndex++;
                }
                sqlBuilder.Append(')');
            }

            insertCmd.CommandText = sqlBuilder.ToString();
            await insertCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static IReadOnlyList<TableColumn> InferColumns(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows)
    {
        if (rows.Count == 0) return Array.Empty<TableColumn>();
        var first = rows[0];
        return first.Keys.Select(k => new TableColumn { ColumnName = k, DataType = "string" }).ToList();
    }

    internal static string SanitizeIdentifier(string identifier) =>
        SqlIdentifierGuard.SanitizeIdentifier(identifier);

    private static readonly Regex MemorySizePattern = new(@"^(\d+)\s*(MB|GB|TB|B)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>True when <paramref name="mem"/> is a size the engine accepts (for example <c>512MB</c>); the start-up validator rejects anything else.</summary>
    public static bool IsValidMemorySize(string? mem) => !string.IsNullOrWhiteSpace(mem) && MemorySizePattern.IsMatch(mem.Trim());

    private static string SanitizeMemoryString(string? mem)
    {
        if (string.IsNullOrWhiteSpace(mem)) return "1GB";
        var match = MemorySizePattern.Match(mem.Trim());
        return match.Success ? match.Value.ToUpperInvariant() : "1GB";
    }

    internal static string MapDuckDbType(TableColumn column)
    {
        var raw = column.DataType?.Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "VARCHAR";
        }

        var lower = raw.ToLowerInvariant();
        if (string.Equals(lower, "byte[]", StringComparison.Ordinal))
        {
            return "BLOB";
        }

        if (lower.EndsWith("[]", StringComparison.Ordinal))
        {
            return "VARCHAR";
        }

        if (string.Equals(lower, "double precision", StringComparison.Ordinal))
        {
            return "DOUBLE";
        }

        var baseEnd = lower.IndexOfAny(['(', '[', ' ']);
        var baseType = baseEnd >= 0 ? lower[..baseEnd] : lower;

        if (lower.Contains("with time zone", StringComparison.Ordinal))
        {
            return baseType is "timestamp" ? "TIMESTAMPTZ" : "VARCHAR";
        }

        return baseType switch
        {
            "tinyint" or "smallint" or "mediumint" or "int" or "integer" or "bigint"
                or "int2" or "int4" or "int8" or "int16" or "int32" or "int64"
                or "short" or "long" or "byte" or "sbyte"
                or "serial" or "smallserial" or "bigserial"
                or "utinyint" or "usmallint" or "uinteger" or "uint" or "uint16" or "uint32" => "BIGINT",
            "ubigint" or "uint64" => "UBIGINT",
            "hugeint" => "HUGEINT",
            "float" or "float4" or "float8" or "double" or "real" or "single"
                or "binary_float" or "binary_double" => "DOUBLE",
            "decimal" or "numeric" or "dec" or "money" or "smallmoney" => "DECIMAL(38,18)",
            "bool" or "boolean" or "bit" => "BOOLEAN",
            "datetimeoffset" or "timestamptz" => "TIMESTAMPTZ",
            "date" or "datetime" or "datetime2" or "smalldatetime" or "timestamp" => "TIMESTAMP",
            "binary" or "varbinary" or "blob" or "bytea" or "image" or "raw" => "BLOB",
            _ => "VARCHAR"
        };
    }

    private static object ConvertStagingValue(object? val, string duckType)
    {
        if (val is null || val is DBNull)
        {
            return DBNull.Value;
        }

        return duckType switch
        {
            "VARCHAR" => val switch
            {
                string s => s,
                DateTimeOffset dto => dto.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                DateTime dt => dt.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                IFormattable formattable => formattable.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
                byte[] bytes => Convert.ToBase64String(bytes),
                _ => val.ToString() ?? string.Empty
            },
            "BOOLEAN" => val switch
            {
                bool b => b,
                byte or sbyte or short or ushort or int or uint or long or ulong => Convert.ToInt64(val, System.Globalization.CultureInfo.InvariantCulture) != 0,
                string s when bool.TryParse(s, out bool parsed) => parsed,
                string s when s is "0" or "1" => s == "1",
                _ => val
            },
            _ => val
        };
    }

    /// <summary>
    /// the only<c>$</c> allowed is a <c>$n</c> marker outside quotes whose ordinal has a bound parameter. A <c>$</c> inside a
    /// quoted literal or identifier, <c>$$</c>, <c>$name</c> and a marker without a parameter are rejected (SG-24).
    /// </summary>
    private static void ValidateDollarMarkers(string sql, int parameterCount)
    {
        const string message = "Dollar-quoted strings and parameters are prohibited in OLAP queries.";
        char quote = '\0';
        for (int i = 0; i < sql.Length; i++)
        {
            char c = sql[i];
            if (quote != '\0')
            {
                if (c == '$')
                {
                    throw new System.Security.SecurityException(message);
                }

                if (c == quote)
                {
                    quote = '\0';
                }

                continue;
            }

            if (c == '\'' || c == '"')
            {
                quote = c;
            }
            else if (c == '$')
            {
                int start = i + 1;
                int end = start;
                while (end < sql.Length && char.IsAsciiDigit(sql[end]))
                {
                    end++;
                }

                if (end == start || end - start > 5 || sql[start] == '0' ||
                    int.Parse(sql.AsSpan(start, end - start), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture) > parameterCount ||
                    (end < sql.Length && (char.IsLetter(sql[end]) || sql[end] == '_' || sql[end] == '$')))
                {
                    throw new System.Security.SecurityException(message);
                }

                i = end - 1;
            }
        }
    }

    private static void ValidateUserSql(string sql, IReadOnlyList<OlapTableSource>? sources, int? boundParameterCount = null, bool enforceTextFloor = true)
    {
        if (string.IsNullOrWhiteSpace(sql))
        {
            throw new ArgumentException("SQL query cannot be empty.", nameof(sql));
        }

        // BC-OLAP-01 floor: backslashes, E'..' and U&'..' strings are rejected before any text scan, because DuckDB lexes them
        // differently from the quote scanners below. The authoritative checks use DuckDB's parser (OlapSqlInspector).
        if (enforceTextFloor)
        {
            try
            {
                OlapSqlInspector.EnforceTextFloor(sql, 0);
            }
            catch (OlapSqlRejectedException ex)
            {
                throw new System.Security.SecurityException(ex.Message);
            }
        }

        // SG-24: Prohibit dollar quoting ($$...$$) and dollar variables to eliminate lexer and quote bypasses
        if (boundParameterCount is > 0)
        {
            ValidateDollarMarkers(sql, boundParameterCount.Value);
        }
        else if (sql.Contains('$', StringComparison.Ordinal))
        {
            throw new System.Security.SecurityException("Dollar-quoted strings and parameters are prohibited in OLAP queries.");
        }

        var stripped = StripSqlComments(sql);
        var trimmed = stripped.Trim();

        // 1. Single statement check: reject semicolons outside quotes
        bool inQuotes = false;
        char quoteChar = '\0';
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c == '\'' || c == '"') // DuckDB: backslash is no escape; doubled quotes toggle twice
            {
                if (!inQuotes)
                {
                    inQuotes = true;
                    quoteChar = c;
                }
                else if (c == quoteChar)
                {
                    inQuotes = false;
                }
            }
            else if (c == ';' && !inQuotes)
            {
                if (i < trimmed.Length - 1 && !string.IsNullOrWhiteSpace(trimmed[(i + 1)..]))
                {
                    throw new System.Security.SecurityException("Cannot execute query: configuration is locked and multi-statement queries are prohibited in OLAP sandbox.");
                }
            }
        }

        // 2. Statement type check: must start with SELECT or WITH
        var firstToken = GetFirstKeyword(trimmed);
        if (!string.Equals(firstToken, "SELECT", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(firstToken, "WITH", StringComparison.OrdinalIgnoreCase))
        {
            throw new System.Security.SecurityException($"Cannot execute query: configuration is locked and statement type '{firstToken}' is prohibited. Only SELECT queries are permitted.");
        }

        // 3. Prohibit dangerous keywords and configuration overrides
        var dangerousKeywords = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CREATE", "DROP", "ALTER", "INSERT", "UPDATE", "DELETE",
            "ATTACH", "DETACH", "COPY", "EXPORT", "IMPORT", "INSTALL", "LOAD",
            "PRAGMA", "SET", "CALL", "CHECKPOINT",
            // SQL2-9: recursive CTEs generate unbounded rows
            "RECURSIVE"
        };

        foreach (var token in ExtractTokens(trimmed))
        {
            if (dangerousKeywords.Contains(token))
            {
                throw new System.Security.SecurityException($"Cannot execute query: configuration is locked and command or keyword '{token}' is prohibited in OLAP queries.");
            }

            // SG-01: Prohibit file and internal system functions
            if (token.Equals("glob", StringComparison.OrdinalIgnoreCase) ||
                token.StartsWith("read_", StringComparison.OrdinalIgnoreCase) ||
                token.StartsWith("sniff_", StringComparison.OrdinalIgnoreCase) ||
                token.StartsWith("parquet_", StringComparison.OrdinalIgnoreCase) ||
                token.StartsWith("duckdb_", StringComparison.OrdinalIgnoreCase) ||
                token.StartsWith("pragma_", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("iceberg_scan", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("delta_scan", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("sqlite_scan", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("sqlite_attach", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("postgres_scan", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("mysql_scan", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("current_setting", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("getenv", StringComparison.OrdinalIgnoreCase))
            {
                throw new System.Security.SecurityException($"Function or table function '{token}' is prohibited in OLAP queries.");
            }
        }

        // SR-M-19: the call-form check runs on a normalised form where quoted identifiers ("range", "main"."range")
        // are unquoted, so quoting cannot hide a blocked function name.
        var normalized = NormalizeQuotedIdentifiers(trimmed);
        // 4. SQL2-9 & SG-01: unbounded generator and file reading functions are prohibited
        var match = DisallowedTableFunctionsRegex.Match(normalized);
        if (match.Success)
        {
            throw new System.Security.SecurityException($"Table generator or file function '{match.Groups[1].Value}' is prohibited in OLAP queries.");
        }
    }

    /// <summary>
    /// Replaces double-quoted identifiers with their unquoted, unescaped content (doubled quotes collapsed,
    /// characters that are not identifier characters mapped to '_'). Single-quoted string literals are copied verbatim.
    /// </summary>
    internal static string NormalizeQuotedIdentifiers(string sql)
    {
        var sb = new System.Text.StringBuilder(sql.Length);
        int i = 0;
        while (i < sql.Length)
        {
            char c = sql[i];
            if (c == '\'')
            {
                // String literal: copy through the closing quote (doubled quotes re-enter on the next loop turn).
                sb.Append(c);
                i++;
                while (i < sql.Length && sql[i] != '\'')
                {
                    sb.Append(sql[i]);
                    i++;
                }

                if (i < sql.Length)
                {
                    sb.Append('\'');
                    i++;
                }
            }
            else if (c == '"')
            {
                i++;
                while (i < sql.Length)
                {
                    if (sql[i] == '"')
                    {
                        if (i + 1 < sql.Length && sql[i + 1] == '"')
                        {
                            sb.Append('_');
                            i += 2;
                            continue;
                        }

                        break;
                    }

                    sb.Append(char.IsLetterOrDigit(sql[i]) || sql[i] == '_' ? char.ToLowerInvariant(sql[i]) : '_');
                    i++;
                }

                i++; // closing quote (or past end when unterminated)
            }
            else
            {
                sb.Append(c);
                i++;
            }
        }

        return sb.ToString();
    }

    // Function name followed by optional whitespace and '(' (e.g. "range (1, 1000000000)").
    private static readonly System.Text.RegularExpressions.Regex DisallowedTableFunctionsRegex = new(
        @"\b(range|generate_series|repeat|read_\w+|glob|sniff_\w+|parquet_\w+|duckdb_\w+|iceberg_scan|delta_scan|sqlite_scan|sqlite_attach|postgres_scan|mysql_scan|pragma_\w+|current_setting|getenv)\s*\(",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(250));

    private static string GetFirstKeyword(string sql)
    {
        int i = 0;
        while (i < sql.Length && char.IsWhiteSpace(sql[i])) i++;
        int start = i;
        while (i < sql.Length && (char.IsLetterOrDigit(sql[i]) || sql[i] == '_')) i++;
        return i > start ? sql[start..i] : string.Empty;
    }

    private static List<string> ExtractTokens(string sql)
    {
        var list = new List<string>();
        bool inQuotes = false;
        char quoteChar = '\0';
        int start = -1;

        for (int i = 0; i < sql.Length; i++)
        {
            char c = sql[i];
            if (c == '\'' || c == '"') // DuckDB: backslash is no escape; doubled quotes toggle twice
            {
                if (!inQuotes)
                {
                    inQuotes = true;
                    quoteChar = c;
                    if (start >= 0)
                    {
                        list.Add(sql[start..i]);
                        start = -1;
                    }
                }
                else if (c == quoteChar)
                {
                    inQuotes = false;
                }
            }
            else if (!inQuotes)
            {
                if (char.IsLetterOrDigit(c) || c == '_')
                {
                    if (start < 0) start = i;
                }
                else
                {
                    if (start >= 0)
                    {
                        list.Add(sql[start..i]);
                        start = -1;
                    }
                }
            }
        }

        if (start >= 0 && !inQuotes)
        {
            list.Add(sql[start..]);
        }

        return list;
    }

    private static string StripSqlComments(string sql)
    {
        var sb = new System.Text.StringBuilder(sql.Length);
        bool inQuotes = false;
        char quoteChar = '\0';
        int i = 0;

        while (i < sql.Length)
        {
            char c = sql[i];
            if (c == '\'' || c == '"')
            {
                if (!inQuotes)
                {
                    inQuotes = true;
                    quoteChar = c;
                }
                else if (c == quoteChar)
                {
                    inQuotes = false;
                }
                sb.Append(c);
                i++;
            }
            else if (!inQuotes && c == '-' && i + 1 < sql.Length && sql[i + 1] == '-')
            {
                // Line comment: skip until newline or end
                i += 2;
                while (i < sql.Length && sql[i] != '\n' && sql[i] != '\r')
                {
                    i++;
                }
                sb.Append(' ');
            }
            else if (!inQuotes && c == '/' && i + 1 < sql.Length && sql[i + 1] == '*')
            {
                // Block comment: skip until */ or end
                i += 2;
                while (i + 1 < sql.Length && !(sql[i] == '*' && sql[i + 1] == '/'))
                {
                    i++;
                }
                if (i + 1 < sql.Length)
                {
                    i += 2; // skip */
                }
                else
                {
                    i = sql.Length;
                }
                sb.Append(' ');
            }
            else
            {
                sb.Append(c);
                i++;
            }
        }

        return sb.ToString();
    }

    public void Dispose()
    {
        _concurrencySemaphore.Dispose();
    }
}

