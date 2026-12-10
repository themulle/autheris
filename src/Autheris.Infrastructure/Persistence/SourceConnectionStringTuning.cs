using System.Data.Common;
using System.Globalization;
using Autheris.Domain.Common;

namespace Autheris.Infrastructure.Persistence;

/// <summary>Pool and timeout settings resolved from <c>Gateway:DataSources:Configuration</c> for one data source (null = not configured).</summary>
internal readonly record struct SourcePoolSettings(int? MinPoolSize, int? MaxPoolSize, int? CommandTimeoutSeconds);

/// <summary>
/// Adds the configured pool size and default command timeout to a source connection string, and on SQL Server
/// <c>Pool Blocking Period=NeverBlock</c>, so the pool recovers as soon as the source does instead of refusing opens for 5-60 s after one
/// failed open. A keyword the connection string already sets (any spelling or synonym) is never changed: the connection string wins.
/// Only these keywords are ever added; credentials, encryption, host and authentication settings are left untouched, and the original
/// text is kept verbatim (the settings are appended).
/// </summary>
internal static class SourceConnectionStringTuning
{
    private static readonly string[] SqlServerMin = ["minpoolsize"];
    private static readonly string[] SqlServerMax = ["maxpoolsize"];
    private static readonly string[] SqlServerCommandTimeout = ["commandtimeout"];
    private static readonly string[] SqlServerPoolBlocking = ["poolblockingperiod"];
    private static readonly string[] NpgsqlMin = ["minimumpoolsize", "minpoolsize"];
    private static readonly string[] NpgsqlMax = ["maximumpoolsize", "maxpoolsize"];
    private static readonly string[] NpgsqlCommandTimeout = ["commandtimeout"];
    private static readonly string[] OracleMin = ["minpoolsize"];
    private static readonly string[] OracleMax = ["maxpoolsize"];

    public static string Apply(DatabaseDialect dialect, string connectionString, SourcePoolSettings settings)
    {
        ArgumentNullException.ThrowIfNull(connectionString);
        return dialect switch
        {
            DatabaseDialect.SqlServer => Tune(connectionString, settings, "Min Pool Size", SqlServerMin, "Max Pool Size", SqlServerMax,
                "Command Timeout", SqlServerCommandTimeout, poolBlocking: true),
            DatabaseDialect.PostgreSql => Tune(connectionString, settings, "Minimum Pool Size", NpgsqlMin, "Maximum Pool Size", NpgsqlMax,
                "Command Timeout", NpgsqlCommandTimeout, poolBlocking: false),
            // ODP.NET has no connection string command timeout; only the pool sizes apply.
            DatabaseDialect.Oracle => Tune(connectionString, settings, "Min Pool Size", OracleMin, "Max Pool Size", OracleMax,
                null, [], poolBlocking: false),
            _ => connectionString
        };
    }

    private static string Tune(
        string connectionString,
        SourcePoolSettings settings,
        string minKeyword, string[] minNames,
        string maxKeyword, string[] maxNames,
        string? timeoutKeyword, string[] timeoutNames,
        bool poolBlocking)
    {
        var parsed = new DbConnectionStringBuilder { ConnectionString = connectionString };
        var explicitMin = Find(parsed, minNames);
        var explicitMax = Find(parsed, maxNames);

        List<(string Keyword, string Value)>? additions = null;
        if (settings.MinPoolSize is { } min && explicitMin is null)
        {
            // a configured minimum never exceeds a maximum the connection string sets (the driver would refuse the open)
            if (TryParseInt(explicitMax, out var max))
            {
                min = Math.Min(min, max);
            }

            Add(ref additions, minKeyword, min);
        }

        if (settings.MaxPoolSize is { } maxSize && explicitMax is null)
        {
            if (TryParseInt(explicitMin, out var explicitMinValue))
            {
                maxSize = Math.Max(maxSize, explicitMinValue);
            }

            Add(ref additions, maxKeyword, maxSize);
        }

        if (timeoutKeyword is not null && settings.CommandTimeoutSeconds is { } timeout && Find(parsed, timeoutNames) is null)
        {
            Add(ref additions, timeoutKeyword, timeout);
        }

        if (poolBlocking && Find(parsed, SqlServerPoolBlocking) is null)
        {
            additions ??= [];
            additions.Add(("Pool Blocking Period", "NeverBlock"));
        }

        if (additions is null)
        {
            return connectionString;
        }

        var sb = new System.Text.StringBuilder(connectionString.TrimEnd());
        foreach (var (keyword, value) in additions)
        {
            if (sb.Length > 0 && sb[^1] != ';')
            {
                sb.Append(';');
            }

            sb.Append(keyword).Append('=').Append(value);
        }

        return sb.ToString();
    }

    private static void Add(ref List<(string, string)>? additions, string keyword, int value)
    {
        additions ??= [];
        additions.Add((keyword, value.ToString(CultureInfo.InvariantCulture)));
    }

    private static bool TryParseInt(string? value, out int result) =>
        int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out result);

    /// <summary>The value of the first key whose normalized name (case-insensitive, spaces removed) is one of <paramref name="names"/>.</summary>
    private static string? Find(DbConnectionStringBuilder parsed, string[] names)
    {
        foreach (string key in parsed.Keys)
        {
            var normalized = key.Replace(" ", string.Empty, StringComparison.Ordinal).ToLowerInvariant();
            if (Array.IndexOf(names, normalized) >= 0)
            {
                return Convert.ToString(parsed[key], CultureInfo.InvariantCulture) ?? string.Empty;
            }
        }

        return null;
    }
}
