namespace Autheris.Api.Telemetry;

using System;
using System.Diagnostics.Metrics;

/// <summary>
/// Source and meter registry defining all permitted telemetry producers.
/// Enforces D-5.
/// </summary>
public static class AutherisTelemetrySources
{
    public const string Core = "Autheris.Core";
    public const string Metrics = "Autheris.Metrics";
    public const string SqlCompiler = "Autheris.SqlCompiler";
    public const string Mcp = "Autheris.Mcp";
    public const string AsyncJobs = "Autheris.AsyncJobs";
    public const string GovernanceClassification = "Autheris.Governance.Classification";
    public const string SqlParserCache = TrinoSqlEngine.Parsing.AntlrCacheGenerations.MeterName;

    public static readonly string[] AllActivitySources =
    [
        Core,
        SqlCompiler,
        Mcp,
        GovernanceClassification
    ];

    public static readonly string[] AllMeters =
    [
        Core,
        Metrics,
        SqlCompiler,
        Mcp,
        AsyncJobs,
        GovernanceClassification,
        SqlParserCache
    ];

    /// <summary>
    /// Built-in runtime meters exported next to the Autheris meters: <c>System.Runtime</c> (GC heap, collections, pause time, thread pool
    /// queue, lock contention). Its tags carry no request data. The <c>Npgsql</c> meter is not exported: its pool name tag defaults to the
    /// connection string (host, database, user).
    /// </summary>
    public static readonly string[] RuntimeMeters =
    [
        "System.Runtime"
    ];

    public static bool IsExposedMeter(Instrument instrument)
    {
        if (instrument == null)
        {
            return false;
        }

        var meterName = instrument.Meter.Name;
        foreach (var name in RuntimeMeters)
        {
            if (string.Equals(meterName, name, StringComparison.Ordinal))
            {
                return true;
            }
        }

        foreach (var name in AllMeters)
        {
            if (string.Equals(meterName, name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return meterName.StartsWith("Autheris.", StringComparison.OrdinalIgnoreCase);
    }
}
