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
    /// Built-in .NET meters exported on both paths (Prometheus <c>/metrics</c> and OTLP) next to the Autheris meters:
    /// <c>System.Runtime</c> (GC heap, collections, pause time, thread pool queue, lock contention),
    /// <c>Microsoft.AspNetCore.Hosting</c> (<c>http.server.request.duration</c> and <c>http.server.active_requests</c>: the request rate,
    /// error rate and latency the shipped alerts use; tags are the route template, method, status code and scheme, never the raw path or
    /// query) and <c>Microsoft.AspNetCore.Server.Kestrel</c> (connection and TLS handshake counts; tags are the listen endpoint only).
    /// The <c>Npgsql</c> meter is not exported: its pool name tag defaults to the connection string (host, database, user).
    /// </summary>
    public static readonly string[] FrameworkMeters =
    [
        "System.Runtime",
        "Microsoft.AspNetCore.Hosting",
        "Microsoft.AspNetCore.Server.Kestrel"
    ];

    /// <summary>
    /// Meters exported only over OTLP. <c>System.Net.Http</c> tags every outbound call with the target host, which includes
    /// operator-registered webhook and connector hosts; the scrape endpoint keeps that set out of the Prometheus series.
    /// </summary>
    public static readonly string[] OtlpOnlyMeters =
    [
        "System.Net.Http"
    ];

    /// <summary>Wildcard that adds every <c>Autheris.*</c> meter to the OTLP pipeline, matching <see cref="IsExposedMeter"/>.</summary>
    public const string AutherisMeterWildcard = "Autheris.*";

    /// <summary>
    /// Instrument filter of the Prometheus path: every <c>Autheris.*</c> meter and the <see cref="FrameworkMeters"/>. The OTLP path adds
    /// the same set (plus <see cref="OtlpOnlyMeters"/>), so a metric shipped in an alert or dashboard is visible on both.
    /// </summary>
    public static bool IsExposedMeter(Instrument instrument)
    {
        if (instrument == null)
        {
            return false;
        }

        var meterName = instrument.Meter.Name;
        foreach (var name in FrameworkMeters)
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
