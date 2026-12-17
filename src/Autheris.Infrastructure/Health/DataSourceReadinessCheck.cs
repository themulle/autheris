using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.Options;

namespace Autheris.Infrastructure.Health;

/// <summary>Result of the data source readiness check: the health component and whether it fails readiness.</summary>
/// <summary>The data source component of the health report. <paramref name="DefaultSourceUnavailable"/> is reported only, never a readiness verdict.</summary>
public readonly record struct DataSourceReadiness(HealthCheckComponentResult Component, bool DefaultSourceUnavailable);

/// <summary>
/// Probes every enabled SQL data source (SQL Server, PostgreSQL, Oracle) with a constant <c>SELECT 1</c> through the governed connection
/// factory (session pinning, metadata guard and login breaker apply), with a short timeout. Results are cached per source and probed
/// single-flight, so readiness polls never pile up on a hanging source. Output carries logical data source names and fixed text only,
/// never a host, connection string or driver message (those are logged). Data sources are shared by all replicas, so a failing source
/// is degraded and never fails readiness; the default data source is reported unhealthy after <see cref="FailureThreshold"/>
/// consecutive failures. Requests against an unreachable source fail with a typed 503.
/// Databricks and HTTP sources are not probed. A SQL Server source whose statements recently failed with an error that evicted their
/// connection from the pool (<see cref="SourceConnectionFailureTracker"/>) is re-probed at once and reported as degraded for
/// <see cref="RecentEvictionWindow"/>; that alone never fails readiness.
/// </summary>
public sealed class DataSourceReadinessCheck
{
    public const string ComponentName = "DataSources";

    /// <summary>Consecutive failed probes of the default data source before it is reported unhealthy (about 30 s with the cache window).</summary>
    public const int FailureThreshold = 3;

    /// <summary>Limit of one probe (open plus <c>SELECT 1</c>); below the 5 s readiness timeout.</summary>
    internal TimeSpan ProbeTimeout { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>How long a probe result is reused.</summary>
    internal TimeSpan CacheWindow { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>How long a source stays degraded after a connection of it was evicted from the pool.</summary>
    public static readonly TimeSpan RecentEvictionWindow = TimeSpan.FromSeconds(60);

    private static readonly ConcurrentDictionary<string, int> ReachableBySource = new(StringComparer.OrdinalIgnoreCase);

    // one process-wide gauge (a meter instrument per check instance would duplicate the series)
    private static readonly ObservableGauge<int> ReachableGauge = GatewayDiagnostics.Meter.CreateObservableGauge(
        "autheris.datasource.reachable",
        ObserveReachable,
        description: "1 when the last readiness probe of the data source succeeded, 0 when it failed");

    private readonly IOptions<GatewayOptions> _options;
    private readonly ISqlConnectionFactory _connectionFactory;
    private readonly IDataSourceOptionsResolver? _enablement;
    private readonly ILogger<DataSourceReadinessCheck> _logger;
    private readonly TimeProvider _time;
    private readonly SourceConnectionFailureTracker? _failures;
    private readonly ConcurrentDictionary<string, SourceState> _states = new(StringComparer.OrdinalIgnoreCase);

    public DataSourceReadinessCheck(
        IOptions<GatewayOptions> options,
        ISqlConnectionFactory connectionFactory,
        ILogger<DataSourceReadinessCheck> logger,
        IDataSourceOptionsResolver? enablement = null,
        TimeProvider? timeProvider = null,
        SourceConnectionFailureTracker? failures = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _enablement = enablement;
        _time = timeProvider ?? TimeProvider.System;
        _failures = failures;
        _ = ReachableGauge;
    }

    /// <summary>The readiness of the enabled SQL data sources, or null when no SQL source is enabled.</summary>
    public async Task<DataSourceReadiness?> EvaluateAsync(CancellationToken ct = default)
    {
        var gateway = _options.Value;
        var sources = ProbedSources(gateway);
        if (sources.Count == 0)
        {
            return null;
        }

        var probes = new Task<SourceResult>[sources.Count];
        for (int i = 0; i < sources.Count; i++)
        {
            probes[i] = GetOrProbeAsync(sources[i].Name, sources[i].Options);
        }

        var results = await Task.WhenAll(probes).WaitAsync(ct).ConfigureAwait(false);

        List<string>? failing = null;
        List<string>? evicting = null;
        bool defaultUnavailable = false;
        var defaultName = gateway.WebSql?.DefaultDataSourceName;
        foreach (var result in results)
        {
            if (result.Reachable)
            {
                if (_failures?.EvictedWithin(result.Name, RecentEvictionWindow) == true)
                {
                    (evicting ??= []).Add(result.Name);
                }

                continue;
            }

            (failing ??= []).Add(result.Name);
            if (string.Equals(result.Name, defaultName, StringComparison.OrdinalIgnoreCase) &&
                result.ConsecutiveFailures >= FailureThreshold)
            {
                defaultUnavailable = true;
            }
        }

        string? recent = null;
        if (evicting is not null)
        {
            evicting.Sort(StringComparer.OrdinalIgnoreCase);
            recent = $"recent connection errors on data sources: {string.Join(", ", evicting)}";
        }

        if (failing is null)
        {
            return new DataSourceReadiness(
                new HealthCheckComponentResult(ComponentName, true, recent is null
                    ? $"All {results.Length} data sources reachable."
                    : $"degraded: {recent} (see gateway logs)."), false);
        }

        failing.Sort(StringComparer.OrdinalIgnoreCase);
        var names = string.Join(", ", failing);
        var suffix = recent is null ? string.Empty : $"; {recent}";
        var description = defaultUnavailable
            ? $"degraded: default data source not reachable: {names}{suffix} (see gateway logs)."
            : $"degraded: data sources not reachable: {names}{suffix} (see gateway logs).";
        return new DataSourceReadiness(new HealthCheckComponentResult(ComponentName, !defaultUnavailable, description), defaultUnavailable);
    }

    private List<(string Name, DataSourceConnectionOptions Options)> ProbedSources(GatewayOptions gateway)
    {
        var list = new List<(string, DataSourceConnectionOptions)>();
        IReadOnlyList<string>? enabledNames = _enablement is null ? DataSourceEnablement.EnabledNames(gateway) : null;
        foreach (var (name, connection) in gateway.DataSources.Connections)
        {
            if (string.IsNullOrWhiteSpace(name) || connection is null || string.IsNullOrWhiteSpace(connection.ConnectionString) ||
                !DataSourceProvider.TryResolveDialect(connection.Provider, out var dialect) ||
                dialect is not (DatabaseDialect.SqlServer or DatabaseDialect.PostgreSql or DatabaseDialect.Oracle))
            {
                continue;
            }

            bool enabled = _enablement?.IsEnabled(name)
                ?? enabledNames!.Contains(name, StringComparer.OrdinalIgnoreCase);
            if (enabled)
            {
                list.Add((name, connection));
            }
        }

        return list;
    }

    private Task<SourceResult> GetOrProbeAsync(string name, DataSourceConnectionOptions connection)
    {
        var state = _states.GetOrAdd(name, static _ => new SourceState());
        lock (state)
        {
            if (state.InFlight is { } running)
            {
                return running;
            }

            // a connection evicted after the last probe invalidates the cached result
            if (state.Last is { } last && _time.GetElapsedTime(state.LastAt, _time.GetTimestamp()) < CacheWindow &&
                !(_failures?.LastEviction(name) is { } evictedAt && evictedAt > state.LastAt))
            {
                return Task.FromResult(last);
            }

            // ProbeAsync yields before it touches the source, so the lock is never held across the probe
            var probe = ProbeAsync(name, connection, state);
            state.InFlight = probe;
            return probe;
        }
    }

    private async Task<SourceResult> ProbeAsync(string name, DataSourceConnectionOptions connection, SourceState state)
    {
        await Task.Yield();
        bool reachable;
        using (var timeout = new CancellationTokenSource(ProbeTimeout, _time))
        {
            try
            {
                await using var db = await _connectionFactory.CreateOpenConnectionAsync(connection, timeout.Token).ConfigureAwait(false);
                DataSourceProvider.TryResolveDialect(connection.Provider, out var dialect);
                await SqlConnectionFactory.PingAsync(db, dialect, (int)Math.Ceiling(ProbeTimeout.TotalSeconds), timeout.Token).ConfigureAwait(false);
                reachable = true;
            }
            catch (Exception ex)
            {
                reachable = false;
                // the exception (host names, driver messages) stays in the log; the health output only names the source
                var auth = SqlSourceAuthLogFields.From(ex);
                _logger.LogWarning(ex,
                    "Readiness probe of data source {DataSource} failed ({ExceptionType}). WindowsAuthFailureCategory={WindowsAuthFailureCategory} NtlmStep={NtlmStep} NtlmStatus={NtlmStatus} NtlmExceptionType={NtlmExceptionType} NtlmExceptionMessage={NtlmExceptionMessage}",
                    name, ex.GetType().Name, auth.WindowsAuthFailureCategory, auth.NtlmStep, auth.NtlmStatus, auth.NtlmExceptionType, auth.NtlmExceptionMessage);
            }
        }

        lock (state)
        {
            int failures = reachable ? 0 : (state.Last?.ConsecutiveFailures ?? 0) + 1;
            var result = new SourceResult(name, reachable, failures);
            state.Last = result;
            state.LastAt = _time.GetTimestamp();
            state.InFlight = null;
            ReachableBySource[name] = reachable ? 1 : 0;
            return result;
        }
    }

    private static IEnumerable<Measurement<int>> ObserveReachable()
    {
        foreach (var (name, value) in ReachableBySource)
        {
            yield return new Measurement<int>(value, new KeyValuePair<string, object?>("data_source", name));
        }
    }

    private readonly record struct SourceResult(string Name, bool Reachable, int ConsecutiveFailures);

    private sealed class SourceState
    {
        public Task<SourceResult>? InFlight { get; set; }
        public SourceResult? Last { get; set; }
        public long LastAt { get; set; }
    }
}
