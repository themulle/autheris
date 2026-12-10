using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Diagnostics.Metrics;
using System.Diagnostics.Tracing;
using Autheris.Domain.Diagnostics;

namespace Autheris.Infrastructure.Telemetry;

/// <summary>
/// Publishes the connection pool counters of Microsoft.Data.SqlClient as the gauge <c>autheris.sqlclient.pool</c> (tag <c>counter</c>).
/// SqlClient only offers EventCounters (event source <c>Microsoft.Data.SqlClient.EventSource</c>), no <see cref="Meter"/>; this listener
/// enables them at level Critical, which turns on the counters but none of the driver's trace events, and keeps the last value of each
/// counter on a closed allowlist. One instance per process.
/// </summary>
public sealed class SqlClientMetricsBridge : EventListener
{
    public const string EventSourceName = "Microsoft.Data.SqlClient.EventSource";
    public const string GaugeName = "autheris.sqlclient.pool";

    /// <summary>The exported counters (a closed set: the tag never carries a pool key or connection string).</summary>
    public static readonly FrozenSet<string> ExportedCounters = new[]
    {
        "active-hard-connections",
        "hard-connects",
        "hard-disconnects",
        "active-soft-connects",
        "soft-connects",
        "soft-disconnects",
        "number-of-non-pooled-connections",
        "number-of-pooled-connections",
        "number-of-active-connection-pool-groups",
        "number-of-inactive-connection-pool-groups",
        "number-of-active-connection-pools",
        "number-of-inactive-connection-pools",
        "number-of-active-connections",
        "number-of-free-connections",
        "number-of-stasis-connections",
        "number-of-reclaimed-connections"
    }.ToFrozenSet(StringComparer.Ordinal);

    private static readonly Dictionary<string, string?> CounterInterval = new() { ["EventCounterIntervalSec"] = "10" };

    // field initializers run before the EventListener base constructor, which already calls OnEventSourceCreated
    private readonly ConcurrentDictionary<string, double> _values = new(StringComparer.Ordinal);

    public SqlClientMetricsBridge()
    {
        GatewayDiagnostics.Meter.CreateObservableGauge(
            GaugeName,
            Observe,
            description: "Microsoft.Data.SqlClient connection pool counters (last 10 s sample; rates are per interval)");
    }

    /// <summary>Last value of each exported counter seen so far.</summary>
    public IReadOnlyDictionary<string, double> Values => _values;

    protected override void OnEventSourceCreated(EventSource eventSource)
    {
        if (string.Equals(eventSource.Name, EventSourceName, StringComparison.Ordinal))
        {
            EnableEvents(eventSource, EventLevel.Critical, EventKeywords.None, CounterInterval);
        }
    }

    protected override void OnEventWritten(EventWrittenEventArgs eventData)
    {
        if (!string.Equals(eventData.EventName, "EventCounters", StringComparison.Ordinal) || eventData.Payload is not { Count: > 0 } payload)
        {
            return;
        }

        if (payload[0] is IDictionary<string, object?> counter)
        {
            Record(counter);
        }
    }

    /// <summary>Stores one EventCounters payload (<c>Name</c> plus <c>Mean</c> or <c>Increment</c>) when the counter is exported.</summary>
    internal void Record(IDictionary<string, object?> counter)
    {
        if (!counter.TryGetValue("Name", out var nameValue) || nameValue is not string name || !ExportedCounters.Contains(name))
        {
            return;
        }

        object? raw = counter.TryGetValue("Mean", out var mean) ? mean : counter.TryGetValue("Increment", out var increment) ? increment : null;
        if (raw is IConvertible convertible)
        {
            _values[name] = convertible.ToDouble(System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    private IEnumerable<Measurement<double>> Observe()
    {
        foreach (var (name, value) in _values)
        {
            yield return new Measurement<double>(value, new KeyValuePair<string, object?>("counter", name));
        }
    }
}

/// <summary>Starts the <see cref="SqlClientMetricsBridge"/> with the host and disposes it on shutdown.</summary>
public sealed class SqlClientMetricsBridgeService : Microsoft.Extensions.Hosting.IHostedService, IDisposable
{
    private SqlClientMetricsBridge? _bridge;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _bridge ??= new SqlClientMetricsBridge();
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        Dispose();
        return Task.CompletedTask;
    }

    public void Dispose()
    {
        _bridge?.Dispose();
        _bridge = null;
    }
}
