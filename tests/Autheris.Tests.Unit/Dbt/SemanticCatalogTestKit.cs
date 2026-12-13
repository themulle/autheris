namespace Autheris.Tests.Unit.Dbt;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>Shared builders of the #112 semantic catalog tests.</summary>
internal static class SemanticCatalogTestKit
{
    internal static IOptions<GatewayOptions> Mode() =>
        Options.Create(new GatewayOptions
        {
        });

    internal static DbtSemanticManifest Manifest(string version, params string[] metricNames)
    {
        var model = new DbtSemanticModel(
            "orders", "Orders", "analytics.public.orders",
            [new DbtEntity("order_id", "primary")],
            [new DbtMeasure("order_total", "sum", "amount", null)],
            [new DbtDimension("status", "categorical", null)]);
        var metrics = new List<DbtMetric>();
        foreach (var name in metricNames)
        {
            metrics.Add(new DbtMetric(name, "simple", "d", name, null, null, ["status"], ["order_total"], new Dictionary<string, string>()));
        }

        return new DbtSemanticManifest([model], metrics, version);
    }
}

/// <summary>Counting in-memory <see cref="ISemanticManifestStore"/>.</summary>
internal sealed class FakeSemanticManifestStore : ISemanticManifestStore
{
    private volatile StoredSemanticManifest? _row;
    private int _getCount;

    public int GetCount => _getCount;

    public TaskCompletionSource? Gate { get; set; }

    public async Task<StoredSemanticManifest?> GetAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _getCount);
        if (Gate is { } gate)
        {
            await gate.Task.ConfigureAwait(false);
        }

        return _row;
    }

    public Task SaveAsync(StoredSemanticManifest manifest, CancellationToken cancellationToken = default)
    {
        _row = manifest;
        return Task.CompletedTask;
    }

    public void Put(StoredSemanticManifest row) => _row = row;

    public StoredSemanticManifest? Peek() => _row;
}

/// <summary>Records the log levels of a logger.</summary>
internal sealed class RecordingLogger<T> : Microsoft.Extensions.Logging.ILogger<T>
{
    public List<Microsoft.Extensions.Logging.LogLevel> Levels { get; } = [];

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

    public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
        Levels.Add(logLevel);
}
