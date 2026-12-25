namespace Autheris.Application.Products;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.ProductLifecycle;
using Microsoft.Extensions.Logging;

/// <summary>What started a load. The stored text is the upper-case name.</summary>
public enum ProductLoadTrigger
{
    Manual,
    Schedule,
    Demand,
    Refresh,
}

/// <summary>
/// Writes the load history of data products (<c>data_product_load_runs</c>) for the KPI views. A failed write never fails or delays a load:
/// it is logged as a code and dropped.
/// </summary>
public sealed class ProductLoadHistory(IProductLoadRunStore runs, string nodeId, ILogger<ProductLoadHistory> logger, TimeProvider? timeProvider = null)
{
    private readonly string _node = string.IsNullOrWhiteSpace(nodeId) ? "unknown" : nodeId.Length > 64 ? nodeId[..64] : nodeId;
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task RecordAsync(
        Guid productId,
        ProductLoadTrigger trigger,
        DateTimeOffset started,
        long? rows,
        long? bytes,
        string? errorCode,
        CancellationToken ct = default)
    {
        var duration = Math.Max(0, (long)(_time.GetUtcNow() - started).TotalMilliseconds);
#pragma warning disable CA1031 // The history is best effort: no failure of it may reach a load.
        try
        {
            await runs.RecordAsync(
                new ProductLoadRun(Guid.NewGuid(), productId, _node, trigger.ToString().ToUpperInvariant(), started, duration, rows, bytes, errorCode is null, errorCode, null),
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("The load history of a data product could not be written ({ExceptionType}).", ex.GetType().Name);
        }
#pragma warning restore CA1031
    }
}
