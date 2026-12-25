namespace Autheris.Application.Products;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.ProductLifecycle;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Takes the due refresh requests off the durable queue and loads the products. It runs inside the leased schedule tick, so one node handles the
/// queue at a time. A request is taken off after its attempt, whatever the outcome: a failed load shows in the load history and keeps the previous
/// result, and a source that is down is not hammered by a request that is retried on every tick. A product that cannot be loaded (retired, not a
/// view, not published or deprecated) is dropped from the queue without a load.
/// </summary>
public sealed class ProductRefreshConsumer(IProductRefreshQueue queue, ILogger<ProductRefreshConsumer> logger, TimeProvider? timeProvider = null)
{
    private const int BatchSize = 100;
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task<int> ProcessAsync(IDataProductRepository products, ProductLoadService loader, CancellationToken ct)
    {
        var due = await queue.ListDueAsync(_time.GetUtcNow(), BatchSize, ct).ConfigureAwait(false);
        var loaded = 0;
        foreach (var request in due)
        {
            ct.ThrowIfCancellationRequested();
            var product = await products.GetProductByIdAsync(request.ProductId, ct).ConfigureAwait(false);
            if (product is { Kind: DataProductKind.View, Status: not DataProductStatus.Retired, Lifecycle: DataProductLifecycle.Published or DataProductLifecycle.Deprecated })
            {
#pragma warning disable CA1031 // One failing product never stops the others; the outcome is in the load history.
                try
                {
                    await loader.LoadAsync(product, ProductLoadTrigger.Refresh, ct).ConfigureAwait(false);
                    loaded++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogWarning("A requested refresh of a data product failed ({ExceptionType}).", ex.GetType().Name);
                }
#pragma warning restore CA1031
            }

            await queue.TryCompleteAsync(request.ProductId, request.RequestedAt, ct).ConfigureAwait(false);
        }

        return loaded;
    }
}
