namespace Autheris.Application.Products;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Caching.TableCache;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Stage 2 routing of a caller query on a product object: the cached stage-1 result and nothing else.</summary>
public interface IProductResultRouter
{
    /// <summary>
    /// The routing of a query on <paramref name="table"/>. The target is always the cached result of the
    /// product (loaded per its mode); a missing or retired product, a product without a result and a result beyond
    /// <c>MaxStaleness</c> fail with a <see cref="ProductLoadException"/>. There is no fallback to the base tables.
    /// <para>
    /// <paramref name="decidedBinding"/> is the definition and the column classes the caller was decided with
    /// (<see cref="Autheris.Domain.Interfaces.TableAccessDecision.ProductBinding"/>). Rows of any other state of the product, also one that
    /// this very read brought about, fail with <c>PRODUCT_DEFINITION_CHANGED</c>: the next request is decided with the new state.
    /// </para>
    /// </summary>
    Task<TableCacheRoutingDecision> RouteAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default);

    /// <summary>
    /// Fails like <see cref="RouteAsync"/> when the product changed while its rows were read. A load replaces the rows of the view that a
    /// reader is about to open, so the check before the read does not cover them.
    /// </summary>
    Task EnsureUnchangedAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default);
}

public sealed class ProductResultRouter(IDataProductRepository products, ProductLoadService loader, ITableCacheCatalog catalog) : IProductResultRouter
{
    public async Task<TableCacheRoutingDecision> RouteAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default)
    {
        var product = await RequireDecidedAsync(table, decidedBinding, ct).ConfigureAwait(false);
        var result = await loader.GetResultAsync(product, ct).ConfigureAwait(false);
        var metadata = RequireResult(result.CacheKey, decidedBinding);

        // a load took the classifications of now into account; a cached result did not
        if (!ProductResultBinding.Matches(await loader.WithCurrentClassesAsync(product, ct).ConfigureAwait(false), decidedBinding))
        {
            throw new ProductLoadException(ProductErrorCodes.DefinitionChanged);
        }

        return new TableCacheRoutingDecision(IsCached: true, CanSatisfyFully: true, InternalStorageTarget: metadata.ActiveViewName, Metadata: metadata)
        {
            StaleAsOf = result.Stale ? result.LoadedAt : null
        };
    }

    public async Task EnsureUnchangedAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default)
    {
        // A load of another state removes the entry of the previous one before it stages its rows, so an entry that still has the decided
        // state proves the rows. Only a missing or other entry needs the stored product, for the exact error.
        if (decidedBinding is not null && ProductSource.TryParse(table, out var schema, out var name)
            && catalog.TryGet(ProductSource.CacheKey(schema, name), out var metadata) && metadata is { IsHealthy: true }
            && string.Equals(metadata.DefinitionBinding, decidedBinding, StringComparison.Ordinal))
        {
            return;
        }

        var product = await RequireDecidedAsync(table, decidedBinding, ct).ConfigureAwait(false);
        RequireResult(ProductSource.CacheKey(product.Schema, product.Name), decidedBinding);
    }

    private async Task<DataProduct> RequireDecidedAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct)
    {
        if (!ProductSource.TryParse(table, out var schema, out var name))
        {
            throw new ProductLoadException(ProductErrorCodes.Unavailable);
        }

        var product = await products.GetProductAsync(schema, name, ct).ConfigureAwait(false);
        if (product is null || product.Status == DataProductStatus.Retired || product.Kind != DataProductKind.View)
        {
            throw new ProductLoadException(ProductErrorCodes.Unavailable);
        }

        return ProductResultBinding.Matches(product, decidedBinding) ? product : throw new ProductLoadException(ProductErrorCodes.DefinitionChanged);
    }

    private TableCacheEntryMetadata RequireResult(TableIdentifier key, string? decidedBinding)
    {
        if (!catalog.TryGet(key, out var metadata) || metadata is null || !metadata.IsHealthy)
        {
            throw new ProductLoadException(ProductErrorCodes.Unavailable);
        }

        return string.Equals(metadata.DefinitionBinding, decidedBinding, StringComparison.Ordinal)
            ? metadata
            : throw new ProductLoadException(ProductErrorCodes.DefinitionChanged);
    }
}
