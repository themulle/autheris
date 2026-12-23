namespace Autheris.Application.Governance.Protection;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Model;

/// <summary>The container that decides a table, and the governance domain the table is assigned to when a data product decides it.</summary>
public sealed record TableContainer(ContainerDefaults Defaults, ContainerRef? AssignedDomain);

/// <summary>
/// The one place that answers which container (governance domain or data product) decides a table. A product-backed table is decided by
/// its data product, every other table by its assigned governance domain. Code that needs the container of a table calls this resolver
/// and never reads the domain assignment directly.
/// </summary>
public sealed class TableContainerResolver
{
    private readonly IGovernanceDomainRepository _domains;
    private readonly IDataProductRepository? _products;

    /// <summary>A resolver for a deployment without data products: a governance domain decides every table.</summary>
    public TableContainerResolver(IGovernanceDomainRepository domains)
    {
        _domains = domains ?? throw new ArgumentNullException(nameof(domains));
    }

    /// <summary>A resolver in which a data product decides the tables it backs.</summary>
    public TableContainerResolver(IGovernanceDomainRepository domains, IDataProductRepository products)
        : this(domains)
    {
        _products = products ?? throw new ArgumentNullException(nameof(products));
    }

    /// <summary>The resolver for <paramref name="domains"/>, product-aware when <paramref name="products"/> is available.</summary>
    public static TableContainerResolver Create(IGovernanceDomainRepository domains, IDataProductRepository? products) =>
        products is null ? new TableContainerResolver(domains) : new TableContainerResolver(domains, products);

    /// <summary>True when a data product (not a governance domain) decides the table.</summary>
    public static bool IsProductBacked(TableMetadata meta)
    {
        ArgumentNullException.ThrowIfNull(meta);
        return SemanticModelProductLookup.IsProductBackedTable(meta);
    }

    /// <summary>The container a data product forms for its own object.</summary>
    public static ContainerDefaults OfProduct(DataProduct product)
    {
        ArgumentNullException.ThrowIfNull(product);
        return new ContainerDefaults(
            new ContainerRef(ContainerKind.DataProduct, product.Id),
            product.OwnerGroupSid,
            product.DefaultClass,
            product.Visibility,
            IsValid: true);
    }

    public async ValueTask<ContainerDefaults> ResolveAsync(TableMetadata meta, CancellationToken ct = default)
    {
        var product = await FindProductAsync(meta, ct).ConfigureAwait(false);
        return product is not null
            ? OfProduct(product)
            : await _domains.GetContainerForTableAsync(meta.Table.Id, ct).ConfigureAwait(false);
    }

    /// <summary>Like <see cref="ResolveAsync"/>, and names the assigned domain of a product-backed table.</summary>
    public async ValueTask<TableContainer> ResolveWithAssignedDomainAsync(TableMetadata meta, CancellationToken ct = default)
    {
        var product = await FindProductAsync(meta, ct).ConfigureAwait(false);
        if (product is null)
        {
            return new TableContainer(await _domains.GetContainerForTableAsync(meta.Table.Id, ct).ConfigureAwait(false), null);
        }

        return new TableContainer(OfProduct(product), await GetAssignedDomainAsync(meta.Table.Id, ct).ConfigureAwait(false));
    }

    /// <summary>The governance domain a table is explicitly assigned to; null when it has none (or only the system domain).</summary>
    public async ValueTask<ContainerRef?> GetAssignedDomainAsync(Guid tableId, CancellationToken ct = default)
    {
        var assigned = await _domains.GetContainerForTableAsync(tableId, ct).ConfigureAwait(false);
        return assigned.IsValid && assigned.Container.Kind == ContainerKind.Domain && assigned.Container.Id != Guid.Empty
            ? assigned.Container
            : null;
    }

    private async ValueTask<DataProduct?> FindProductAsync(TableMetadata meta, CancellationToken ct) =>
        _products is not null && SemanticModelProductLookup.IsProductBackedTable(meta)
            ? await SemanticModelProductLookup.ResolveAsync(_products, meta, ct).ConfigureAwait(false)
            : null;
}
