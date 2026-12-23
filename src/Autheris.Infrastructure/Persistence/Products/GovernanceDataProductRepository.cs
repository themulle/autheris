namespace Autheris.Infrastructure.Persistence.Products;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Products;
using Autheris.Domain.Model;

/// <summary>
/// Data products and their revision history in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>,
/// registered directly on <see cref="IDataProductRepository"/>.
/// </summary>
public sealed class GovernanceDataProductRepository(IGovernanceDbSession session) : IDataProductRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public Task<DataProduct?> GetProductAsync(string schema, string name, CancellationToken ct = default)
        => DataProductStoreOperations.GetAsync(_session, schema, name, ct);

    public Task<DataProduct?> GetProductByIdAsync(Guid productId, CancellationToken ct = default)
        => DataProductStoreOperations.GetByIdAsync(_session, productId, ct);

    public Task<IReadOnlyList<DataProduct>> ListProductsAsync(string? afterKey, int limit, CancellationToken ct = default)
        => DataProductStoreOperations.ListAsync(_session, afterKey, limit, ct);

    public Task<IReadOnlyList<DataProduct>> ListOwnerGrantMismatchesAsync(Guid? afterId, int limit, CancellationToken ct = default)
        => DataProductStoreOperations.ListOwnerGrantMismatchesAsync(_session, afterId, limit, ct);

    public Task<IReadOnlyList<DataProduct>> ListScheduledProductsAsync(DataProduct? after, int limit, CancellationToken ct = default)
        => DataProductStoreOperations.ListScheduledAsync(_session, after, limit, ct);

    public Task<ProductWriteOutcome> CreateProductAsync(DataProduct product, DataProductVersion firstRevision, CancellationToken ct = default)
        => DataProductStoreOperations.CreateAsync(_session, product ?? throw new ArgumentNullException(nameof(product)), firstRevision ?? throw new ArgumentNullException(nameof(firstRevision)), ct);

    public Task<ProductWriteOutcome> ReplaceProductAsync(DataProduct product, int expectedVersion, DataProductVersion? definitionRevision, CancellationToken ct = default)
        => DataProductStoreOperations.ReplaceAsync(_session, product ?? throw new ArgumentNullException(nameof(product)), expectedVersion, definitionRevision, ct);

    public Task<IReadOnlyList<DataProductVersion>> GetProductVersionsAsync(Guid productId, CancellationToken ct = default)
        => DataProductStoreOperations.GetVersionsAsync(_session, productId, ct);

    public Task<bool> DeleteCreatedProductAsync(Guid productId, int expectedVersion, CancellationToken ct = default)
        => DataProductStoreOperations.DeleteCreatedAsync(_session, productId, expectedVersion, ct);

    public Task<bool> RevertReplacedProductAsync(DataProduct previous, int expectedVersion, int? removeVersion = null, CancellationToken ct = default)
        => DataProductStoreOperations.RevertReplacedAsync(_session, previous ?? throw new ArgumentNullException(nameof(previous)), expectedVersion, removeVersion, ct);
}
