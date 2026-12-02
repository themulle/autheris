namespace Autheris.Application.Products;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public enum ProductWriteStatus { Created, Replaced, AlreadyExists, NotFound, VersionMismatch }

public sealed record ProductWriteOutcome(ProductWriteStatus Status, DataProduct? Product = null);

/// <summary>
/// Tenant-scoped store of data products and their definition history. Every statement carries the tenant predicate; a blank tenant throws.
/// <c>Version</c> is the revision counter of the product row (optimistic concurrency).
/// </summary>
public interface IDataProductRepository
{
    Task<DataProduct?> GetProductAsync(TenantId tenant, string schema, string name, CancellationToken ct = default);

    Task<DataProduct?> GetProductByIdAsync(TenantId tenant, System.Guid productId, CancellationToken ct = default) =>
        Task.FromResult<DataProduct?>(null);

    /// <summary>Products of the tenant ordered by schema and name; <paramref name="afterKey"/> is the <c>schema/name</c> of the last item of the previous page.</summary>
    Task<IReadOnlyList<DataProduct>> ListProductsAsync(TenantId tenant, string? afterKey, int limit, CancellationToken ct = default);

    /// <summary>
    /// The scheduled views of every tenant, ordered by tenant, schema and name (keyset after <paramref name="after"/>). The only cross-tenant
    /// read of the store: it serves the schedule worker, which loads each product under the product's own tenant.
    /// </summary>
    Task<IReadOnlyList<DataProduct>> ListScheduledProductsAsync(DataProduct? after, int limit, CancellationToken ct = default);

    Task<ProductWriteOutcome> CreateProductAsync(DataProduct product, DataProductVersion firstRevision, CancellationToken ct = default);

    /// <summary>
    /// Replaces the product row when its stored version equals <paramref name="expectedVersion"/> and increments the version;
    /// <paramref name="definitionRevision"/> (when the definition changed) is stored as a new history row.
    /// </summary>
    Task<ProductWriteOutcome> ReplaceProductAsync(DataProduct product, int expectedVersion, DataProductVersion? definitionRevision, CancellationToken ct = default);

    Task<IReadOnlyList<DataProductVersion>> GetProductVersionsAsync(TenantId tenant, System.Guid productId, CancellationToken ct = default);

    /// <summary>
    /// Compensating rollback for a failed product creation: deletes the product row and its revision history only when
    /// the stored row still matches <paramref name="productId"/> and <paramref name="expectedVersion"/> and is not retired.
    /// </summary>
    Task<bool> DeleteCreatedProductAsync(TenantId tenant, System.Guid productId, int expectedVersion, CancellationToken ct = default) =>
        Task.FromResult(false);

    /// <summary>
    /// Compensating rollback for a failed product update: restores <paramref name="previous"/> when the stored row still
    /// has <paramref name="expectedVersion"/>, and optionally deletes the uncommitted revision row <paramref name="removeVersion"/>.
    /// </summary>
    Task<bool> RevertReplacedProductAsync(TenantId tenant, DataProduct previous, int expectedVersion, int? removeVersion = null, CancellationToken ct = default) =>
        Task.FromResult(false);
}
