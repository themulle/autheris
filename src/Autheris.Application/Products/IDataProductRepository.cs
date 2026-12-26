namespace Autheris.Application.Products;

using System.Linq;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public enum ProductWriteStatus { Created, Replaced, AlreadyExists, NotFound, VersionMismatch }

public sealed record ProductWriteOutcome(ProductWriteStatus Status, DataProduct? Product = null);

/// <summary>
/// Store of data products and their definition history.
/// <c>Version</c> is the revision counter of the product row (optimistic concurrency).
/// </summary>
public interface IDataProductRepository
{
    Task<DataProduct?> GetProductAsync(string schema, string name, CancellationToken ct = default);

    Task<DataProduct?> GetProductByIdAsync(System.Guid productId, CancellationToken ct = default) =>
        Task.FromResult<DataProduct?>(null);

    /// <summary>Products ordered by schema and name; <paramref name="afterKey"/> is the <c>schema/name</c> of the last item of the previous page.</summary>
    Task<IReadOnlyList<DataProduct>> ListProductsAsync(string? afterKey, int limit, CancellationToken ct = default);

    /// <summary>
    /// One page, ordered by id after <paramref name="afterId"/>, of the products whose active owner grants differ from the stored owner
    /// (none for a retired product), or lack it; an owner grant that was revoked on purpose counts as present. A store without the set-based
    /// query returns every product (the caller converges each one anyway).
    /// </summary>
    async Task<IReadOnlyList<DataProduct>> ListOwnerGrantMismatchesAsync(System.Guid? afterId, int limit, CancellationToken ct = default)
    {
        var found = new List<DataProduct>();
        if (afterId is not null)
        {
            return found;
        }

        string? key = null;
        while (true)
        {
            var page = await ListProductsAsync(key, 200, ct).ConfigureAwait(false);
            found.AddRange(page);
            if (page.Count < 200)
            {
                return found.OrderBy(p => p.Id).ToList();
            }

            key = $"{page[^1].Schema}/{page[^1].Name}";
        }
    }

    /// <summary>
    /// All scheduled views and all invalid views of the other load modes, ordered by schema and name (keyset after <paramref name="after"/>).
    /// It serves the schedule worker, which loads each due product and makes the invalid ones readable again.
    /// </summary>
    Task<IReadOnlyList<DataProduct>> ListScheduledProductsAsync(DataProduct? after, int limit, CancellationToken ct = default);

    Task<ProductWriteOutcome> CreateProductAsync(DataProduct product, DataProductVersion firstRevision, CancellationToken ct = default);

    /// <summary>
    /// Replaces the product row when its stored version equals <paramref name="expectedVersion"/> and increments the version;
    /// <paramref name="definitionRevision"/> (when the definition changed) is stored as a new history row.
    /// </summary>
    Task<ProductWriteOutcome> ReplaceProductAsync(DataProduct product, int expectedVersion, DataProductVersion? definitionRevision, CancellationToken ct = default);

    Task<IReadOnlyList<DataProductVersion>> GetProductVersionsAsync(System.Guid productId, CancellationToken ct = default);

    /// <summary>
    /// Compensating rollback for a failed product creation: deletes the product row and its revision history only when
    /// the stored row still matches <paramref name="productId"/> and <paramref name="expectedVersion"/> and is not retired.
    /// </summary>
    Task<bool> DeleteCreatedProductAsync(System.Guid productId, int expectedVersion, CancellationToken ct = default) =>
        Task.FromResult(false);

    /// <summary>
    /// Compensating rollback for a failed product update: restores <paramref name="previous"/> when the stored row still
    /// has <paramref name="expectedVersion"/>, and optionally deletes the uncommitted revision row <paramref name="removeVersion"/>.
    /// </summary>
    Task<bool> RevertReplacedProductAsync(DataProduct previous, int expectedVersion, int? removeVersion = null, CancellationToken ct = default) =>
        Task.FromResult(false);
}
