namespace Autheris.Infrastructure.Persistence.Products;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Products;
using Autheris.Domain.Model;

/// <summary>
/// Product-only catalog write. The regular catalog write path rejects the reserved product source; this path accepts exactly the product
/// identity and then writes through the same chunked, transactional upsert (version bump included).
/// </summary>
public sealed class ProductCatalogObjectWriter(IGovernanceDbSession session) : IProductCatalogObjectWriter
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<TableMetadata> UpsertAsync(TableMetadata metadata, CancellationToken ct = default)
    {
        ProductSource.EnsureProductObject(metadata);
        metadata.ValidateRequiredFilterColumns();
        var results = await _session.UpsertValidatedBatchAsync([metadata], ct).ConfigureAwait(false);
        return results[0].Metadata;
    }
}
