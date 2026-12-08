namespace Autheris.Application.Products;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Persists the catalog object of a product (the table row, its columns and their PII classification).</summary>
public interface IProductCatalogStore
{
    /// <summary>
    /// Upserts the catalog object of <paramref name="product"/>: active while the product is exposable, inactive once it is retired, with
    /// every PII column carrying the PII classification. The catalog version is bumped by the catalog write itself (a deactivation or a
    /// declassification is restrictive and published at once).
    /// </summary>
    Task PersistAsync(DataProduct product, CancellationToken ct = default) => PersistAsync(product, null, ct);

    /// <summary>As <see cref="PersistAsync(DataProduct, CancellationToken)"/>, with the load time of the cached result so a stale product beyond <c>MaxStaleness</c> is not exposed.</summary>
    Task PersistAsync(DataProduct product, DateTimeOffset? loadedAt, CancellationToken ct = default);

    /// <summary>
    /// As <see cref="PersistAsync(DataProduct, DateTimeOffset?, CancellationToken)"/>, carrying an explicit <see cref="ProcedureDefinition"/>
    /// so procedure outputs are projected on the very first apply before the runtime registry is updated.
    /// </summary>
    Task PersistAsync(DataProduct product, DateTimeOffset? loadedAt, ProcedureDefinition? procedure, CancellationToken ct = default) =>
        PersistAsync(product, loadedAt, ct);
}

/// <summary>
/// Product-only catalog write: accepts nothing but the product identity of the tenant (see <see cref="ProductSource.EnsureProductObject"/>).
/// The regular catalog write path keeps rejecting the reserved product source.
/// </summary>
public interface IProductCatalogObjectWriter
{
    Task<TableMetadata> UpsertAsync(TenantId tenant, TableMetadata metadata, CancellationToken ct = default);
}

/// <summary>
/// Catalog persistence of data products over the regular catalog write path: the product object is an ordinary tenant-scoped table
/// (<c>products.t_&lt;tenanthash&gt;.&lt;schema&gt;__&lt;name&gt;</c>), so discovery, the decision point, the consent workflow and the TABLES reports
/// see it like any other object. The write is idempotent: repeating it after a failure converges to the same state.
/// </summary>
public sealed class ProductCatalogStore(
    IProductCatalogObjectWriter metadata,
    IColumnClassificationService columnClassifications,
    TimeProvider? timeProvider = null,
    Autheris.Application.Procedures.Interfaces.IProcedureRegistry? procedures = null) : IProductCatalogStore
{
    private readonly IProductCatalogObjectWriter _metadata = metadata ?? throw new ArgumentNullException(nameof(metadata));
    private readonly IColumnClassificationService _columnClassifications = columnClassifications ?? throw new ArgumentNullException(nameof(columnClassifications));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly Autheris.Application.Procedures.Interfaces.IProcedureRegistry? _procedures = procedures;

    public Task PersistAsync(DataProduct product, CancellationToken ct = default) => PersistAsync(product, null, null, ct);

    public Task PersistAsync(DataProduct product, DateTimeOffset? loadedAt, CancellationToken ct = default) =>
        PersistAsync(product, loadedAt, procedure: null, ct);

    public async Task PersistAsync(DataProduct product, DateTimeOffset? loadedAt, ProcedureDefinition? procedure, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(product);
        var now = _time.GetUtcNow();
        var procDef = procedure;
        if (procDef is null &&
            product.Kind == DataProductKind.Procedure &&
            _procedures is not null &&
            _procedures.TryGet(product.Tenant, product.Name, out var registered) &&
            registered is not null &&
            string.Equals(registered.Definition.ProductSchema, product.Schema, StringComparison.OrdinalIgnoreCase))
        {
            procDef = registered.Definition;
        }

        var projected = ProductCatalogProjector.Project(product, loadedAt, now, procDef);
        var stored = await _metadata.UpsertAsync(product.Tenant, projected, ct).ConfigureAwait(false);
        await ProductColumnClassifications.SyncAsync(_columnClassifications, product, stored, ct).ConfigureAwait(false);
    }
}
