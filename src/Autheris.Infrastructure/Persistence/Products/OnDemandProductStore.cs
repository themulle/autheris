namespace Autheris.Infrastructure.Persistence.Products;

using System;
using System.Collections.Generic;
using System.Data;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Products;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>Listing of the <c>onDemand</c> data product views for the idle drop (read only, keyset paged).</summary>
public sealed class OnDemandProductStore(GovernanceRepository repository) : IOnDemandProductStore
{
    private const string Columns = "id, product_schema, product_name, kind, definition, definition_hash, base_objects_json, columns_json, created_by, authority, status, managed_by, load_json, limits_json, description, owner_group_sid, default_class, visibility, version, created_at, updated_at, source_meta_json";
    private const string Where = " FROM DATA_PRODUCTS WHERE kind = 'VIEW' AND status <> 'RETIRED' AND load_json LIKE '%\"Mode\":\"OnDemand\"%' AND (product_schema > @after_schema OR (product_schema = @after_schema AND product_name > @after_name)) ORDER BY product_schema, product_name";
    private const string PgSql = "SELECT " + Columns + Where + " LIMIT @limit";
    private const string SsSql = "SELECT TOP (@limit) " + Columns + Where;

    private readonly GovernanceRepository _repo = repository ?? throw new ArgumentNullException(nameof(repository));

    public async Task<IReadOnlyList<DataProduct>> ListOnDemandProductsAsync(DataProduct? after, int limit, CancellationToken ct = default)
    {
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = _repo.CreateProductCommand(conn, null, _repo.Dialect is PostgreSqlGovernanceDialect ? PgSql : SsSql);
        cmd.AddBound("@after_schema", after?.Schema ?? string.Empty);
        cmd.AddBound("@after_name", after?.Name ?? string.Empty);
        cmd.AddBound("@limit", Math.Clamp(limit, 1, 200), DbType.Int32);
        await using var r = await _repo.ExecuteReaderAsync(cmd, "Governance.Products.ListOnDemand", ct).ConfigureAwait(false);
        var items = new List<DataProduct>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(DataProductStoreSql.ReadProduct(r));
        }

        return items;
    }
}
