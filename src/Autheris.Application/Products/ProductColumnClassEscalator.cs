namespace Autheris.Application.Products;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Re-evaluates the lineage of a product against the current classifications of its base columns: a column that now derives from a protected
/// (or unresolvable) base column becomes <c>PiiMasked</c>; see <see cref="ProductColumnClassifier.Escalate"/>.
/// </summary>
public sealed class ProductColumnClassEscalator(IProductCatalogColumns catalog)
{
    /// <summary>The columns of <paramref name="columns"/> after escalation, or the same instance when nothing changes.</summary>
    public async Task<IReadOnlyList<DataProductColumn>> EscalateAsync(IReadOnlyList<DataProductColumn> columns, CancellationToken ct)
    {
        if (columns.Count == 0)
        {
            return columns;
        }

        var infos = new Dictionary<TableIdentifier, IReadOnlyList<CatalogColumnInfo>?>();
        foreach (var table in columns.SelectMany(static c => c.Lineage).Select(static l => l.Table).Distinct())
        {
            infos[table] = await catalog.GetColumnsAsync(table, ct).ConfigureAwait(false);
        }

        return ProductColumnClassifier.Escalate(
            columns,
            lineage => !infos.TryGetValue(lineage.Table, out var list) || list is null ||
                       list.FirstOrDefault(i => string.Equals(i.Name, lineage.Column, StringComparison.OrdinalIgnoreCase)) is not { IsPii: false });
    }
}
