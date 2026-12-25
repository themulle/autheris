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
/// (or unresolvable) base column becomes <c>PiiMasked</c>, and a column whose source got another mask carries it; see
/// <see cref="ProductColumnClassifier.Escalate"/> and <see cref="ProductColumnClassifier.WithSourceProtection"/>.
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

        CatalogColumnInfo? InfoOf(ColumnLineage lineage) =>
            infos.GetValueOrDefault(lineage.Table)?.FirstOrDefault(i => string.Equals(i.Name, lineage.Column, StringComparison.OrdinalIgnoreCase));
        return ProductColumnClassifier.WithSourceProtection(ProductColumnClassifier.Escalate(columns, lineage => InfoOf(lineage) is not { IsPii: false }), InfoOf);
    }
}
