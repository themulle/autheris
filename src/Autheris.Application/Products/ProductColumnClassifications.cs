namespace Autheris.Application.Products;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Writes the PII classification of the columns of a product catalog object through the column classification service: every PII column
/// carries the PII code (source OWNER), every other column loses only the PII row the product sync itself wrote. A row of another manual
/// source (an administrator's) is never relabeled or removed.
/// </summary>
internal static class ProductColumnClassifications
{
    public static async Task SyncAsync(IColumnClassificationService columns, DataProduct product, TableMetadata stored, CancellationToken ct)
    {
        var byName = stored.Columns.ToDictionary(c => c.ColumnName, StringComparer.OrdinalIgnoreCase);
        var caller = ColumnClassificationCaller.Product(product.Tenant, product.OwnerGroupSid ?? product.CreatedBy);
        foreach (var column in product.Columns)
        {
            if (!byName.TryGetValue(column.Name, out var row))
            {
                throw new InvalidOperationException("The stored catalog object lacks a product column.");
            }

            var edit = column.Class == ProductColumnClass.NonPii
                ? new ColumnClassificationEdit(null, null, [ClassificationScopes.PiiCode], null)
                : new ColumnClassificationEdit(null, [ProductColumnAccess.ToMaskCategory(column.Class) ?? ClassificationScopes.PiiCode], null, null);
            var result = await columns.ApplyAsync(caller, ColumnRef.ById(row.Id.ToString()), edit, dryRun: false, ct).ConfigureAwait(false);
            if (result.Status != DomainServiceStatus.Ok)
            {
                throw new InvalidOperationException("The column classification of a product column could not be written.");
            }
        }
    }
}
