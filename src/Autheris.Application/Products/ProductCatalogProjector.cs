namespace Autheris.Application.Products;

using System;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>Projects a product onto the catalog object the decision point decides: <c>products.t_&lt;tenanthash&gt;.&lt;schema&gt;__&lt;name&gt;</c>.</summary>
public static class ProductCatalogProjector
{
    /// <summary>
    /// The catalog object of an exposable product. Columns that can carry PII are marked sensitive; the object is inactive (so every
    /// decision denies) unless <see cref="ProductFreshness.IsExposable"/> holds.
    /// </summary>
    public static TableMetadata Project(DataProduct product, DateTimeOffset? loadedAt, DateTimeOffset now) =>
        Project(product, loadedAt, now, procedure: null);

    /// <summary>
    /// The catalog object of an exposable product. Procedure products are projected with <see cref="DiscoveryObjectKind.Procedure"/>,
    /// samples disabled, and declared output columns when available from <paramref name="procedure"/>.
    /// </summary>
    public static TableMetadata Project(DataProduct product, DateTimeOffset? loadedAt, DateTimeOffset now, ProcedureDefinition? procedure)
    {
        ArgumentNullException.ThrowIfNull(product);
        var identifier = ProductSource.ObjectOf(product.Tenant, product.Schema, product.Name);
        var isProcedure = product.Kind == DataProductKind.Procedure;
        var isSemanticModel = product.Kind == DataProductKind.SemanticModel;
        var table = new Table
        {
            Id = product.Id,
            SourceName = ProductSource.Name,
            SchemaName = identifier.Schema,
            TableName = identifier.TableName,
            DisplayName = product.Name,
            Description = product.Description ?? (isProcedure ? procedure?.Description ?? procedure?.Summary : null),
            SourceMeta = product.SourceMeta,
            IsActive = ProductFreshness.IsExposable(product, loadedAt, now),
            SamplesDisabled = isProcedure || isSemanticModel,
            ObjectKind = product.Kind switch
            {
                DataProductKind.Procedure => DiscoveryObjectKind.Procedure,
                DataProductKind.SemanticModel => DiscoveryObjectKind.SemanticModel,
                _ => DiscoveryObjectKind.Table
            }
        };
        var columns = product.Columns.Count > 0
            ? product.Columns.Select(c => (Column: new TableColumn
            {
                TableId = product.Id,
                ColumnName = c.Name,
                DataType = c.DataType,
                Description = isProcedure && procedure?.DeclaredOutputDescriptions is { Count: > 0 }
                    && procedure.DeclaredOutputDescriptions.TryGetValue(c.Name, out var colDesc)
                    && !string.IsNullOrWhiteSpace(colDesc)
                    ? colDesc.Trim()
                    : null
            }, c.Class)).ToList()
            : isProcedure && procedure is { DeclaredOutputs.Count: > 0 }
                ? ProjectProcedureOutputs(product.Id, procedure)
                : [];
        return new TableMetadata
        {
            Table = table,
            Identifier = identifier,
            OwnerTenantId = product.Tenant.Value,
            Columns = columns.Select(static x => x.Column).ToList(),
            ColumnClassifications = ClassificationMetadata.AssignPii(
                columns.Where(static x => x.Class != ProductColumnClass.NonPii).Select(static x => x.Column), Autheris.Domain.Model.ClassificationSource.Product)
        };
    }

    private static System.Collections.Generic.List<(TableColumn Column, ProductColumnClass Class)> ProjectProcedureOutputs(
        Guid productId,
        ProcedureDefinition procedure)
    {
        var clearEligible = new System.Collections.Generic.HashSet<string>(procedure.ClearedResultColumns, StringComparer.OrdinalIgnoreCase);
        var list = new System.Collections.Generic.List<(TableColumn Column, ProductColumnClass Class)>(procedure.DeclaredOutputs.Count);
        foreach (var outputName in procedure.DeclaredOutputs)
        {
            var dataType = procedure.DeclaredOutputTypes.TryGetValue(outputName, out var declaredType) && !string.IsNullOrWhiteSpace(declaredType)
                ? declaredType
                : "unknown";
            var description = procedure.DeclaredOutputDescriptions is not null
                && procedure.DeclaredOutputDescriptions.TryGetValue(outputName, out var declaredDescription)
                && !string.IsNullOrWhiteSpace(declaredDescription)
                ? declaredDescription.Trim()
                : null;
            var colClass = clearEligible.Contains(outputName)
                ? ProductColumnClass.PiiClearEligible
                : ProductColumnClass.PiiMasked;
            list.Add((new TableColumn
            {
                TableId = productId,
                ColumnName = outputName,
                DataType = dataType,
                Description = description
            }, colClass));
        }

        return list;
    }
}
