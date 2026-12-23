namespace Autheris.Application.OData;

using System.Collections.Generic;
using System.IO;
using System.Linq;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>The column texts of a table as the metadata document may publish them: a text the access decision withholds is not published.</summary>
internal static class ODataColumnTexts
{
    /// <summary>The columns the caller may see (denied columns omitted); the texts of a column whose catalog text is hidden are removed.</summary>
    internal static List<TableColumn> Visible(TableMetadata table, TableAccessDecision decision) => table.Columns
        .Where(c => decision.GetEffectiveColumnAccess(c.ColumnName, table) != ColumnAccessLevel.Deny)
        .Select(c => DiscoveryAccessMapper.HidesColumnText(table, decision, c.ColumnName, hideMaskedTextForRestrictedScopes: false) ? WithoutTexts(c) : c)
        .ToList();

    /// <summary>Adds the texts to the shape fingerprint, so cached documents are not shared between callers with different text rules.</summary>
    internal static void Write(TextWriter writer, TableColumn column)
    {
        writer.Write(column.Description);
        writer.Write('\0');
        writer.Write(column.LongDescription);
        writer.Write('\0');
    }

    private static TableColumn WithoutTexts(TableColumn c) => new()
    {
        Id = c.Id,
        TableId = c.TableId,
        ColumnName = c.ColumnName,
        DisplayName = c.DisplayName,
        DataType = c.DataType,
        Collation = c.Collation,
        LengthSemantics = c.LengthSemantics,
        WriteProtected = c.WriteProtected,
        DiscoveryHidden = c.DiscoveryHidden,
        Role = c.Role,
        DocumentationSource = c.DocumentationSource,
        Meta = c.Meta
    };
}
