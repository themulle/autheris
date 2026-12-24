namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// The columns an example query of <c>describe_dataset</c> must not name. The full column list comes from the catalog metadata, never from
/// the GraphQL mapping; when it is not available the result is <c>null</c> and the example is dropped.
/// </summary>
internal static class ExampleHiddenColumns
{
    /// <summary>Hidden-text columns plus every column of the table that discovery withheld from the caller.</summary>
    public static async ValueTask<IReadOnlySet<string>?> ForOwnerAsync(
        ITableMetadataRepository metadata, TableIdentifier id, IReadOnlySet<string> hiddenText, DiscoveryObject obj, CancellationToken ct)
    {
        var all = await FullColumnsAsync(metadata, id, ct).ConfigureAwait(false);
        if (all is null)
        {
            return null;
        }

        var hidden = new HashSet<string>(hiddenText, StringComparer.OrdinalIgnoreCase);
        hidden.UnionWith(all.Where(n => !obj.Columns.Any(c => string.Equals(c.Name, n, StringComparison.OrdinalIgnoreCase))));
        return hidden;
    }

    /// <summary>The columns of a relation target that the caller does not see.</summary>
    public static async ValueTask<IReadOnlySet<string>?> ForTargetAsync(
        ITableMetadataRepository metadata, TableIdentifier target, IReadOnlySet<string> visibleColumns, CancellationToken ct) =>
        (await FullColumnsAsync(metadata, target, ct).ConfigureAwait(false))?.Where(c => !visibleColumns.Contains(c)).ToHashSet(StringComparer.OrdinalIgnoreCase);

    private static async ValueTask<IReadOnlySet<string>?> FullColumnsAsync(ITableMetadataRepository metadata, TableIdentifier id, CancellationToken ct)
    {
        var table = await metadata.GetTableMetadataAsync(id, ct).ConfigureAwait(false);
        return table?.Columns.Select(c => c.ColumnName).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }
}
