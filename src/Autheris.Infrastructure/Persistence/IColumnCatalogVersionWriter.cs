using System.Data.Common;
using Autheris.Application.Catalog;
using Autheris.Domain.Common;

namespace Autheris.Infrastructure.Persistence;

/// <summary>Result of a column catalog version bump: the table the column belongs to (when known) and the new catalog version.</summary>
public readonly record struct ColumnCatalogBump(TableIdentifier? Table, CatalogVersion Version);

/// <summary>
/// Catalog side of a column classification write. <see cref="BumpInTxAsync"/> runs on the write's own transaction (a failed bump rolls the
/// write back); <see cref="PublishAsync"/> runs only after the outermost commit and flushes the table mutation to readers and caches.
/// </summary>
public interface IColumnCatalogVersionWriter
{
    Task<ColumnCatalogBump> BumpInTxAsync(DbConnection conn, DbTransaction tx, string tableColumnId, CancellationToken ct);

    Task PublishAsync(ColumnCatalogBump bump, string scope, CancellationToken ct);
}
