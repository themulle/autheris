namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Domain.Model;

/// <summary>
/// Standalone column catalog version writer implementing <see cref="IColumnCatalogVersionWriter"/> over <see cref="IGovernanceDbSession"/> (#1856).
/// </summary>
public sealed class GovernanceColumnCatalogVersionWriter(IGovernanceDbSession session) : IColumnCatalogVersionWriter
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<ColumnCatalogBump> BumpInTxAsync(DbConnection conn, DbTransaction tx, string tableColumnId, CancellationToken ct = default)
    {
        var (table, version) = await BumpColumnVersionAndEpochInTxAsync(_session, conn, tx, tableColumnId, ct).ConfigureAwait(false);
        return new ColumnCatalogBump(table, version);
    }

    public Task PublishAsync(ColumnCatalogBump bump, string scope, CancellationToken ct = default) =>
        PublishAndFlushTableMutationAsync(_session, bump.Version, bump.Table, ct);

    internal static async Task<(TableIdentifier? Table, CatalogVersion Version)> BumpColumnVersionAndEpochInTxAsync(
        IGovernanceDbSession session,
        DbConnection conn,
        DbTransaction tx,
        string tableColumnId,
        CancellationToken ct)
    {
        var table = await GovernanceClassificationRepository.TryReadTableIdentifierByColumnIdAsync(session, conn, tx, tableColumnId, ct).ConfigureAwait(false);
        var version = await session.BumpCatalogVersionAsync(conn, tx, 0, 1, ct).ConfigureAwait(false);
        if (table.HasValue)
        {
            var changeVersion = version.StructureVersion + version.ContentVersion;
            await session.IncrementTableEpochAsync(conn, tx, table.Value, ct, changeVersion).ConfigureAwait(false);
        }

        return (table, version);
    }

    internal static async Task PublishAndFlushTableMutationAsync(
        IGovernanceDbSession session,
        CatalogVersion version,
        TableIdentifier? table,
        CancellationToken ct)
    {
        await (table.HasValue
            ? session.WriteInvalidator.InvalidateTablesAsync([table.Value], version, session.InvalidateTableMetadata, ct)
            : session.WriteInvalidator.InvalidateWideAsync(version, ct: ct)).ConfigureAwait(false);
        await session.FlushScopePendingAsync(ct).ConfigureAwait(false);
    }
}
