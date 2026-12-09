namespace Autheris.Infrastructure.Persistence;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public partial class GovernanceRepository
{
    public async Task<DatasetSettingsSnapshot?> GetDatasetSettingsAsync(TableIdentifier table, bool includeInactive, CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        var id = await DatasetSettingsStore.FindIdAsync(conn, null, KeyDialect, table, locked: false, ct).ConfigureAwait(false);
        if (id is null)
        {
            return null;
        }

        var row = await DatasetSettingsStore.ReadRowAsync(conn, null, KeyDialect, id.Value, ct).ConfigureAwait(false);
        if (row is null || (!row.Table.IsActive && !includeInactive))
        {
            return null;
        }

        return await DatasetSettingsStore.ReadSnapshotAsync(conn, null, KeyDialect, row, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// One transaction on one connection: row lock, entity tag compare, all writes, one catalog version bump and one table epoch bump, commit. A dry
    /// run runs the same statements and rolls back. The notifications run after the commit; their failure never undoes or hides the commit.
    /// </summary>
    public async Task<DatasetSettingsChange?> ApplyDatasetSettingsAsync(DatasetSettingsWrite write, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(write);
        if (string.IsNullOrWhiteSpace(write.Actor.Value))
        {
            throw new ArgumentException("An actor is required.", nameof(write));
        }

        DatasetSettingsChange change;
        CatalogVersion? newVersion = null;
        await using (var conn = await OpenConnectionAsync(ct).ConfigureAwait(false))
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            var committed = false;
            try
            {
                var id = await DatasetSettingsStore.FindIdAsync(conn, tx, KeyDialect, write.Table, locked: true, ct).ConfigureAwait(false);
                var row = id is null ? null : await DatasetSettingsStore.ReadRowAsync(conn, tx, KeyDialect, id.Value, ct).ConfigureAwait(false);
                if (row is null || (!row.Table.IsActive && !write.IncludeInactive))
                {
                    await tx.RollbackAsync(ct).ConfigureAwait(false);
                    return null;
                }

                var before = await DatasetSettingsStore.ReadSnapshotAsync(conn, tx, KeyDialect, row, ct).ConfigureAwait(false);
                var beforeETag = DatasetSettingsETag.Compute(before);

                var refused = Refusal(write, before, beforeETag);
                if (refused is null && (write.RequiredFilters is not null || write.HiddenColumns is not null))
                {
                    var requested = (write.RequiredFilters?.Columns ?? []).Concat((write.RequiredFilters?.Groups ?? []).SelectMany(g => g)).Concat(write.HiddenColumns ?? []);
                    if (!await DatasetSettingsStore.ColumnsExistAsync(conn, tx, KeyDialect, row.Id, requested, ct).ConfigureAwait(false))
                    {
                        refused = DatasetSettingsWriteStatus.InvalidColumns;
                    }
                }

                if (refused is { } status)
                {
                    await tx.RollbackAsync(ct).ConfigureAwait(false);
                    return new DatasetSettingsChange(write.Table, before, before, beforeETag, beforeETag, status);
                }

                await DatasetSettingsStore.WriteAsync(conn, tx, KeyDialect, row, write, before, ct).ConfigureAwait(false);

                var afterRow = await DatasetSettingsStore.ReadRowAsync(conn, tx, KeyDialect, row.Id, ct).ConfigureAwait(false) ?? row;
                var after = await DatasetSettingsStore.ReadSnapshotAsync(conn, tx, KeyDialect, afterRow, ct).ConfigureAwait(false);
                change = new DatasetSettingsChange(write.Table, before, after, beforeETag, DatasetSettingsETag.Compute(after));

                if (write.DryRun)
                {
                    await tx.RollbackAsync(ct).ConfigureAwait(false);
                    return change;
                }

                if (change.Changed)
                {
                    newVersion = await BumpCatalogVersionInternalAsync(conn, tx, change.Structural ? 1 : 0, change.CatalogChanged ? 1 : 0, ct).ConfigureAwait(false);
                    await IncrementTableEpochInternalAsync(conn, tx, write.Table, ct, newVersion.Value.StructureVersion + newVersion.Value.ContentVersion).ConfigureAwait(false);
                }

                await tx.CommitAsync(ct).ConfigureAwait(false);
                committed = true;
            }
            catch when (!committed)
            {
                await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                throw;
            }

            if (change.Changed && newVersion.HasValue)
            {
                await AfterCommitAsync(() => PublishCatalogChangedEventAsync(newVersion.Value, ct)).ConfigureAwait(false);
                await AfterCommitAsync(() => FlushScopePendingAsync(ct)).ConfigureAwait(false);
            }
        }

        if (change.Changed)
        {
            await AfterCommitAsync(() => InvalidateTableEpochAsync(write.Table, ct)).ConfigureAwait(false);
        }

        return change;
    }

    private static DatasetSettingsWriteStatus? Refusal(DatasetSettingsWrite write, DatasetSettingsSnapshot before, string beforeETag)
    {
        if (!EntityTagMatch.Matches(write.ExpectedETags, beforeETag))
        {
            return DatasetSettingsWriteStatus.PreconditionFailed;
        }

        if (!write.AllowUnhide && DatasetDiscoveryLoosening.Of(before.Catalog, write.DiscoveryHidden, write.SamplesDisabled, write.HiddenColumns).Length > 0)
        {
            return DatasetSettingsWriteStatus.UnhideRefused;
        }

        return null;
    }

    /// <summary>The change is committed: a failing notification is logged (type only, no values) and never reported as a failed write.</summary>
    private async Task AfterCommitAsync(Func<Task> notify)
    {
        try
        {
            await notify().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogCatalogNotice($"A notification after a committed dataset settings change failed ({ex.GetType().Name}); the change stands.");
        }
    }
}
