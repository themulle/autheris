namespace Autheris.Infrastructure.Persistence;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common;
using Autheris.Application.Governance.Classification;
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

        return await DatasetSettingsStore.ReadSnapshotAsync(conn, null, KeyDialect, row, null, ct).ConfigureAwait(false);
    }

    public async Task<ObjectProtection?> GetTableProtectionAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        var id = await DatasetSettingsStore.FindIdAsync(conn, null, KeyDialect, table, locked: false, ct).ConfigureAwait(false);
        return id is null ? null : await GovernanceDomainStore.ReadTableProtectionRowAsync(conn, null, tenant, id.Value, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// One transaction on one connection: row lock, entity tag compare, all writes, one catalog version bump and one table epoch bump, commit. A dry
    /// run runs the same statements and rolls back. The notifications run after the commit; their failure never undoes or hides the commit.
    /// </summary>
    public async Task<DatasetSettingsChange?> ApplyDatasetSettingsAsync(DatasetSettingsWrite write, CancellationToken ct = default) =>
        (await ApplyDatasetSettingsCoreAsync(write, null, ct).ConfigureAwait(false)).Settings;

    /// <summary>The settings write plus a table protection write on the same locked row, in the same transaction (all or nothing).</summary>
    public Task<DatasetSettingsProtectionResult> ApplyDatasetSettingsWithProtectionAsync(
        DatasetSettingsWrite write, DatasetProtectionPart protection, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(protection);
        return ApplyDatasetSettingsCoreAsync(write, protection, ct);
    }

    private GovernanceDomainStore? _protectionStore;

    // The protection statements live in the domain store; it only runs them on the transaction of this write and never opens or commits one.
    private GovernanceDomainStore ProtectionStore => _protectionStore ??= new GovernanceDomainStore(_dialect, writeInvalidator: _writeInvalidator);

    private async Task<DatasetSettingsProtectionResult> ApplyDatasetSettingsCoreAsync(DatasetSettingsWrite write, DatasetProtectionPart? protection, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(write);
        if (string.IsNullOrWhiteSpace(write.Actor.Value))
        {
            throw new ArgumentException("An actor is required.", nameof(write));
        }

        DatasetSettingsChange change;
        var snapshotTenant = write.Tenant ?? protection?.Write.Tenant;
        CatalogVersion? newVersion = null;
        TableProtectionWriteResult? protectionResult = null;
        long? protectionEpoch = null;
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
                    return new DatasetSettingsProtectionResult(null, null);
                }

                if (protection is not null && protection.Write.TableId != row.Id)
                {
                    throw new ArgumentException("The protection write targets another table than the settings write.", nameof(protection));
                }

                var before = await DatasetSettingsStore.ReadSnapshotAsync(conn, tx, KeyDialect, row, snapshotTenant, ct).ConfigureAwait(false);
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
                    return new DatasetSettingsProtectionResult(new DatasetSettingsChange(write.Table, before, before, beforeETag, beforeETag, status), null);
                }

                await DatasetSettingsStore.WriteAsync(conn, tx, KeyDialect, row, write, before, ct).ConfigureAwait(false);

                var afterRow = await DatasetSettingsStore.ReadRowAsync(conn, tx, KeyDialect, row.Id, ct).ConfigureAwait(false) ?? row;
                var after = await DatasetSettingsStore.ReadSnapshotAsync(conn, tx, KeyDialect, afterRow, snapshotTenant, ct).ConfigureAwait(false);
                change = new DatasetSettingsChange(write.Table, before, after, beforeETag, DatasetSettingsETag.Compute(after));

                if (protection is not null)
                {
                    var (result, epoch) = await ProtectionStore.ApplyTableProtectionInOpenTxAsync(
                        conn, tx, protection.Write with { DryRun = write.DryRun }, ct).ConfigureAwait(false);
                    protectionResult = result;
                    protectionEpoch = epoch;
                    if (result.Outcome is not (ColumnWriteOutcome.Applied or ColumnWriteOutcome.NoChange))
                    {
                        // A skipped or unknown table part: nothing of the settings part may stay either.
                        await tx.RollbackAsync(ct).ConfigureAwait(false);
                        return new DatasetSettingsProtectionResult(change, result, ProtectionRejected: true);
                    }

                    if (result.Outcome == ColumnWriteOutcome.Applied && !write.DryRun && protection.Applied is { } onApplied)
                    {
                        // The required audit entry: a failure rolls the settings and the protection part back together.
                        await onApplied(result, ct).ConfigureAwait(false);
                    }

                    // The protection row is part of the entity tag: the returned after tag covers the protection write too.
                    var afterProtection = await DatasetSettingsStore.ReadSnapshotAsync(conn, tx, KeyDialect, afterRow, snapshotTenant, ct).ConfigureAwait(false);
                    change = new DatasetSettingsChange(write.Table, before, afterProtection, beforeETag, DatasetSettingsETag.Compute(afterProtection));
                }

                if (write.DryRun)
                {
                    await tx.RollbackAsync(ct).ConfigureAwait(false);
                    return new DatasetSettingsProtectionResult(change, protectionResult);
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

        if (protection is not null && protectionEpoch is { } epochAfterCommit)
        {
            var protectedWrite = protection.Write;
            await AfterCommitAsync(() => _writeInvalidator.InvalidateWideAsync(
                protectedWrite.Tenant,
                governanceEpoch: epochAfterCommit,
                tableId: protectedWrite.TableId,
                occurredAtUtc: protectedWrite.At.ToUniversalTime(),
                ct: CancellationToken.None)).ConfigureAwait(false);
        }

        return new DatasetSettingsProtectionResult(change, protectionResult);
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
