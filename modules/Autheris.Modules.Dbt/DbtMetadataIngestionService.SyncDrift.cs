namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Issue #1707: drift between the catalog and the manifest. A display name dbt assigned follows the renamed node, and active entries of
/// a package in the artifact whose node left it are reported. Issues #1717 and #1718: on request the display name of every synced entry
/// follows the node, and the reported orphaned entries are deactivated.
/// </summary>
public sealed partial class DbtMetadataIngestionService
{
    private const int MaxRenamedItemsReported = 500;
    private const int MaxOrphanedItemsReported = 500;
    private const int MaxDeactivatedItemsReported = 500;

    /// <summary>
    /// The display name an updated entry gets. A name dbt assigned (the node name encoded in the recorded unique id or in one of the
    /// node's previous unique ids, or the table name of an entry without recorded id) follows the node; any other name was set by
    /// hand and stays. An empty name is filled only for an aliased node, as before.
    /// </summary>
    private static string ResolveSyncedDisplayName(Table stored, DbtModelDefinition model)
    {
        var current = stored.DisplayName;
        if (string.IsNullOrWhiteSpace(current))
        {
            return IsAliased(model) ? model.Name : current;
        }

        if (string.Equals(current, model.Name, StringComparison.Ordinal))
        {
            return current;
        }

        return IsDbtAssignedDisplayName(current, stored, model) ? model.Name : current;
    }

    private static bool IsDbtAssignedDisplayName(string current, Table stored, DbtModelDefinition model)
    {
        if (stored.DbtUniqueId is { } recorded)
        {
            if (NodeNameMatches(recorded, current))
            {
                return true;
            }
        }
        else if (string.Equals(stored.TableName, current, StringComparison.Ordinal))
        {
            return true;
        }

        foreach (var previous in model.PreviousUniqueIds)
        {
            if (NodeNameMatches(previous, current))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// True when <paramref name="name"/> is the node name inside a dbt unique id: the fourth segment of <c>source.pkg.source.name</c>,
    /// the third of <c>model|seed|snapshot.pkg.name[.vN]</c>. An id of any other shape matches nothing (the name is then kept).
    /// </summary>
    private static bool NodeNameMatches(string uniqueId, string name)
    {
        var parts = uniqueId.Split('.');
        if (parts.Length < 3)
        {
            return false;
        }

        var isSource = string.Equals(parts[0], "source", StringComparison.Ordinal);
        if (isSource ? parts.Length != 4 : parts.Length > 4)
        {
            return false;
        }

        return string.Equals(parts[isSource ? 3 : 2], name, StringComparison.Ordinal);
    }

    /// <summary>The package segment of a dbt unique id (<c>type.package.…</c>), or null for an id of another shape.</summary>
    private static string? PackageOf(string uniqueId)
    {
        var first = uniqueId.IndexOf('.', StringComparison.Ordinal);
        if (first <= 0)
        {
            return null;
        }

        var second = uniqueId.IndexOf('.', first + 1);
        return second > first + 1 ? uniqueId[(first + 1)..second] : null;
    }

    private static void RecordRenamed(CatalogCreationRun run, TableIdentifier tableId, string previous, string next)
    {
        run.RenamedTotal++;
        if (run.Renamed.Count < MaxRenamedItemsReported)
        {
            run.Renamed.Add(new DbtSyncRenamedItem(
                DbtIdentifierSanitizer.ForLog(tableId.ToString()),
                DbtIdentifierSanitizer.ForLog(previous),
                DbtIdentifierSanitizer.ForLog(next)));
        }
    }

    /// <summary>
    /// Reports active entries the caller may see whose recorded unique id belongs to a package of the artifact but is no node of it, and
    /// entries without recorded id whose documentation source names such a package. An entry whose identity is a node of the artifact
    /// is never orphaned. The scan is read only; only <see cref="DbtGovernanceImportCaller.DeactivateOrphaned"/> deactivates the
    /// reported entries (a dry run reports them without writing).
    /// </summary>
    private async Task ReportOrphanedEntriesAsync(
        CatalogCreationRun run,
        DbtGovernanceImportCaller caller,
        IReadOnlySet<string> manifestPackages,
        IReadOnlySet<string> activeManifestUniqueIds,
        IReadOnlySet<TableIdentifier> manifestIdentities,
        bool dryRun,
        List<string> warnings,
        CancellationToken ct)
    {
        if (manifestPackages.Count == 0)
        {
            return;
        }

        IReadOnlyList<TableMetadata> orphaned;
        try
        {
            orphaned = await CatalogTablePageReader.ReadAllAsync(
                _metadataRepository,
                new CatalogTableQuery(IncludeInactive: false, Limit: CatalogTableQuery.MaxLimit),
                entry => IsOrphanedEntry(entry, caller, manifestPackages, activeManifestUniqueIds, manifestIdentities),
                ct: ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("dbt sync could not determine orphaned catalog entries ({Error}).", ex.GetType().Name);
            warnings.Add("Orphaned catalog entries could not be determined for this sync.");
            return;
        }

        foreach (var entry in orphaned)
        {
            run.OrphanedTotal++;
            if (run.Orphaned.Count < MaxOrphanedItemsReported)
            {
                run.Orphaned.Add(new DbtSyncOrphanedItem(
                    DbtIdentifierSanitizer.ForLog(entry.Identifier.ToString()),
                    entry.Table.DbtUniqueId is { } id ? SanitizeUniqueIdForReport(id) : null));
            }
        }

        if (run.OrphanedTotal == 0)
        {
            return;
        }

        if (!caller.DeactivateOrphaned)
        {
            _logger.LogInformation("dbt sync found {Count} active catalog entries whose dbt node left the manifest; they are left unchanged.", run.OrphanedTotal);
            return;
        }

        await DeactivateOrphanedEntriesAsync(
            run, caller, orphaned, manifestPackages, activeManifestUniqueIds, manifestIdentities, dryRun, warnings, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Deactivates the reported orphaned entries. Each entry is reloaded and checked again (still active, still orphaned, in the caller's
    /// tenant scope) before anything is written; only <c>IsActive</c> changes, so grants, consents, tags and classifications stay and a
    /// later reactivation restores them. One fail-closed audit record per entry is written before the catalog write (a failed audit
    /// write aborts the deactivation). The catalog upsert bumps the catalog version and the table epochs, which invalidates caches.
    /// Dry run reloads and reports the same entries without writing or auditing.
    /// </summary>
    private async Task DeactivateOrphanedEntriesAsync(
        CatalogCreationRun run,
        DbtGovernanceImportCaller caller,
        IReadOnlyList<TableMetadata> orphaned,
        IReadOnlySet<string> manifestPackages,
        IReadOnlySet<string> activeManifestUniqueIds,
        IReadOnlySet<TableIdentifier> manifestIdentities,
        bool dryRun,
        List<string> warnings,
        CancellationToken ct)
    {
        var toDeactivate = new List<TableMetadata>(orphaned.Count);
        foreach (var candidate in orphaned)
        {
            ct.ThrowIfCancellationRequested();
            TableMetadata? current;
            try
            {
                current = await _metadataRepository.GetTableMetadataAsync(candidate.Identifier, ct).ConfigureAwait(false);
            }
            catch (TableMetadataUnavailableException)
            {
                current = null;
            }

            // Fail closed: deactivate only what is still the reported entry (same id, still orphaned and in scope); skip anything else.
            if (current is null ||
                current.Table.Id != candidate.Table.Id ||
                !string.Equals(current.Table.DbtUniqueId, candidate.Table.DbtUniqueId, StringComparison.Ordinal) ||
                !IsOrphanedEntry(current, caller, manifestPackages, activeManifestUniqueIds, manifestIdentities))
            {
                warnings.Add($"Table '{DbtIdentifierSanitizer.ForLog(candidate.Identifier.ToString())}': orphaned entry was not deactivated, it changed or could not be reloaded during the sync.");
                continue;
            }

            toDeactivate.Add(current with { Table = current.Table with { IsActive = false } });
            run.DeactivatedTotal++;
            if (run.Deactivated.Count < MaxDeactivatedItemsReported)
            {
                run.Deactivated.Add(new DbtSyncOrphanedItem(
                    DbtIdentifierSanitizer.ForLog(current.Identifier.ToString()),
                    current.Table.DbtUniqueId is { } id ? SanitizeUniqueIdForReport(id) : null));
            }
        }

        if (dryRun || toDeactivate.Count == 0)
        {
            return;
        }

        await RecordOrphanDeactivatedAuditEventsAsync(toDeactivate, caller, ct).ConfigureAwait(false);
        await _metadataRepository.UpsertBatchWithFallbackAsync(toDeactivate, ct).ConfigureAwait(false);
        _logger.LogInformation("dbt sync deactivated {Count} catalog entries whose dbt node left the manifest (deactivateOrphaned).", toDeactivate.Count);
    }

    private async Task RecordOrphanDeactivatedAuditEventsAsync(
        IReadOnlyList<TableMetadata> entries,
        DbtGovernanceImportCaller caller,
        CancellationToken ct)
    {
        var actor = string.IsNullOrWhiteSpace(caller.Actor.Sid.Value) ? new Sid(DbtIngestionActor) : caller.Actor.Sid;
        var now = _timeProvider.GetUtcNow();
        foreach (var entry in entries)
        {
            var tenant = !string.IsNullOrWhiteSpace(entry.OwnerTenantId) && TenantId.TryParse(entry.OwnerTenantId, out var owner)
                ? owner
                : caller.Tenant;
            var table = DbtIdentifierSanitizer.ForLog(entry.Identifier.ToString());
            var audit = new AuditLogEntry
            {
                TenantId = tenant.Value is null ? TenantId.Platform : tenant,
                OccurredAt = now,
                ActorSid = actor,
                EventType = AuditEventTypes.DbtOrphanDeactivated,
                TargetTable = table,
                Decision = AuditDecisions.Allow,
                DetailsJson = JsonSerializer.Serialize(new
                {
                    table,
                    dbtUniqueId = entry.Table.DbtUniqueId is { } id ? SanitizeUniqueIdForReport(id) : null,
                    deactivateOrphaned = true
                })
            };

            await WriteRequiredSyncAuditEntryAsync(audit, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// True when a caller may change the entry: a ClusterAdmin always, any other caller only for an entry without owner tenant or one
    /// owned by its own tenant (the sync already limits the domain).
    /// </summary>
    private static bool IsInCallerOwnerScope(TableMetadata entry, DbtGovernanceImportCaller caller) =>
        caller.IsClusterAdmin ||
        string.IsNullOrWhiteSpace(entry.OwnerTenantId) ||
        string.Equals(entry.OwnerTenantId, caller.Tenant.Value, StringComparison.OrdinalIgnoreCase);

    private static bool IsOrphanedEntry(
        TableMetadata entry,
        DbtGovernanceImportCaller caller,
        IReadOnlySet<string> manifestPackages,
        IReadOnlySet<string> activeManifestUniqueIds,
        IReadOnlySet<TableIdentifier> manifestIdentities)
    {
        if (!entry.Table.IsActive || !IsTenantAllowed(entry.Identifier, caller))
        {
            return false;
        }

        // Fail closed: a tenant-scoped caller never learns about an entry another tenant owns.
        if (!IsInCallerOwnerScope(entry, caller))
        {
            return false;
        }

        if (manifestIdentities.Contains(entry.Identifier))
        {
            return false;
        }

        if (entry.Table.DbtUniqueId is { } recorded)
        {
            return !activeManifestUniqueIds.Contains(recorded) &&
                   PackageOf(recorded) is { } package &&
                   manifestPackages.Contains(package);
        }

        return entry.Table.DocumentationSource is { } docSource && manifestPackages.Contains(docSource);
    }
}
