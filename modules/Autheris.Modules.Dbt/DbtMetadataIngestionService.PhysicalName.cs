namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

public sealed partial class DbtMetadataIngestionService
{
    private const int MaxReboundItemsReported = 500;

    internal sealed class RebindContext(
        DbtGovernanceImportCaller caller,
        HashSet<string> activeManifestUniqueIds,
        Dictionary<string, int> previousIdClaimCounts,
        Dictionary<TableIdentifier, int> physicalTableCounts,
        GatewayOptions? gatewayOptions)
    {
        public DbtGovernanceImportCaller Caller { get; } = caller;
        public HashSet<string> ActiveManifestUniqueIds { get; } = activeManifestUniqueIds;
        public Dictionary<string, int> PreviousIdClaimCounts { get; } = previousIdClaimCounts;
        public Dictionary<TableIdentifier, int> PhysicalTableCounts { get; } = physicalTableCounts;
        public GatewayOptions? GatewayOptions { get; } = gatewayOptions;
    }

    private static bool IsAliased(DbtModelDefinition model) =>
        !string.Equals(model.PhysicalName, model.Name, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Issue #666: an entry is updated by the node whose unique id it records; an entry without a recorded id only by a node
    /// without alias or identifier (the identity the sync used before), which then records its id. Anything else is another origin.
    /// </summary>
    private static bool OwnsEntry(Table entry, DbtModelDefinition model) =>
        entry.DbtUniqueId is { } owner
            ? string.Equals(owner, model.UniqueId, StringComparison.Ordinal)
            : !IsAliased(model);

    private static bool TryMatchOrRebindEntryOwnership(
        TableMetadata existingMeta,
        DbtModelDefinition model,
        TableIdentifier tableId,
        RebindContext context,
        out string? rebindMode)
    {
        rebindMode = null;

        if (OwnsEntry(existingMeta.Table, model))
        {
            return true;
        }

        if (existingMeta.Table.DbtUniqueId is not { } existingUniqueId)
        {
            return false;
        }

        // Enforce tenant and physical connection boundaries before considering any rebind.
        if (!context.Caller.IsClusterAdmin &&
            !string.IsNullOrWhiteSpace(existingMeta.OwnerTenantId) &&
            !string.Equals(existingMeta.OwnerTenantId, context.Caller.Tenant.Value, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.Equals(existingMeta.Identifier.Domain, tableId.Domain, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(existingMeta.Identifier.Schema, tableId.Schema, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(existingMeta.Identifier.TableName, tableId.TableName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(existingMeta.Table.SourceName) &&
            context.GatewayOptions is { } gatewayOptions &&
            DbtCatalogTableFactory.TryResolveConnection(model.Database, gatewayOptions, out var resolvedConnection, out _) &&
            !string.Equals(existingMeta.Table.SourceName, resolvedConnection, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Neither explicit rebind nor orphaned takeover may hijack a dbt_unique_id that is still active in this manifest.
        if (context.ActiveManifestUniqueIds.Contains(existingUniqueId))
        {
            return false;
        }

        // Intended: an explicit previous_unique_ids match is a deliberate rename declared in Git, so it is allowed for the sync caller. It must be unambiguous (one claim, one physical table).
        // Proposal 1: Explicit rebind via previous_unique_ids (exact ordinal match).
        if (model.PreviousUniqueIds.Contains(existingUniqueId, StringComparer.Ordinal))
        {
            if (context.PreviousIdClaimCounts.GetValueOrDefault(existingUniqueId) != 1 ||
                context.PhysicalTableCounts.GetValueOrDefault(tableId) != 1)
            {
                return false;
            }

            rebindMode = DbtSyncRebindModes.Explicit;
            return true;
        }

        // Intended: taking over an entry nobody declares is a privileged operation, so it is limited to a canonical cluster administrator who asked for it.
        // Proposal 2: Orphaned entry takeover (canonical ClusterAdmin only, single manifest node per physical table).
        if (context.Caller.IsClusterAdmin &&
            context.Caller.RebindOrphaned &&
            context.PhysicalTableCounts.GetValueOrDefault(tableId) == 1)
        {
            rebindMode = DbtSyncRebindModes.Orphaned;
            return true;
        }

        return false;
    }

    private void RecordRebound(
        CatalogCreationRun run,
        TableMetadata existingMeta,
        TableIdentifier tableId,
        DbtModelDefinition model,
        string rebindMode,
        DbtGovernanceImportCaller caller)
    {
        var previousId = existingMeta.Table.DbtUniqueId ?? string.Empty;
        var tableDisplay = DbtIdentifierSanitizer.ForLog(tableId.ToString());
        var safePrevious = SanitizeUniqueIdForReport(previousId);
        var safeNew = SanitizeUniqueIdForReport(model.UniqueId);
        var kind = string.Equals(model.Materialization, "source", StringComparison.OrdinalIgnoreCase) ? "source" : "model";

        var item = new DbtSyncReboundItem(tableId.ToString(), safePrevious, safeNew, rebindMode);
        run.ReboundTotal++;
        if (run.Rebound.Count < MaxReboundItemsReported)
        {
            run.Rebound.Add(item);
        }

        var auditTenant = !string.IsNullOrWhiteSpace(existingMeta.OwnerTenantId) &&
                          TenantId.TryParse(existingMeta.OwnerTenantId, out var parsedOwner)
            ? parsedOwner
            : caller.Tenant;
        run.ReboundForAudit.Add((item, auditTenant));

        _logger.LogInformation(
            "dbt sync rebound {Kind} '{Table}' dbt_unique_id from '{PreviousUniqueId}' to '{NewUniqueId}' ({Mode}).",
            kind,
            tableDisplay,
            DbtIdentifierSanitizer.ForLog(previousId),
            DbtIdentifierSanitizer.ForLog(model.UniqueId),
            rebindMode);
    }

    private static string SanitizeUniqueIdForReport(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var length = Math.Min(value.Length, DbtIdentifierSanitizer.MaxIdentifierLength);
        return string.Create(length, value, static (span, source) =>
        {
            for (var i = 0; i < span.Length; i++)
            {
                var c = source[i];
                span[i] = char.IsControl(c) || c == (char)0x2028 || c == (char)0x2029 ? '_' : c;
            }
        });
    }

    private async Task RecordRebindOrphanedRequestedAuditAsync(DbtGovernanceImportCaller caller, CancellationToken ct)
    {
        var actor = string.IsNullOrWhiteSpace(caller.Actor.Sid.Value) ? new Sid(DbtIngestionActor) : caller.Actor.Sid;
        var tenant = caller.Tenant.Value is null ? TenantId.Platform : caller.Tenant;
        var entry = new AuditLogEntry
        {
            TenantId = tenant,
            OccurredAt = _timeProvider.GetUtcNow(),
            ActorSid = actor,
            EventType = AuditEventTypes.AuditConfigChanged,
            TargetTable = "dbt/sync",
            Decision = AuditDecisions.Allow,
            DetailsJson = JsonSerializer.Serialize(new
            {
                action = "dbt_rebind_orphaned_requested",
                rebindOrphaned = true,
                isClusterAdmin = caller.IsClusterAdmin
            })
        };

        await WriteRequiredSyncAuditEntryAsync(entry, ct).ConfigureAwait(false);
    }

    private async Task RecordReboundAuditEventsAsync(
        IReadOnlyList<(DbtSyncReboundItem Item, TenantId AuditTenant)> reboundItems,
        DbtGovernanceImportCaller caller,
        CancellationToken ct)
    {
        var actor = string.IsNullOrWhiteSpace(caller.Actor.Sid.Value) ? new Sid(DbtIngestionActor) : caller.Actor.Sid;
        var now = _timeProvider.GetUtcNow();
        foreach (var (item, auditTenant) in reboundItems)
        {
            var tenant = auditTenant.Value is null ? TenantId.Platform : auditTenant;
            var entry = new AuditLogEntry
            {
                TenantId = tenant,
                OccurredAt = now,
                ActorSid = actor,
                EventType = AuditEventTypes.DbtUniqueIdRebound,
                TargetTable = DbtIdentifierSanitizer.ForLog(item.Table),
                Decision = AuditDecisions.Allow,
                DetailsJson = JsonSerializer.Serialize(new
                {
                    table = DbtIdentifierSanitizer.ForLog(item.Table),
                    previousUniqueId = DbtIdentifierSanitizer.ForLog(item.PreviousUniqueId),
                    newUniqueId = DbtIdentifierSanitizer.ForLog(item.NewUniqueId),
                    mode = item.Mode,
                    rebindOrphaned = caller.RebindOrphaned
                })
            };

            await WriteRequiredSyncAuditEntryAsync(entry, ct).ConfigureAwait(false);
        }
    }

    private async Task WriteRequiredSyncAuditEntryAsync(AuditLogEntry entry, CancellationToken ct)
    {
        if (_auditWriter != null)
        {
            await _auditWriter.RecordRequiredAsync(entry, ct).ConfigureAwait(false);
        }
        else if (_auditLog != null)
        {
            await _auditLog.RecordAuditEventAsync(entry, ct).ConfigureAwait(false);
        }
        else
        {
            throw new InvalidOperationException("Audit writer is required to record dbt unique ID rebind and orphan deactivation events (fail-closed).");
        }
    }

    private void RejectCollision(CatalogCreationRun run, DbtModelDefinition model, List<string> warnings)
    {
        var id = DbtIdentifierSanitizer.ForLog(model.UniqueId);
        var kind = string.Equals(model.Materialization, "source", StringComparison.OrdinalIgnoreCase) ? "source" : "model";
        run.RejectedIds.Add(model.UniqueId);
        run.SkippedTotal++;
        if (run.Skipped.Count < MaxSkippedItemsReported)
        {
            run.Skipped.Add(new DbtSyncSkippedItem(id, kind, DbtSyncSkipReasons.PhysicalNameCollision));
        }

        warnings.Add($"{DbtSyncSkipReasons.PhysicalNameCollision}: dbt {kind} '{id}' was not imported, its physical table name is already taken.");
        _logger.LogWarning("dbt sync skipped {Kind} '{Name}': {Reason}", kind, id, DbtSyncSkipReasons.PhysicalNameCollision);
    }

    /// <summary>Issue #666: an entry registered under the logical name stays as it is; the sync now registers the physical name.</summary>
    private async Task WarnIfPhysicalNameChangedAsync(DbtModelDefinition model, List<string> warnings, CancellationToken ct)
    {
        if (!IsAliased(model) || !TableIdentifier.TryCreate(model.Database, model.Schema, model.Name, out var logical))
        {
            return;
        }

        TableMetadata? old;
        try
        {
            old = await _metadataRepository.GetTableMetadataAsync(logical, ct).ConfigureAwait(false);
        }
        catch (TableMetadataUnavailableException)
        {
            return;
        }

        if (old != null && (old.Table.DbtUniqueId is null || string.Equals(old.Table.DbtUniqueId, model.UniqueId, StringComparison.Ordinal)))
        {
            warnings.Add($"PHYSICAL_NAME_CHANGED: dbt node '{DbtIdentifierSanitizer.ForLog(model.Name)}' now registers '{DbtIdentifierSanitizer.ForLog(model.PhysicalName)}'; the entry for the logical name is left unchanged.");
        }
    }

    private static bool IsRoutine(string tableName, JsonElement item)
    {
        if (tableName.StartsWith("sp_", StringComparison.OrdinalIgnoreCase) ||
            tableName.StartsWith("fn_", StringComparison.OrdinalIgnoreCase) ||
            tableName.StartsWith("usp_", StringComparison.OrdinalIgnoreCase) ||
            tableName.StartsWith("ufn_", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (item.TryGetProperty("type", out var typeProp) &&
            typeProp.GetString() is string typeStr &&
            (string.Equals(typeStr, "routine", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(typeStr, "procedure", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(typeStr, "function", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (item.TryGetProperty("materialization", out var matProp) &&
            matProp.GetString() is string matStr &&
            (string.Equals(matStr, "routine", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(matStr, "procedure", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(matStr, "function", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    private static TableIdentifier ParseTableIdentifier(string raw, string? explicitSchema = null, string? explicitDatabase = null)
    {
        var parts = raw.Split('.');
        if (parts.Length == 1)
        {
            var db = !string.IsNullOrWhiteSpace(explicitDatabase) ? explicitDatabase : "default";
            var sc = !string.IsNullOrWhiteSpace(explicitSchema) ? explicitSchema : "public";
            return new TableIdentifier(db, sc, parts[0]);
        }
        if (parts.Length == 2)
        {
            var db = !string.IsNullOrWhiteSpace(explicitDatabase) ? explicitDatabase : "default";
            return new TableIdentifier(db, parts[0], parts[1]);
        }
        return new TableIdentifier(parts[0], parts[1], parts[2]);
    }
}
