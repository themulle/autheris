namespace Autheris.Application.Governance.Services;

using Autheris.Application.Governance.Ownership;
using Autheris.Application.Tenancy;
using Autheris.Domain.Tenancy;
using System.Collections.Concurrent;
using System.Security;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Events;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Events;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Options;

/// <summary>
/// Issue #111 ( A-5, A-8, A-9): the only writer of dataset tags and discovery flags. Authorization comes from the authenticated principal
/// (<see cref="CallerScopeResolver"/> plus the ownership store), never from the request. The mandatory order is: caller class, ownership lookup
/// on the parsed identifier for every non-admin caller (also for unknown datasets, so both take the same path), dataset resolution, manageable check
/// (identical NotFound), body validation, the <c>Full</c> rule, then one strict before-read and the writes. The before-state is read strictly, so a
/// store failure is <see cref="DatasetCatalogOutcome.Unavailable"/> and never a fake Hidden.
/// </summary>
public sealed class DatasetCatalogAdminService : IDatasetCatalogAdminService
{
    internal const int ProbeAuditBudget = 20;
    internal static readonly TimeSpan ProbeWindow = TimeSpan.FromMinutes(5);
    internal const int MaxTrackedPrincipals = 10_000;

    // Used for the ownership lookup when the identifier does not parse or resolve, so every non-admin call costs the same.
    private static readonly TableIdentifier ProbePlaceholder = new("catalog", "probe", "placeholder");

    private readonly ITableMetadataRepository _tables;
    private readonly IContainerOwnership? _owners;
    private readonly IAuditWriter _audit;
    private readonly IOptionsMonitor<GatewayOptions> _options;
    private readonly TimeProvider _time;
    private readonly IEventBus? _eventBus;
    private readonly IGovernanceCapabilities? _capabilities;
    private readonly IGatewayEventBus? _gatewayEvents;
    private readonly Autheris.Application.Governance.Domains.GovernanceDomainService? _protection;
    // Probe throttle state: bounded (hard cap, then one shared overflow bucket), swept at most once per window under the lock.
    private readonly Dictionary<string, ProbeWindowState> _probes = new(StringComparer.Ordinal);
    private readonly object _probeLock = new();
    private ProbeWindowState? _overflow;
    private DateTimeOffset _nextSweep = DateTimeOffset.MinValue;

    internal int TrackedProbePrincipalsForTesting
    {
        get { lock (_probeLock) { return _probes.Count; } }
    }

    public DatasetCatalogAdminService(
        ITableMetadataRepository tables,
        IContainerOwnership? owners,
        IAuditWriter audit,
        IOptionsMonitor<GatewayOptions> options,
        TimeProvider? time = null,
        IEventBus? eventBus = null,
        IGovernanceCapabilities? capabilities = null,
        IGatewayEventBus? gatewayEvents = null,
        Autheris.Application.Governance.Domains.GovernanceDomainService? protection = null)
    {
        _protection = protection;
        _tables = tables ?? throw new ArgumentNullException(nameof(tables));
        _owners = owners;
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _time = time ?? TimeProvider.System;
        _eventBus = eventBus;
        _capabilities = capabilities;
        _gatewayEvents = gatewayEvents;
    }

    private sealed class ProbeWindowState(DateTimeOffset start, Caller owner, bool overflow = false)
    {
        public Caller Owner { get; } = owner;
        public bool Overflow { get; } = overflow;
        public DateTimeOffset Start { get; set; } = start;
        public int Written { get; set; }
        public int Suppressed { get; set; }
    }

    private readonly record struct Caller(Sid Sid, bool IsAdmin, TenantId Tenant, string AuthType);

    public async Task<DatasetCatalogResult> GetAsync(ClaimsPrincipal? caller, string datasetId, CancellationToken ct)
    {
        var gate = await AuthorizeAsync(caller, datasetId, inactiveWanted: true, ct).ConfigureAwait(false);
        if (gate.Failure is { } failure)
        {
            return failure;
        }

        try
        {
            var snapshot = await _tables.GetDatasetSettingsAsync(gate.Table, gate.IncludeInactive, ct).ConfigureAwait(false);
            if (snapshot is not null)
            {
                // The protection row of the caller's tenant is part of the entity tag (never another tenant's).
                snapshot = snapshot with { Protection = await _tables.GetTableProtectionAsync(gate.Caller!.Value.Tenant, gate.Table, ct).ConfigureAwait(false) };
            }

            return snapshot is null
                ? new DatasetCatalogResult(DatasetCatalogOutcome.NotFound)
                : new DatasetCatalogResult(DatasetCatalogOutcome.Unchanged, gate.Table, snapshot.Catalog, Snapshot: snapshot, ETag: DatasetSettingsETag.Compute(snapshot))
                {
                    StructuralVisible = HoldsGovernance(caller, gate.Caller!.Value.Tenant)
                };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.Unavailable);
        }
    }

    public async Task<DatasetCatalogResult> ApplyAsync(ClaimsPrincipal? caller, string datasetId, DatasetCatalogEdit edit, string source, CancellationToken ct, bool dryRun = false)
    {
        ArgumentNullException.ThrowIfNull(edit);

        // The set of present fields is computed once; a JSON null (null member) is "unchanged" and needs no capability, an empty value is present.
        var hasState = edit.State is not null;
        var hasKeys = edit.Keys is not null;
        var hasFilters = edit.RequiredFilters is not null;
        var structural = hasState || hasKeys || hasFilters;
        var hasProtection = edit.Protection is not null;
        var hasCatalog = edit.ReplaceTags is not null || edit.AddTags is not null || edit.RemoveTags is not null || edit.MinGroupSize is not null ||
            edit.NonPersonal.HasValue || edit.DiscoveryHidden.HasValue || edit.HiddenColumns is not null || edit.SamplesDisabled.HasValue;

        var gate = await AuthorizeAsync(caller, datasetId, inactiveWanted: hasState, ct).ConfigureAwait(false);
        if (gate.Failure is { } failure)
        {
            return await NotFoundWithProbeAsync(failure, gate.Caller, dryRun, ct).ConfigureAwait(false);
        }

        var actor = gate.Caller!.Value;
        var table = gate.Table;

        DatasetSettingsSnapshot before;
        try
        {
            var read = await _tables.GetDatasetSettingsAsync(table, gate.IncludeInactive, ct).ConfigureAwait(false);
            if (read is null)
            {
                return await NotFoundWithProbeAsync(new DatasetCatalogResult(DatasetCatalogOutcome.NotFound), actor, dryRun, ct).ConfigureAwait(false);
            }

            before = read;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.Unavailable);
        }

        // Tenant rule of structural changes: a table outside the request tenant answers like an unknown one, also for a mixed body and on a dry run.
        if ((structural || hasProtection) && !MayMutate(caller, before, actor.Tenant))
        {
            return await NotFoundWithProbeAsync(new DatasetCatalogResult(DatasetCatalogOutcome.NotFound), actor, dryRun, ct).ConfigureAwait(false);
        }

        // Every capability is decided before the first store call. Structural fields need governance capacity (never granted without a capability
        // source); tags and privacy flags are governance-owned: an IT administrator without governance capacity or ownership never edits them.
        if (structural && !HoldsGovernance(caller, actor.Tenant))
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.Forbidden, RequiredPolicy: GovernancePolicy);
        }

        if ((hasCatalog || (!structural && !hasProtection)) && await IsItOnlyWriterAsync(caller, actor, table, ct).ConfigureAwait(false))
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.Forbidden);
        }

        // Validation of the whole body, only after the caller is known to manage the dataset and to hold every capability.
        if (edit.Malformed || (!structural && !hasCatalog && !hasProtection))
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidRequest);
        }

        string? requestedState = null;
        if (hasState)
        {
            if (!DatasetLifecycle.TryNormalize(edit.State, out var normalizedState))
            {
                return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidRequest);
            }

            requestedState = normalizedState;
        }

        if (edit.StateReason is not null && (!hasState || !IsValidStateReason(edit.StateReason)))
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidRequest);
        }

        DatasetRequiredFilters? requestedFilters = null;
        if (hasFilters)
        {
            if (!TryNormalizeFilters(edit.RequiredFilters!, out requestedFilters))
            {
                return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidRequest);
            }
        }

        int? requestedMinGroupSize = null;
        bool minGroupSizeSpecified = false;
        if (edit.MinGroupSize is not null)
        {
            if (!CatalogMinGroupSizeRules.TryParseMinGroupSize(edit.MinGroupSize, out requestedMinGroupSize, out _, allowNone: true))
            {
                return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidRequest);
            }
            minGroupSizeSpecified = true;
        }

        var requestedHiddenColumns = edit.HiddenColumns;
        if (requestedHiddenColumns is not null || requestedFilters is not null)
        {
            // An inactive table has no active metadata entry; the store then checks the columns under its lock.
            if (before.Target?.Table.IsActive != false)
            {
                var meta = await _tables.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
                if (meta is null)
                {
                    return new DatasetCatalogResult(DatasetCatalogOutcome.NotFound);
                }

                var knownColumns = meta.Columns.Select(c => c.ColumnName).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var referenced = (requestedHiddenColumns ?? []).Concat(requestedFilters?.Columns ?? []).Concat((requestedFilters?.Groups ?? []).SelectMany(g => g));
                if (referenced.Any(col => !knownColumns.Contains(col)))
                {
                    return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidColumns);
                }
            }
        }

        // Every loosening of a discovery protection (unhide, re-enable samples, remove a hidden column) is administrator-only; a dataset owner
        // may only tighten. The refusal is audited; the store repeats the check against the locked row, so a protection an administrator adds
        // between this read and the write cannot be lifted either. An administrator's loosening is named in the visibility change entry.
        var loosened = LooseningsOf(before.Catalog, edit.DiscoveryHidden, edit.SamplesDisabled, requestedHiddenColumns);
        if (!actor.IsAdmin && loosened.Length > 0)
        {
            if (!dryRun)
            {
                await AuditLooseningDeniedAsync(actor, table, source, loosened, ct).ConfigureAwait(false);
            }

            return new DatasetCatalogResult(DatasetCatalogOutcome.Forbidden);
        }

        var max = _options.CurrentValue.Catalog.MaxTagsPerDataset;
        if (!TryNormalizeList(edit.ReplaceTags, out var replace) || !TryNormalizeList(edit.AddTags, out var add) || !TryNormalizeList(edit.RemoveTags, out var remove))
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidTag);
        }

        if ((replace is not null || add is not null || remove is not null) && ExceedsCap(before.Catalog, replace, add, remove, max))
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.TagLimitExceeded);
        }

        if (edit.IfMatchMalformed)
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.PreconditionFailed);
        }

        // Authorization, validation and the Secret rules of the protection member are decided here, before the first store call.
        Autheris.Application.Governance.Domains.GovernanceDomainService.TableProtectionPlan? protectionPlan = null;
        if (hasProtection)
        {
            if (_protection is null)
            {
                return new DatasetCatalogResult(DatasetCatalogOutcome.Unavailable);
            }

            var context = edit.CallerContext ?? SecurityPrincipalContext.FromPrincipal(caller!, actor.Tenant);
            var planned = await _protection.PlanTableProtectionAsync(
                Autheris.Application.Governance.Classification.ColumnClassificationCaller.Manual(
                    context, Autheris.Application.Policy.Classification.ClassificationAdminScope.Tenant),
                actor.Tenant,
                DatasetId.Format(table),
                edit.Protection!.Class,
                edit.Protection.MaskCategory,
                dryRun,
                ct).ConfigureAwait(false);
            switch (planned.Status)
            {
                case Autheris.Application.Governance.Domains.DomainServiceStatus.Ok:
                    protectionPlan = planned.Value;
                    break;
                case Autheris.Application.Governance.Domains.DomainServiceStatus.Forbidden:
                    return new DatasetCatalogResult(DatasetCatalogOutcome.Forbidden);
                case Autheris.Application.Governance.Domains.DomainServiceStatus.NotFound:
                    return await NotFoundWithProbeAsync(new DatasetCatalogResult(DatasetCatalogOutcome.NotFound), actor, dryRun, ct).ConfigureAwait(false);
                default:
                    return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidRequest);
            }
        }

        var write = new DatasetSettingsWrite(
            table,
            actor.Sid,
            requestedState,
            edit.Keys,
            requestedFilters,
            replace,
            add,
            remove,
            minGroupSizeSpecified,
            requestedMinGroupSize,
            edit.NonPersonal.HasValue,
            edit.NonPersonal,
            edit.DiscoveryHidden,
            edit.SamplesDisabled,
            requestedHiddenColumns)
        {
            // Derived from the caller, never from a client flag.
            Tenant = actor.Tenant,
            IncludeInactive = gate.IncludeInactive,
            AllowUnhide = actor.IsAdmin,
            DryRun = dryRun,
            ExpectedETags = edit.IfMatch
        };

        DatasetSettingsChange? change;
        Autheris.Application.Governance.Classification.TableProtectionWriteResult? protectionResult = null;
        try
        {
            if (protectionPlan is null)
            {
                change = await _tables.ApplyDatasetSettingsAsync(write, ct).ConfigureAwait(false);
            }
            else
            {
                var plan = protectionPlan;
                var combined = await _tables.ApplyDatasetSettingsWithProtectionAsync(
                    write,
                    new Autheris.Application.Governance.Classification.DatasetProtectionPart(
                        plan.Write, (written, innerCt) => _protection!.AuditTableProtectionAppliedAsync(plan, written, innerCt)),
                    ct).ConfigureAwait(false);
                if (combined.ProtectionRejected)
                {
                    // Nothing was written: an unknown table part answers like an unknown dataset, a skipped one is refused.
                    return combined.Protection?.Outcome == Autheris.Application.Governance.Classification.ColumnWriteOutcome.ColumnNotFound
                        ? new DatasetCatalogResult(DatasetCatalogOutcome.NotFound)
                        : new DatasetCatalogResult(DatasetCatalogOutcome.Forbidden);
                }

                change = combined.Settings;
                protectionResult = combined.Protection;
            }
        }
        catch (TableDefinitionException)
        {
            return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidKeyDefinition);
        }
        catch (ArgumentException)
        {
            // The repository re-validates the tag form; a rejection there is the same class as the service validation.
            return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidTag);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The store rolled everything back (or never committed): never report Applied.
            return new DatasetCatalogResult(DatasetCatalogOutcome.Unavailable);
        }

        switch (change)
        {
            case null:
                return await NotFoundWithProbeAsync(new DatasetCatalogResult(DatasetCatalogOutcome.NotFound), actor, dryRun, ct).ConfigureAwait(false);
            case { Status: DatasetSettingsWriteStatus.PreconditionFailed }:
                return new DatasetCatalogResult(DatasetCatalogOutcome.PreconditionFailed);
            case { Status: DatasetSettingsWriteStatus.UnhideRefused }:
                if (!dryRun)
                {
                    await AuditLooseningDeniedAsync(
                        actor, table, source, LooseningsOf(change.Before.Catalog, edit.DiscoveryHidden, edit.SamplesDisabled, requestedHiddenColumns), ct).ConfigureAwait(false);
                }

                return new DatasetCatalogResult(DatasetCatalogOutcome.Forbidden);
            case { Status: DatasetSettingsWriteStatus.InvalidColumns }:
                return new DatasetCatalogResult(DatasetCatalogOutcome.InvalidColumns);
        }

        var after = change.After;
        string? warning = null;
        if (after.Catalog.NonPersonal == true)
        {
            var meta = await _tables.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
            if (meta is not null && meta.Columns.Any(c => TableAccessDecision.IsCatalogSensitive(c.ColumnName, meta)))
            {
                warning = "Table has catalog-sensitive columns; small-group suppression lowering will be refused at query time.";
            }
        }

        var protectionApplied = protectionResult?.Outcome == Autheris.Application.Governance.Classification.ColumnWriteOutcome.Applied;
        var outcome = change.Changed || protectionApplied ? DatasetCatalogOutcome.Applied : DatasetCatalogOutcome.Unchanged;
        var result = new DatasetCatalogResult(outcome, table, after.Catalog, warning, Snapshot: after, ETag: change.AfterETag)
        {
            StructuralVisible = HoldsGovernance(caller, actor.Tenant),
            Protection = protectionPlan is not null && protectionResult is not null ? _protection!.ToProtectionOutcome(protectionPlan, protectionResult) : null
        };
        if (dryRun)
        {
            return result;
        }

        if (!change.Changed)
        {
            return result;
        }

        // Post-commit: the change is committed, so every audit entry is required (a failure surfaces to the caller, never as success) and the events
        // follow only after the audit.
        await AuditCommittedAsync(
            change, actor, table, source, edit.StateReason,
            LooseningsOf(change.Before.Catalog, edit.DiscoveryHidden, edit.SamplesDisabled, requestedHiddenColumns)).ConfigureAwait(false);
        if (change.StateChanged)
        {
            await PublishStateChangedAsync(change, actor, table, edit.StateReason, ct).ConfigureAwait(false);
        }

        if (change.DiscoveryChanged)
        {
            await PublishVisibilityChangedAsync(table, ct).ConfigureAwait(false);
        }

        return result;
    }

    private bool HoldsGovernance(ClaimsPrincipal? principal, TenantId tenant) =>
        _capabilities is not null && principal is not null && _capabilities.IsGovernance(principal, tenant);

    private const string GovernancePolicy = "GovernanceAdmin";
    private const int MaxStateReasonLength = 500;

    private async Task<DatasetCatalogResult> NotFoundWithProbeAsync(DatasetCatalogResult failure, Caller? probe, bool dryRun, CancellationToken ct)
    {
        if (!dryRun && failure.Outcome == DatasetCatalogOutcome.NotFound && probe is { } caller)
        {
            await AuditProbeAsync(caller, ct).ConfigureAwait(false);
        }

        return failure;
    }

    private bool MayMutate(ClaimsPrincipal? principal, DatasetSettingsSnapshot snapshot, TenantId requestTenant) =>
        snapshot.Target is { } target &&
        DatasetMutationScope.MayMutate(principal, target, requestTenant, TenantResolver.EffectiveDefaultOf(_options.CurrentValue.Tenancy));

    private static bool IsValidStateReason(string reason)
    {
        var trimmed = reason.Trim();
        if (trimmed.Length > MaxStateReasonLength)
        {
            return false;
        }

        foreach (var c in trimmed)
        {
            if (char.IsControl(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Trims, drops blanks and duplicates (case-insensitive) and bounds the definition before anything is written.</summary>
    private static bool TryNormalizeFilters(DatasetRequiredFilters raw, out DatasetRequiredFilters? normalized)
    {
        normalized = null;
        if (raw.Columns is null || raw.Groups is null || raw.Columns.Count > DatasetRequiredFilters.MaxColumnsPerGroup || raw.Groups.Count > DatasetRequiredFilters.MaxGroups)
        {
            return false;
        }

        if (!TryNormalizeColumns(raw.Columns, out var columns))
        {
            return false;
        }

        var groups = new List<IReadOnlyList<string>>();
        foreach (var group in raw.Groups)
        {
            if (group is null)
            {
                continue;
            }

            if (group.Count > DatasetRequiredFilters.MaxColumnsPerGroup || !TryNormalizeColumns(group, out var groupColumns))
            {
                return false;
            }

            if (groupColumns.Count > 0)
            {
                groups.Add(groupColumns);
            }
        }

        normalized = new DatasetRequiredFilters(columns, groups);
        return true;
    }

    private static bool TryNormalizeColumns(IReadOnlyList<string?> raw, out List<string> columns)
    {
        columns = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in raw)
        {
            if (string.IsNullOrWhiteSpace(column))
            {
                continue;
            }

            var trimmed = column.Trim();
            if (trimmed.Length > DatasetRequiredFilters.MaxColumnNameLength)
            {
                return false;
            }

            if (seen.Add(trimmed))
            {
                columns.Add(trimmed);
            }
        }

        return true;
    }

    private async Task AuditCommittedAsync(DatasetSettingsChange change, Caller actor, TableIdentifier table, string source, string? stateReason, string[] loosened)
    {
        if (change.StateChanged)
        {
            await AuditAsync(AuditEventTypes.AdminSetDatasetState, actor, table, new
            {
                datasetId = table.ToString(),
                previousState = change.Before.State,
                newState = change.After.State,
                reason = stateReason?.Trim(),
                source,
                authType = actor.AuthType,
                tenant = actor.Tenant.Value
            }).ConfigureAwait(false);
        }

        if (change.KeysChanged)
        {
            await AuditAsync(AuditEventTypes.CatalogKeyDefinitionChanged, actor, table, new
            {
                datasetId = table.ToString(),
                before = change.Before.KeysUnavailable ? (object)new { unavailable = true } : KeyView(change.Before.Keys),
                after = KeyView(change.After.Keys),
                source,
                authType = actor.AuthType,
                tenant = actor.Tenant.Value
            }).ConfigureAwait(false);
        }

        if (change.RequiredFiltersChanged)
        {
            await AuditAsync(AuditEventTypes.CatalogRequiredFiltersChanged, actor, table, new
            {
                datasetId = table.ToString(),
                before = change.Before.RequiredFiltersUnavailable ? (object)new { unavailable = true } : FilterView(change.Before.RequiredFilters),
                after = FilterView(change.After.RequiredFilters),
                source,
                authType = actor.AuthType,
                tenant = actor.Tenant.Value
            }).ConfigureAwait(false);
        }

        if (change.DiscoveryChanged)
        {
            await AuditChangeAsync(AuditEventTypes.CatalogVisibilityChanged, actor, table, source, change.Before.Catalog, change.After.Catalog, loosened).ConfigureAwait(false);
        }

        if (change.PrivacyChanged)
        {
            await AuditChangeAsync(AuditEventTypes.CatalogMinGroupSizeChanged, actor, table, source, change.Before.Catalog, change.After.Catalog).ConfigureAwait(false);
        }

        if (change.TagsChanged)
        {
            await AuditChangeAsync(AuditEventTypes.CatalogTagsChanged, actor, table, source, change.Before.Catalog, change.After.Catalog).ConfigureAwait(false);
        }
    }

    private Task AuditAsync(string eventType, Caller actor, TableIdentifier table, object details)
        => _audit.RecordRequiredAsync(new AuditLogEntry
        {
            TenantId = actor.Tenant,
            EventType = eventType,
            ActorSid = actor.Sid,
            TargetTable = table.ToString(),
            Decision = "ALLOW",
            DetailsJson = JsonSerializer.Serialize(details)
        }, CancellationToken.None);

    /// <summary>Key definition for audit details (identifiers only); <c>primaryKeyDirections</c> appears only when a column is descending.</summary>
    private static Dictionary<string, object> KeyView(TableKeyDefinition definition)
    {
        var view = new Dictionary<string, object>
        {
            ["primaryKey"] = definition.PrimaryKey,
            ["indexes"] = definition.Indexes
        };
        if (KeyDirections.AnyDescending(definition.PrimaryKeyDirections))
        {
            view["primaryKeyDirections"] = KeyDirections.ToWire(definition.PrimaryKeyDirections);
        }

        return view;
    }

    private static object FilterView(DatasetRequiredFilters filters) => new { columns = filters.Columns, groups = filters.Groups };

    /// <summary>The state change is committed and audited; a failing event bus must not turn it into a failure.</summary>
    private async Task PublishStateChangedAsync(DatasetSettingsChange change, Caller actor, TableIdentifier table, string? reason, CancellationToken ct)
    {
        if (_gatewayEvents is null)
        {
            return;
        }

        try
        {
            await _gatewayEvents.PublishAsync(new DatasetStateChangedEvent(
                EventId: Guid.NewGuid().ToString("N"),
                DatasetId: table.ToString(),
                OldState: IsQueryable(change.Before.State),
                NewState: IsQueryable(change.After.State),
                ChangedBySid: actor.Sid.Value,
                Reason: reason?.Trim(),
                Timestamp: _time.GetUtcNow(),
                TenantId: actor.Tenant.Value), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Subscribers fall back to their periodic refresh; the change itself is committed.
        }
    }

    private static bool IsQueryable(string state) => state is "active" or "deprecated";

    /// <summary>The visibility change is already committed and audited; a failing event bus must not skip the remaining writes.</summary>
    private async Task PublishVisibilityChangedAsync(TableIdentifier table, CancellationToken ct)
    {
        if (_eventBus is null)
        {
            return;
        }

        try
        {
            await _eventBus.PublishAsync(
                Autheris.Application.Catalog.Search.CatalogSearchWarmupService.CatalogVisibilityChangedEventChannel,
                table.ToString(),
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Search warm-up falls back to its periodic refresh.
        }
    }

    private async Task<bool> IsItOnlyWriterAsync(ClaimsPrincipal? principal, Caller actor, TableIdentifier table, CancellationToken ct)
    {
        if (_capabilities is null || !actor.IsAdmin || principal is null ||
            !_capabilities.IsItAdmin(principal, actor.Tenant) ||
            _capabilities.IsGovernance(principal, actor.Tenant))
        {
            return false;
        }

        if (_owners is null)
        {
            return true;
        }

        try
        {
            return !await _owners.IsAuthorizedApproverForTableAsync(table, actor.Sid, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return true;
        }
    }

    private readonly record struct Gate(DatasetCatalogResult? Failure, Caller? Caller, TableIdentifier Table, bool IncludeInactive = false);

    /// <summary>Steps 1-5 of the mandatory order (A-5): returns a failure (identical NotFound for every non-manageable case) or the manageable table.</summary>
    private async Task<Gate> AuthorizeAsync(ClaimsPrincipal? principal, string? datasetId, bool inactiveWanted, CancellationToken ct)
    {
        var notFound = new DatasetCatalogResult(DatasetCatalogOutcome.NotFound);
        var catalogOwner = TenantResolver.EffectiveDefaultOf(_options.CurrentValue.Tenancy);
        var resolution = CallerScopeResolver.ResolutionOf(principal, catalogOwner);
        var scope = CallerScopeResolver.Resolve(principal, resolution, catalogOwner);
        if (scope == CallerScope.None || principal is null)
        {
            return new Gate(notFound, null, default);
        }

        var sid = principal.GetUserSid() ?? new Sid(principal.Identity?.Name ?? "ANONYMOUS");
        var caller = new Caller(sid, scope is CallerScope.Global or CallerScope.CatalogOwner, TenantOf(resolution, principal), principal.Identity?.AuthenticationType ?? string.Empty);

        var parsed = Parse(datasetId);

        var isOwner = false;
        if (!caller.IsAdmin)
        {
            if (_owners is null)
            {
                return new Gate(new DatasetCatalogResult(DatasetCatalogOutcome.Unavailable), caller, default);
            }

            try
            {
                isOwner = await _owners.IsAuthorizedApproverForTableAsync(parsed ?? ProbePlaceholder, caller.Sid, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return new Gate(new DatasetCatalogResult(DatasetCatalogOutcome.Unavailable), caller, default);
            }
        }

        // An inactive or quarantined dataset resolves only for a governance caller who changes its state (or reads it); it is derived from
        // the principal here, never from the request.
        var includeInactive = inactiveWanted && _capabilities is not null && _capabilities.IsGovernance(principal, caller.Tenant);
        TableIdentifier? resolved = null;
        if (parsed is { } id)
        {
            try
            {
                resolved = await _tables.GetActiveTableIdentifierAsync(id, ct).ConfigureAwait(false);
                if (resolved is null && includeInactive)
                {
                    var inactive = await _tables.GetDatasetSettingsAsync(id, true, ct).ConfigureAwait(false);
                    resolved = inactive is null ? null : inactive.Target?.Identifier ?? id;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return new Gate(new DatasetCatalogResult(DatasetCatalogOutcome.Unavailable), caller.IsAdmin ? null : caller, default);
            }
        }

        if (resolved is not { } table || (!caller.IsAdmin && !isOwner))
        {
            return new Gate(notFound, caller.IsAdmin ? null : caller, default);
        }

        // DT-SC-08: virtual tables / semantic models are tenant-scoped objects; the catalog-owner widening is physical metadata only. A caller
        // that is not the global administrator reaches only the semantic tables of its own tenant schema (identical NotFound otherwise).
        if (scope != CallerScope.Global &&
            SemanticVirtualTables.IsInSemanticDomain(table) &&
            !string.Equals(table.Schema, SemanticVirtualTables.TenantSchema(caller.Tenant), StringComparison.Ordinal))
        {
            return new Gate(notFound, caller.IsAdmin ? null : caller, default);
        }

        return new Gate(null, caller, table, includeInactive);
    }

    private static TableIdentifier? Parse(string? id) => DatasetId.TryParse(id, out var identifier) ? identifier : null;

    // The scope is not None here, so the resolution usually carries the tenant; a ClusterAdmin without a resolved tenant is audited under its claim,
    // and under the platform bucket (TenantId.Platform) when the claim is absent; an invalid claim is rethrown (and denied earlier by CallerScopeResolver). The platform bucket is audit-only, never a request tenant.
    private static TenantId TenantOf(TenantResolution resolution, ClaimsPrincipal principal)
    {
        if (resolution.Tenant is { } resolved && resolved.Value is not null)
        {
            return resolved;
        }

        try
        {
            return principal.GetTenantId();
        }
        catch (Autheris.Domain.Exceptions.TenantClaimInvalidException)
        {
            throw; // an invalid claim is never mapped to the platform bucket
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or Autheris.Domain.Exceptions.GatewaySecurityException)
        {
            return TenantId.Platform;
        }
    }

    private static bool TryNormalizeList(IReadOnlyList<string>? raw, out IReadOnlyList<string>? tags)
    {
        tags = null;
        if (raw is null)
        {
            return true;
        }

        if (raw.Count > DatasetTagRules.HardMaxTagsPerDataset * 2)
        {
            return false;
        }

        if (!DatasetTagRules.TryNormalizeSet(raw, DatasetTagRules.HardMaxTagsPerDataset, out var normalized, out _))
        {
            return false;
        }

        tags = normalized;
        return true;
    }

    /// <summary>
    /// Total tags across both sources after the edit, computed from the strict before-state (the repository does not enforce the total). The check is not
    /// atomic with a concurrent <c>ChangeDatasetTagsAsync</c> on the same dataset (admin path): two racing edits can together exceed the cap by their
    /// own size; accepted, the cap is a hygiene limit and the next edit is checked against the then-current state.
    /// </summary>
    private static bool ExceedsCap(
        DatasetCatalogSettings before, IReadOnlyList<string>? replace, IReadOnlyList<string>? add, IReadOnlyList<string>? remove, int max)
    {
        var admin = new HashSet<string>(before.Tags.Where(t => t.Source == DatasetTagSource.Admin).Select(t => t.Tag), StringComparer.Ordinal);
        var dbt = new HashSet<string>(before.Tags.Where(t => t.Source == DatasetTagSource.Dbt).Select(t => t.Tag), StringComparer.Ordinal);
        if (replace is not null)
        {
            admin = new HashSet<string>(replace, StringComparer.Ordinal);
        }

        if (remove is not null)
        {
            admin.ExceptWith(remove);
        }

        if (add is not null)
        {
            admin.UnionWith(add);
        }

        // A tag present in both sources is stored once as admin (A-2), so the union counts it once.
        admin.UnionWith(dbt);
        return admin.Count > max;
    }

    private static object View(DatasetCatalogSettings s) => new
    {
        tags = s.Tags.Select(t => t.Tag).OrderBy(t => t, StringComparer.Ordinal).ToArray(),
        minGroupSize = s.MinGroupSize,
        nonPersonal = s.NonPersonal,
        discoveryHidden = s.DiscoveryHidden,
        samplesDisabled = s.SamplesDisabled,
        hiddenColumns = (s.HiddenColumns ?? []).OrderBy(c => c, StringComparer.Ordinal).ToArray()
    };

    private Task AuditChangeAsync(
        string eventType, Caller actor, TableIdentifier table, string source, DatasetCatalogSettings before, DatasetCatalogSettings after, string[]? loosened = null)
        => _audit.RecordRequiredAsync(new AuditLogEntry
        {
            TenantId = actor.Tenant,
            EventType = eventType,
            ActorSid = actor.Sid,
            TargetTable = table.ToString(),
            Decision = "ALLOW",
            DetailsJson = loosened is { Length: > 0 }
                ? JsonSerializer.Serialize(new { before = View(before), after = View(after), loosened, source, authType = actor.AuthType, tenant = actor.Tenant.Value })
                : JsonSerializer.Serialize(new { before = View(before), after = View(after), source, authType = actor.AuthType, tenant = actor.Tenant.Value })
        }, CancellationToken.None);

    /// <summary>
    /// The discovery protections the edit would loosen against the strict before-state: <c>discoveryHidden</c> true to false,
    /// <c>samplesDisabled</c> true to false, and <c>hiddenColumns</c> when the replacement list drops a currently hidden column (column names
    /// compare case-insensitively, like the column validation). An unspecified member never loosens.
    /// </summary>
    internal static string[] LooseningsOf(DatasetCatalogSettings before, bool? discoveryHidden, bool? samplesDisabled, IReadOnlyList<string>? hiddenColumns) =>
        DatasetDiscoveryLoosening.Of(before, discoveryHidden, samplesDisabled, hiddenColumns);

    private Task AuditLooseningDeniedAsync(Caller actor, TableIdentifier table, string source, string[] loosened, CancellationToken ct)
        => _audit.RecordBestEffortAsync(new AuditLogEntry
        {
            TenantId = actor.Tenant,
            EventType = AuditEventTypes.CatalogVisibilityChanged,
            ActorSid = actor.Sid,
            TargetTable = table.ToString(),
            Decision = "DENY",
            DetailsJson = JsonSerializer.Serialize(new { reason = "loosening_requires_admin", loosened, source, authType = actor.AuthType, tenant = actor.Tenant.Value })
        }, ct);

    /// <summary>
    /// Probe signal for a caller who cannot manage the dataset (unknown, inactive and foreign datasets all end here, so the response and the work
    /// are identical): at most <see cref="ProbeAuditBudget"/> DENY entries per principal and window; later attempts are counted and flushed as one
    /// aggregated entry when the window of that principal ends. The state is bounded: expired entries (suppressed counts included, written as the
    /// aggregate on eviction) are swept at most once per window, and beyond <see cref="MaxTrackedPrincipals"/> principals a shared overflow bucket
    /// with its own budget and aggregate is used.
    /// </summary>
    private async Task AuditProbeAsync(Caller probe, CancellationToken ct, int attempts = 1, string? source = null)
    {
        var now = _time.GetUtcNow();
        var key = probe.Sid.Value;
        List<(Caller Owner, bool Overflow, int Count)>? flushes = null;
        var write = false;
        lock (_probeLock)
        {
            if (now >= _nextSweep)
            {
                foreach (var (k, v) in _probes)
                {
                    if (now - v.Start >= ProbeWindow)
                    {
                        if (v.Suppressed > 0)
                        {
                            (flushes ??= []).Add((v.Owner, false, v.Suppressed));
                        }

                        _probes.Remove(k);
                    }
                }

                if (_overflow is { } o && now - o.Start >= ProbeWindow)
                {
                    if (o.Suppressed > 0)
                    {
                        (flushes ??= []).Add((o.Owner, true, o.Suppressed));
                    }

                    _overflow = null;
                }

                _nextSweep = now + ProbeWindow;
            }

            ProbeWindowState state;
            if (_probes.TryGetValue(key, out var existing))
            {
                state = existing;
            }
            else if (_probes.Count < MaxTrackedPrincipals)
            {
                state = _probes[key] = new ProbeWindowState(now, probe);
            }
            else
            {
                state = _overflow ??= new ProbeWindowState(now, probe with { Sid = new Sid("overflow") }, overflow: true);
            }

            if (now - state.Start >= ProbeWindow)
            {
                // The principal's own window ended between sweeps.
                if (state.Suppressed > 0)
                {
                    (flushes ??= []).Add((state.Owner, state.Overflow, state.Suppressed));
                }

                state.Start = now;
                state.Written = 0;
                state.Suppressed = 0;
            }

            if (state.Written < ProbeAuditBudget)
            {
                state.Written++;
                write = true;
            }
            else
            {
                state.Suppressed++;
            }
        }

        foreach (var (owner, overflow, count) in flushes ?? [])
        {
            await _audit.RecordBestEffortAsync(new AuditLogEntry
            {
                TenantId = owner.Tenant,
                EventType = AuditEventTypes.CatalogProbeSuppressed,
                ActorSid = owner.Sid,
                TargetTable = string.Empty,
                Decision = "DENY",
                DetailsJson = JsonSerializer.Serialize(new { count, overflow, windowSeconds = (int)ProbeWindow.TotalSeconds })
            }, ct).ConfigureAwait(false);
        }

        if (write)
        {
            await _audit.RecordBestEffortAsync(new AuditLogEntry
            {
                TenantId = probe.Tenant,
                EventType = AuditEventTypes.CatalogVisibilityChanged,
                ActorSid = probe.Sid,
                TargetTable = string.Empty,
                Decision = "DENY",
                DetailsJson = JsonSerializer.Serialize(new { reason = "not_manageable", attempts, source, authType = probe.AuthType, tenant = probe.Tenant.Value })
            }, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// A manifest skipped <paramref name="attempts"/> entries as unknown or not manageable: one aggregated probe entry per manifest, throttled like
    /// the other probes. Administrators are no probes (an unknown dataset is simply unknown to them).
    /// </summary>
    public async Task RecordManifestProbesAsync(ClaimsPrincipal? caller, int attempts, CancellationToken ct)
    {
        if (attempts <= 0)
        {
            return;
        }

        var catalogOwner = TenantResolver.EffectiveDefaultOf(_options.CurrentValue.Tenancy);
        var resolution = CallerScopeResolver.ResolutionOf(caller, catalogOwner);
        var scope = CallerScopeResolver.Resolve(caller, resolution, catalogOwner);
        if (scope == CallerScope.None || caller is null || scope is CallerScope.Global or CallerScope.CatalogOwner)
        {
            return;
        }

        var sid = caller.GetUserSid() ?? new Sid(caller.Identity?.Name ?? "ANONYMOUS");
        await AuditProbeAsync(new Caller(sid, false, TenantOf(resolution, caller), caller.Identity?.AuthenticationType ?? string.Empty), ct, attempts, "manifest").ConfigureAwait(false);
    }
}
