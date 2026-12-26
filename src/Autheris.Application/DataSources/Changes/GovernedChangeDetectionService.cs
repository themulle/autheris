namespace Autheris.Application.DataSources.Changes;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Enforcement;
using Autheris.Application.Policy;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Options;

/// <summary>
/// Issue #77: Implements lightweight governed change tokens (<c>ETag</c> / <c>If-None-Match</c>) and
/// stateless HMAC-signed <c>changesSince</c> delta cursors with RLS-exit and deleted-key disclosure policies.
/// </summary>
public sealed partial class GovernedChangeDetectionService : IGovernedChangeDetectionService
{
    private static readonly MaskingRule DefaultRedactRule = new() { RuleType = "REDACT", Replacement = "[REDACTED]" };

    /// <summary>
    /// Per-process CSPRNG fallback signing key used only when <see cref="ChangeDetectionOptions.SigningSecret"/>
    /// is not explicitly configured, avoiding any predictable static key literal in source code (SA-05).
    /// </summary>
    private static readonly byte[] EphemeralProcessFallbackKey = RandomNumberGenerator.GetBytes(32);

    private readonly ITableMetadataRepository _metadataRepository;
    private readonly Autheris.Application.Policy.Pdp.IAccessDecisionPoint _pdp;
    private readonly Microsoft.Extensions.Logging.ILogger? _logger;
    private readonly IChangeVersionProvider _versionProvider;
    private readonly IColumnMaskingProvider _maskingProvider;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly ChangeDetectionOptions _options;
    private readonly byte[] _signingKeyBytes;
    private readonly Autheris.Application.DataSources.IDataSourceTransportGate _transportGate;
    private readonly Autheris.Application.Security.IHitLStepUpEnforcer? _hitlStepUpEnforcer;
    private readonly Autheris.Application.Common.Quota.IScopeQueryExecutionGuard _scopeGuard;

    public GovernedChangeDetectionService(
        ITableMetadataRepository metadataRepository,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint pdp,
        IChangeVersionProvider versionProvider,
        IColumnMaskingProvider maskingProvider,
        IAuditLogRepository auditLogRepository,
        IOptions<ChangeDetectionOptions>? options = null,
        Autheris.Application.DataSources.IDataSourceTransportGate? transportGate = null,
        Microsoft.Extensions.Logging.ILogger<GovernedChangeDetectionService>? logger = null,
        Autheris.Application.Security.IHitLStepUpEnforcer? hitlStepUpEnforcer = null,
        Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? scopeGuard = null)
    {
        _scopeGuard = scopeGuard ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;
        _hitlStepUpEnforcer = hitlStepUpEnforcer;
        _logger = logger;
        _transportGate = transportGate ?? Autheris.Application.DataSources.TransportGateFallback.Current;
        _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
        _pdp = pdp ?? throw new ArgumentNullException(nameof(pdp));
        _versionProvider = versionProvider ?? throw new ArgumentNullException(nameof(versionProvider));
        _maskingProvider = maskingProvider ?? throw new ArgumentNullException(nameof(maskingProvider));
        _auditLogRepository = auditLogRepository ?? throw new ArgumentNullException(nameof(auditLogRepository));
        _options = options?.Value ?? new ChangeDetectionOptions();

        _signingKeyBytes = string.IsNullOrWhiteSpace(_options.SigningSecret)
            ? EphemeralProcessFallbackKey
            : Encoding.UTF8.GetBytes(_options.SigningSecret);
    }

    /// <summary>Runs the token check under the caller's per-scope limits (concurrency, duration), like the delta read.</summary>
    public Task<ChangeCheckResult> CheckTableModifiedAsync(
        TableIdentifier table,
        ClaimsPrincipal user,
        string? ifNoneMatchToken = null,
        string? clientIp = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(user);

        return _scopeGuard.RunAsync(user, apiKey: null, clientIp, (_, scopedCt) =>
            CheckTableModifiedScopedAsync(table, user, ifNoneMatchToken, clientIp, scopedCt), ct);
    }

    private async Task<ChangeCheckResult> CheckTableModifiedScopedAsync(
        TableIdentifier table,
        ClaimsPrincipal user,
        string? ifNoneMatchToken,
        string? clientIp,
        CancellationToken ct)
    {

        var metadata = await RequireTableMetadataAsync(table, ct).ConfigureAwait(false);
        var decision = await GovernedQueryStages.AuthorizeTableAsync(
            _pdp,
            table,
            metadata,
            user,
            clientIp,
            requestedColumns: null,
            ct,
            _logger).ConfigureAwait(false);

        if (!metadata.Table.IsActive)
        {
            throw new GatewayForbiddenException($"Table '{table}' is not active.");
        }

        if (_hitlStepUpEnforcer is not null)
        {
            await _hitlStepUpEnforcer.EnforceAsync(
                new Autheris.Application.Security.HitLStepUpRequest(
                    Surface: "http:changes",
                    Principal: user,
                    RequesterSid: user.GetUserSid()?.Value,
                    Tables: [new Autheris.Application.Security.HitLStepUpTableTarget(table, decision, metadata)],
                    CanonicalPayload: $"check:{table}"),
                ct).ConfigureAwait(false);
        }

        // Issue #447: the version provider reads the table's source, so the ingress transport must be allowed on it first.
        await _transportGate.EnsureCatalogSourceAsync(
            Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(metadata), ct).ConfigureAwait(false);

        var currentVersion = await _versionProvider.GetCurrentVersionAsync(table, ct).ConfigureAwait(false);
        if (!currentVersion.HasValue)
        {
            return new ChangeCheckResult(
                SupportsChangeTracking: false,
                NotModified: false,
                ChangeToken: null,
                CurrentVersion: null,
                QueryCost: 0.0);
        }

        var currentToken = ComputeChangeToken(table, currentVersion.Value);
        bool notModified = !string.IsNullOrWhiteSpace(ifNoneMatchToken) &&
                           TokensEqualConstantTime(NormalizeETag(ifNoneMatchToken), NormalizeETag(currentToken));

        return new ChangeCheckResult(
            SupportsChangeTracking: true,
            NotModified: notModified,
            ChangeToken: currentToken,
            CurrentVersion: currentVersion.Value,
            QueryCost: notModified ? 0.0 : 1.0);
    }

    /// <summary>Runs the delta read under the caller's per-scope limits (concurrency, duration, result rows).</summary>
    public Task<ChangesSinceResponse> GetChangesSinceAsync(
        ChangesSinceRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.User);

        return _scopeGuard.RunAsync(request.User, apiKey: null, request.ClientIp, (lease, scopedCt) =>
            GetChangesSinceScopedAsync(request, lease, scopedCt), ct);
    }

    private async Task<ChangesSinceResponse> GetChangesSinceScopedAsync(
        ChangesSinceRequest request,
        Autheris.Application.Common.Quota.ScopeExecutionLease lease,
        CancellationToken ct)
    {
        var metadata = await RequireTableMetadataAsync(request.Table, ct).ConfigureAwait(false);
        var decision = await GovernedQueryStages.AuthorizeTableAsync(
            _pdp,
            request.Table,
            metadata,
            request.User,
            request.ClientIp,
            request.SelectColumns,
            ct,
            _logger).ConfigureAwait(false);

        if (!metadata.Table.IsActive)
        {
            throw new GatewayForbiddenException($"Table '{request.Table}' is not active.");
        }

        if (_hitlStepUpEnforcer is not null)
        {
            var cols = request.SelectColumns is { Count: > 0 } ? string.Join(",", request.SelectColumns) : "*";
            await _hitlStepUpEnforcer.EnforceAsync(
                new Autheris.Application.Security.HitLStepUpRequest(
                    Surface: "http:changes",
                    Principal: request.User,
                    RequesterSid: request.User.GetUserSid()?.Value,
                    Tables: [new Autheris.Application.Security.HitLStepUpTableTarget(request.Table, decision, metadata)],
                    CanonicalPayload: $"since:{request.Table}|{cols}|{request.Cursor}"),
                ct).ConfigureAwait(false);
        }

        // Issue #447: the change log and the current rows come from the table's source; deny before any of them is read.
        await _transportGate.EnsureCatalogSourceAsync(
            Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(metadata), ct).ConfigureAwait(false);

        EnsurePrimaryKeyColumnsClear(metadata, decision);

        // VF-11: on a scoped table (row-level filter) a removal is only disclosed with a pre-image proving that the caller could see
        // the row. A provider without pre-images cannot serve it, and it is refused before any change is read (never a silent drop of removals).
        if (IsScopedTable(decision) && !_versionProvider.ProvidesPreImages)
        {
            throw new GatewaySecurityException(
                $"Table '{request.Table}' does not support change tracking for scoped tables with this provider.",
                ChangeDetectionErrorCodes.ChangeTrackingNotSupported);
        }

        // The changes are compared with the rows of the caller here, not in the database.
        var rowPolicy = EffectiveTablePolicy.Of(decision, metadata);
        rowPolicy.EnsureRowsCanBeFiltered();

        var currentVersion = await _versionProvider.GetCurrentVersionAsync(request.Table, ct).ConfigureAwait(false)
            ?? throw new GatewaySecurityException(
                $"Table '{request.Table}' does not support change tracking.",
                ChangeDetectionErrorCodes.ChangeTrackingNotSupported);

        var minValidVersion = await _versionProvider.GetMinValidVersionAsync(request.Table, ct).ConfigureAwait(false);

        // Initial sync: when no cursor is supplied, issue a baseline cursor at currentVersion without scanning changes.
        if (string.IsNullOrWhiteSpace(request.Cursor))
        {
            var initialCursor = IssueCursor(request.Table, request.User, currentVersion);
            return new ChangesSinceResponse(
                Dataset: request.Table.ToString(),
                NextCursor: initialCursor,
                SyncVersion: currentVersion,
                Upserted: Array.Empty<IReadOnlyDictionary<string, object?>>(),
                Removed: Array.Empty<IReadOnlyDictionary<string, object?>>(),
                HasMore: false);
        }

        var cursorPayload = ValidateCursor(
            request.Cursor,
            request.Table,
            request.User,
            minValidVersion);

        // VF-13: at most MaxChangesPerCall changes are materialized. The provider is asked for the cap plus one; on an overflow the call is cut at the
        // last complete version (the records of one version are never split), HasMore is set and the cursor is issued at that version.
        // The scope's MaxResultRows narrows the per-call cap; a single version larger than the narrowed cap fails closed below.
        // A caller-side bound (the MCP row cap) can only lower the cap, never raise it.
        int cap = Math.Max(1, lease.ClampRows(_options.MaxChangesPerCall));
        if (request.MaxChanges is > 0 and var callerCap && callerCap < cap)
        {
            cap = callerCap;
        }
        var fetched = await _versionProvider.GetChangesBetweenAsync(
            request.Table,
            cursorPayload.SyncVersion,
            currentVersion,
            cap + 1,
            ct).ConfigureAwait(false);

        var rawChanges = fetched;
        long effectiveVersion = currentVersion;
        bool hasMore = false;
        if (fetched.Count > cap)
        {
            (rawChanges, effectiveVersion) = CutAtLastCompleteVersion(fetched, cap, request.Table);
            hasMore = true;
        }

        var pkColumns = metadata.PrimaryKeyColumns;
        var knownKeySet = BuildKnownKeySet(request.KnownKeys, pkColumns);

        // Consolidate net changes per primary key in chronological order
        var netChangesByKey = new Dictionary<CompositeKey, (SourceChangeRecord Latest, IReadOnlyDictionary<string, object?>? EarliestPreImage)>();
        var orderedKeys = new List<CompositeKey>();

        foreach (var change in rawChanges.OrderBy(c => c.ChangeVersion))
        {
            if (!CrossSourceRelationResolver.TryExtractKey(change.PrimaryKeyValues, pkColumns, out var pk))
            {
                continue;
            }

            if (!netChangesByKey.TryGetValue(pk, out var existing))
            {
                orderedKeys.Add(pk);
                netChangesByKey[pk] = (change, change.PreImage);
            }
            else
            {
                netChangesByKey[pk] = (change, existing.EarliestPreImage ?? change.PreImage);
            }
        }

        var candidateNonDeletedKeys = orderedKeys
            .Where(k => netChangesByKey[k].Latest.Operation != CdcOperation.Delete)
            .ToList();

        var currentRowsByKey = new Dictionary<CompositeKey, IReadOnlyDictionary<string, object?>>();
        if (candidateNonDeletedKeys.Count > 0)
        {
            var currentRows = await _versionProvider.ReadCurrentRowsByPrimaryKeysAsync(
                request.Table,
                pkColumns,
                candidateNonDeletedKeys,
                ct).ConfigureAwait(false);

            foreach (var row in currentRows)
            {
                if (CrossSourceRelationResolver.TryExtractKey(row, pkColumns, out var pk))
                {
                    currentRowsByKey[pk] = row;
                }
            }
        }

        var columnsToProject = ResolveProjectedColumns(request.SelectColumns, metadata, decision);
        var upserted = new List<IReadOnlyDictionary<string, object?>>();
        var removed = new List<IReadOnlyDictionary<string, object?>>();

        foreach (var pk in orderedKeys)
        {
            var (latestChange, earliestPreImage) = netChangesByKey[pk];
            bool isPhysicalDelete = latestChange.Operation == CdcOperation.Delete || !currentRowsByKey.TryGetValue(pk, out _);

            if (!isPhysicalDelete && currentRowsByKey.TryGetValue(pk, out var activeRow))
            {
                if (rowPolicy.Admits(activeRow))
                {
                    upserted.Add(ProjectAndMaskRow(activeRow, columnsToProject, metadata, decision));
                    continue;
                }

                // RLS-exit transition: the row still exists in the table, but an update moved it out of the caller's RLS scope!
                if (ShouldDiscloseRemovedKey(pk, earliestPreImage, knownKeySet, metadata, decision))
                {
                    removed.Add(BuildPrimaryKeyDictionary(pk, pkColumns));
                }

                continue;
            }

            // Physical delete in the underlying data source
            if (ShouldDiscloseRemovedKey(pk, earliestPreImage, knownKeySet, metadata, decision))
            {
                removed.Add(BuildPrimaryKeyDictionary(pk, pkColumns));
            }
        }

        var nextCursor = IssueCursor(request.Table, request.User, effectiveVersion);

        var actorSid = request.User.GetUserSid() ?? new Sid(request.User.Identity?.Name ?? "anonymous");
        await GovernedQueryStages.RecordTableReadAsync(
            _auditLogRepository,
            actorSid,
            request.Table,
            allowed: true,
            details: new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["path"] = "changes_since",
                ["since_version"] = cursorPayload.SyncVersion,
                ["sync_version"] = effectiveVersion,
                ["has_more"] = hasMore,
                ["upserted_count"] = upserted.Count,
                ["removed_count"] = removed.Count
            },
            ct,
            grants: decision.Grants).ConfigureAwait(false);

        return new ChangesSinceResponse(
            Dataset: request.Table.ToString(),
            NextCursor: nextCursor,
            SyncVersion: effectiveVersion,
            Upserted: upserted,
            Removed: removed,
            HasMore: hasMore);
    }
}
