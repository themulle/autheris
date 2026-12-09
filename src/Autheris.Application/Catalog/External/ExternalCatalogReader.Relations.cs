namespace Autheris.Application.Catalog.External;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class ExternalCatalogReader
{
    private const string DirectionOutgoing = "outgoing";
    private const string DirectionIncoming = "incoming";
    private const string GroupByTarget = "target";
    private const string InvalidObjectIdMessage = "The object identifier is invalid.";

    private sealed record VisibleRelations(IReadOnlyList<SelectedRelation> Outgoing, IReadOnlyList<SelectedRelation> Incoming)
    {
        public static VisibleRelations Empty { get; } = new([], []);
    }

    /// <summary>The object detail; tables and views carry the relations the caller may see.</summary>
    public async Task<ExternalCatalogResult<ExternalCatalogObjectDto>> GetObjectAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        string rawId,
        CancellationToken ct = default)
    {
        if (!DatasetId.TryParse(rawId, out var objectId))
        {
            return ExternalCatalogResult.Fail<ExternalCatalogObjectDto>(400, "INVALID_TABLE", InvalidObjectIdMessage);
        }

        var result = await GetObjectWithoutRelationsAsync(user, tenantId, objectId, ct).ConfigureAwait(false);
        if (result.Error is not null || result.Value is not { } dto || !HasRelations(dto))
        {
            return result;
        }

        var visible = await ResolveVisibleRelationsAsync(user, tenantId, dto, ct).ConfigureAwait(false);
        var outgoing = ExternalCatalogRelationSelector.ToRows(visible.Outgoing, groupByTarget: false)
            .Take(MaxPageSize)
            .Select(static r => ExternalCatalogRelationSelector.ToDto(r, grouped: false))
            .ToList();
        return ExternalCatalogResult.Ok(dto with
        {
            Relations = new ExternalCatalogRelationsDto(outgoing, visible.Outgoing.Count, visible.Incoming.Count)
        });
    }

    /// <summary>One page of the relations of an object in one direction, limited to what the caller may see.</summary>
    public async Task<ExternalCatalogResult<ExternalCatalogRelationPageDto>> ListRelationsAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        string rawId,
        ExternalCatalogRelationQuery query,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(query);

        if (!DatasetId.TryParse(rawId, out var objectId))
        {
            return ExternalCatalogResult.Fail<ExternalCatalogRelationPageDto>(400, "INVALID_TABLE", InvalidObjectIdMessage);
        }

        var direction = string.IsNullOrWhiteSpace(query.Direction) ? DirectionOutgoing : query.Direction.Trim().ToLowerInvariant();
        if (direction is not (DirectionOutgoing or DirectionIncoming))
        {
            return ExternalCatalogResult.Fail<ExternalCatalogRelationPageDto>(400, "INVALID_QUERY", "Invalid direction. Allowed values: OUTGOING, INCOMING.");
        }

        var groupBy = string.IsNullOrWhiteSpace(query.GroupBy) ? null : query.GroupBy.Trim().ToLowerInvariant();
        if (groupBy is not null && groupBy != GroupByTarget)
        {
            return ExternalCatalogResult.Fail<ExternalCatalogRelationPageDto>(400, "INVALID_QUERY", "Invalid groupBy. Allowed value: TARGET.");
        }

        var q = string.IsNullOrWhiteSpace(query.Q) ? null : query.Q.Trim();
        if (q is not null && q.Length > MaxSearchTextLength)
        {
            return ExternalCatalogResult.Fail<ExternalCatalogRelationPageDto>(
                400,
                "INVALID_QUERY",
                $"The q filter exceeds the maximum length of {MaxSearchTextLength} characters.");
        }

        // The lookup is the one of /objects/{objectId}: an unknown, hidden or invisible id answers exactly the same error.
        var detail = await GetObjectWithoutRelationsAsync(user, tenantId, objectId, ct).ConfigureAwait(false);
        if (detail.Error is { } error)
        {
            return ExternalCatalogResult.Fail<ExternalCatalogRelationPageDto>(error.StatusCode, error.Code, error.Detail, error.RetryAfterSeconds);
        }

        var dto = detail.Value!;
        if (!TableIdentifier.TryCreate(dto.Domain, dto.Schema, dto.Name, out var subjectId))
        {
            return ExternalCatalogResult.Ok(EmptyRelationPage);
        }

        var binding = ExternalCatalogRelationCursor.ComputeBinding(subjectId, direction, q, groupBy, tenantId, user);
        RelationSortKey? after = null;
        if (query.Cursor is not null)
        {
            if (!ExternalCatalogCursor.TryDecode(query.Cursor, binding, _cursorKey, out var encodedKey, out _)
                || !ExternalCatalogRelationCursor.TryDecodeKey(encodedKey, out var decoded))
            {
                return ExternalCatalogResult.Fail<ExternalCatalogRelationPageDto>(400, "INVALID_CURSOR", InvalidCursorMessage);
            }

            after = decoded;
        }

        if (!HasRelations(dto))
        {
            return ExternalCatalogResult.Ok(EmptyRelationPage);
        }

        var visible = await ResolveVisibleRelationsAsync(user, tenantId, dto, ct).ConfigureAwait(false);
        var selected = direction == DirectionOutgoing ? visible.Outgoing : visible.Incoming;
        var grouped = groupBy is not null;
        var rows = ExternalCatalogRelationSelector.ToRows(ExternalCatalogRelationSelector.Filter(selected, q), grouped);
        var pageSize = Math.Clamp(query.PageSize <= 0 ? DefaultPageSize : query.PageSize, 1, MaxPageSize);

        var window = rows
            .Where(r => after is not { } a || RelationSortKey.Compare(r.Key, a) > 0)
            .Take(pageSize + 1)
            .ToList();
        string? nextCursor = null;
        if (window.Count > pageSize)
        {
            window.RemoveAt(pageSize);
            nextCursor = ExternalCatalogCursor.Encode(
                ExternalCatalogRelationCursor.EncodeKey(window[^1].Key), totalCount: null, binding, _cursorKey);
        }

        return ExternalCatalogResult.Ok(new ExternalCatalogRelationPageDto(
            window.Select(r => ExternalCatalogRelationSelector.ToDto(r, grouped)).ToList(),
            nextCursor,
            rows.Count));
    }

    private static ExternalCatalogRelationPageDto EmptyRelationPage { get; } = new([], null, 0);

    private static bool HasRelations(ExternalCatalogObjectDto dto) =>
        dto.Kind is "TABLE" or "VIEW";

    /// <summary>
    /// The relations of the subject whose other table and key columns the caller sees. Any failure, a missing snapshot or a
    /// probe that answers nothing yields no relations; the result is never unfiltered. Cancellation propagates.
    /// </summary>
    private async Task<VisibleRelations> ResolveVisibleRelationsAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        ExternalCatalogObjectDto subjectDto,
        CancellationToken ct)
    {
        try
        {
            if (snapshotProvider is null)
            {
                return VisibleRelations.Empty;
            }

            var snapshot = await snapshotProvider.GetSnapshotAsync(ct).ConfigureAwait(false);
            var subject = snapshot is null || !TableIdentifier.TryCreate(subjectDto.Domain, subjectDto.Schema, subjectDto.Name, out var subjectIdentifier)
                ? null
                : FindInSnapshot(snapshot, subjectIdentifier);
            if (snapshot is null || subject is null)
            {
                return VisibleRelations.Empty;
            }

            var own = new HashSet<string>(subjectDto.Columns.Select(static c => c.Name), StringComparer.OrdinalIgnoreCase);
            var candidates = ExternalCatalogRelationSelector.CandidateTargets(
                snapshot, subject, ExternalCatalogRelationSelector.MaxRelationTargets);
            var targetColumns = candidates.Count == 0
                ? new Dictionary<TableIdentifier, IReadOnlySet<string>>()
                : IsAppOnlyPrincipal(user)
                    ? await ResolveAppTargetColumnsAsync(user, tenantId, snapshot, candidates, ct).ConfigureAwait(false)
                    : await _discoveryService.ResolveVisibleColumnsAsync(
                        candidates, new CatalogCaller(user, tenantId, CatalogChannel.Rest), ct).ConfigureAwait(false);

            var (outgoing, incoming) = ExternalCatalogRelationSelector.Select(snapshot, subject, own, targetColumns);
            return new VisibleRelations(outgoing, incoming);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
#pragma warning disable CA1031 // Fail closed: any failure yields no relations.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger?.LogWarning("Catalog relation resolution failed closed ({ExceptionType}).", ex.GetType().Name);
            return VisibleRelations.Empty;
        }
    }

    private async Task<IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>> ResolveAppTargetColumnsAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        CatalogSnapshot snapshot,
        IReadOnlyCollection<TableIdentifier> candidates,
        CancellationToken ct)
    {
        var visibleIds = await CreateAppOriginVisibility(user, tenantId).FilterVisibleAsync(candidates, ct).ConfigureAwait(false);
        var tables = new List<TableMetadata>(visibleIds.Count);
        foreach (var id in visibleIds)
        {
            if (snapshot.OrdinalByIdentifier.TryGetValue(id, out var ordinal))
            {
                tables.Add(snapshot.Tables[ordinal]);
            }
        }

        var result = new Dictionary<TableIdentifier, IReadOnlySet<string>>(tables.Count);
        if (tables.Count == 0)
        {
            return result;
        }

        var callerVisibility = await ResolveCallerVisibilityAsync(user, tenantId, tables, ct).ConfigureAwait(false);
        foreach (var table in tables)
        {
            var includeHidden = CanViewHiddenColumns(table, callerVisibility);
            result[table.Identifier] = table.Columns
                .Where(c => !c.DiscoveryHidden || includeHidden)
                .Select(static c => c.ColumnName)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        return result;
    }
}
