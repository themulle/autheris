namespace Autheris.Application.Catalog.External;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Visibility;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class ExternalCatalogReader
{
    /// <summary>Upper bound of raw change windows read to fill one page when whole windows are hidden from the caller.</summary>
    private const int MaxChangeWindowsPerPage = 10;

    private const string CursorExpiredMessage =
        "Changes after sinceSeq are no longer retained; read the catalog again and restart the feed with sinceSeq=0.";

    public async Task<ExternalCatalogResult<ExternalCatalogChangesResponseDto>> GetChangesAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        long sinceSeq,
        int limit,
        string? cursor = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(user);

        if (sinceSeq < 0)
        {
            return ExternalCatalogResult.Fail<ExternalCatalogChangesResponseDto>(400, "INVALID_QUERY", "The sinceSeq parameter must not be negative.");
        }

        var clampedLimit = Math.Clamp(limit <= 0 ? 100 : limit, 1, MaxChangesLimit);
        var callerScope = ExternalCatalogCursor.ComputeCallerScopeHash(user);
        var now = _timeProvider.GetUtcNow();

        var readFrom = sinceSeq;
        var best = 0L;
        var purgeGap = false;
        if (cursor is not null)
        {
            if (!CatalogChangesCursor.TryUnseal(_cursorKey, tenantId.Value, callerScope, cursor, now, out var sealedSince, out var sealedPosition, out var sealedBest, out var sealedGap))
            {
                return ExternalCatalogResult.Fail<ExternalCatalogChangesResponseDto>(400, "INVALID_CURSOR", InvalidCursorMessage);
            }

            if (sealedSince != sinceSeq)
            {
                return ExternalCatalogResult.Fail<ExternalCatalogChangesResponseDto>(400, "INVALID_QUERY", "The sinceSeq parameter must not change while following a cursor.");
            }

            readFrom = sealedPosition;
            best = sealedBest;
            purgeGap = sealedGap;
        }

        // Only changes the caller may see are returned, and nextSinceSeq is derived from those alone: it never reflects
        // the sequence of a hidden change. When whole raw windows are hidden, the scan position travels only inside the
        // sealed cursor, so a client still makes progress without learning any hidden sequence.
        //
        // Expiry is decided from the window rows themselves (a purge gap before the first row, see CatalogChangesFeedResult), never from a
        // separate MIN(seq) read, so it cannot race the retention purge. It is reported only together with a change the caller may see: a
        // purge gap followed by hidden changes alone is not answered with 410 (that would let a free sinceSeq probe the tenant's retained floor,
        // which in a quiet tenant is its head, or tell a caller that something it cannot see changed). Without a visible change the page is
        // otherwise answered exactly like a page without a gap; a cursor carries the gap sealed, so the 410 still arrives with the first visible
        // change after it and no visible change is ever skipped silently.
        var items = new List<ExternalCatalogChangeDto>(clampedLimit);
        var scanned = readFrom;
        var lastWindowFull = false;
        for (var window = 0; window < MaxChangeWindowsPerPage && items.Count < clampedLimit; window++)
        {
            var feed = await _changeStore.ReadCatalogChangesAsync(tenantId, scanned, clampedLimit, ct).ConfigureAwait(false);
            purgeGap |= feed.CursorExpired;
            lastWindowFull = false;
            if (feed.Changes.Count == 0)
            {
                break;
            }

            items.AddRange(await FilterVisibleChangesAsync(user, tenantId, feed.Changes, ct).ConfigureAwait(false));
            var lastSeq = feed.Changes[^1].Seq;
            if (feed.Changes.Count < clampedLimit || lastSeq <= scanned)
            {
                break;
            }

            scanned = lastSeq;
            lastWindowFull = true;
        }

        if (purgeGap && items.Count > 0)
        {
            return ExternalCatalogResult.Fail<ExternalCatalogChangesResponseDto>(410, "CURSOR_EXPIRED", CursorExpiredMessage);
        }

        // The checkpoint never moves backwards while a cursor chain is followed: it keeps the highest visible sequence
        // delivered so far, which comes from visible items only.
        string? nextCursor = null;
        if (items.Count > clampedLimit)
        {
            items.RemoveRange(clampedLimit, items.Count - clampedLimit);
        }

        var nextSinceSeq = Math.Max(Math.Max(best, sinceSeq), items.Count == 0 ? 0L : items.Max(static c => c.Seq));
        if (items.Count < clampedLimit && lastWindowFull && scanned > readFrom)
        {
            nextCursor = CatalogChangesCursor.Seal(_cursorKey, tenantId.Value, callerScope, sinceSeq, scanned, nextSinceSeq, now, purgeGap);
        }

        return ExternalCatalogResult.Ok(new ExternalCatalogChangesResponseDto(items, nextSinceSeq, nextCursor));
    }

    private async Task<List<ExternalCatalogChangeDto>> FilterVisibleChangesAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        IReadOnlyList<CatalogChangeRecord> changes,
        CancellationToken ct)
    {
        var allTables = await LoadActiveTablesAsync(ct).ConfigureAwait(false);
        var byObjectId = allTables.ToDictionary(static t => t.Identifier.ToString(), StringComparer.OrdinalIgnoreCase);
        var referencedTables = new List<TableMetadata>(changes.Count);
        foreach (var ch in changes)
        {
            if (byObjectId.TryGetValue(ch.ObjectId, out var referenced))
            {
                referencedTables.Add(referenced);
            }
        }

        var inScopeTables = await FilterInScopeTablesAsync(referencedTables, tenantId, ct).ConfigureAwait(false);
        if (_containerVisibility is not null)
        {
            var protectionsByTable = await ResolveProtectionsAsync(tenantId, inScopeTables, ct).ConfigureAwait(false);
            inScopeTables = await FilterContainerVisibleTablesAsync(user, tenantId, inScopeTables, protectionsByTable, ct).ConfigureAwait(false);
        }

        var visibleActiveIds = inScopeTables.Select(static t => t.Identifier).ToHashSet();
        var visibility = await ResolveCallerVisibilityAsync(user, tenantId, inScopeTables, ct).ConfigureAwait(false);
        ContainerVisibilitySnapshot? removalSnapshot = null;

        var items = new List<ExternalCatalogChangeDto>(changes.Count);
        foreach (var ch in changes)
        {
            var effectiveKind = NormalizeChangeKind(ch.Kind);
            if (byObjectId.TryGetValue(ch.ObjectId, out var table))
            {
                if (!visibleActiveIds.Contains(table.Identifier) || !CanViewHiddenTable(table, visibility))
                {
                    continue;
                }

                items.Add(new ExternalCatalogChangeDto(ch.ObjectId, effectiveKind, ch.Seq, ch.ChangedAt));
                continue;
            }

            if (!string.Equals(effectiveKind, ChangeKindRemoved, StringComparison.Ordinal))
            {
                continue;
            }

            if (TryParseTableIdentifier(ch.ObjectId, out var removedId))
            {
                var inactive = await _metadataRepository.GetTableMetadataAsync(removedId, ct).ConfigureAwait(false);
                if (inactive is not null)
                {
                    if (!await IsTableInTenantScopeAsync(inactive, tenantId, ct).ConfigureAwait(false))
                    {
                        continue;
                    }

                    var inactiveVis = await ResolveCallerVisibilityAsync(user, tenantId, [inactive], ct).ConfigureAwait(false);
                    if (!CanViewHiddenTable(inactive, inactiveVis))
                    {
                        continue;
                    }
                }
            }

            if (_containerVisibility is not null)
            {
                if (_protectionProvider is null || !TryParseTableIdentifier(ch.ObjectId, out var removedTableId))
                {
                    continue;
                }

                removalSnapshot ??= await _containerVisibility.GetAsync(tenantId, user, ct).ConfigureAwait(false);
                if (!removalSnapshot.IsAvailable)
                {
                    continue;
                }

                var removedProt = await _protectionProvider.GetAsync(tenantId, removedTableId, ct).ConfigureAwait(false);
                if (!IsTableVisibleInContainer(removalSnapshot, removedTableId, removedProt))
                {
                    continue;
                }
            }

            items.Add(new ExternalCatalogChangeDto(ch.ObjectId, ChangeKindRemoved, ch.Seq, ch.ChangedAt));
        }

        return items;
    }
}
