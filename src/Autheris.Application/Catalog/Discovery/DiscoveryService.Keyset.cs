namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class DiscoveryService
{
    public async ValueTask<DiscoveryKeysetPage> ListKeysetAsync(
        DiscoveryKeysetQuery query,
        CatalogCaller caller,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(caller);
        ct.ThrowIfCancellationRequested();

        var sid = await DiscoveryCallerGate.EnsureAllowedAsync(
            caller, _discoveryOptions, _gatewayOptions, _rateLimiter, ct).ConfigureAwait(false);

        if (_metadataRepository is null || _decisionPoint is null || _consentRepository is null)
        {
            RecordFailure("Required discovery dependency missing.");
            return new DiscoveryKeysetPage([], query.CountTotal ? 0 : null, null);
        }

        return await ListKeysetCoreAsync(query, caller, sid, ct).ConfigureAwait(false);
    }

    private async ValueTask<DiscoveryKeysetPage> ListKeysetCoreAsync(DiscoveryKeysetQuery query, CatalogCaller caller, Sid sid, CancellationToken ct)
    {
        try
        {
            var scopeKey = BuildScopeMemoKey(sid, caller);
            var searchText = string.IsNullOrWhiteSpace(query.Search) ? null : query.Search.Trim();
            var orderByRelevance = query.OrderByRelevance && searchText is not null;

            var preSearch = await LoadPreSearchTablesAsync(
                caller,
                sid,
                scopeKey,
                query.Domain,
                query.Schema,
                query.Kind,
                query.Tag,
                query.ProtectionClass,
                query.Access,
                query.MetadataPredicate,
                ct).ConfigureAwait(false);

            var first = Math.Clamp(query.First <= 0 ? 50 : query.First, 1, MaxPageSize);
            var hasPostFilter = query.ProjectedPredicate is not null;
            List<TableMetadata> candidates;
            int startIndex;
            if (orderByRelevance)
            {
                var ranking = await RankBySearchRelevanceAsync(
                    caller, sid, scopeKey, preSearch, searchText!, TrimOrNull(query.Domain), query.Mode, query.Language, ct).ConfigureAwait(false);
                // A projected filter (owner, pii) walks every match, so it needs the whole order.
                (candidates, startIndex) = await ResolveRelevanceStartAsync(
                    ranking, query.AfterKey, hasPostFilter ? int.MaxValue : first, ct).ConfigureAwait(false);
                if (!hasPostFilter)
                {
                    return await CompleteRelevancePageAsync(query, caller, sid, scopeKey, searchText, ranking, candidates, startIndex, first, ct)
                        .ConfigureAwait(false);
                }
            }
            else
            {
                candidates = searchText is null
                    ? preSearch
                    : await FilterAndRankBySearchAsync(
                        caller, sid, scopeKey, preSearch, searchText, TrimOrNull(query.Domain), query.Mode, query.Language, orderByRelevance: false, ct)
                        .ConfigureAwait(false);
                candidates.Sort(static (a, b) => CompareTableKeys(a.Identifier, b.Identifier));
                startIndex = string.IsNullOrEmpty(query.AfterKey)
                    ? 0
                    : FindFirstIndexAfter(candidates, query.AfterKey);
            }

            List<DiscoveryKeysetItem> pageItems;
            int? totalCount;
            bool hasMore;

            if (!hasPostFilter)
            {
                totalCount = query.CountTotal ? candidates.Count : null;
                var takeCount = Math.Min(first, Math.Max(0, candidates.Count - startIndex));
                hasMore = startIndex + takeCount < candidates.Count;
                pageItems = new List<DiscoveryKeysetItem>(takeCount);
                if (takeCount > 0)
                {
                    var slice = candidates.GetRange(startIndex, takeCount);
                    var projected = await ResolveObjectsBatchAsync(
                        caller, sid, scopeKey, slice, query.Language, ct).ConfigureAwait(false);
                    for (var i = 0; i < projected.Count; i++)
                    {
                        pageItems.Add(new DiscoveryKeysetItem(projected[i], slice[i], TryGetMemoizedProtection(caller.Tenant, slice[i].Identifier)));
                    }
                }
            }
            else if (query.CountTotal)
            {
                (pageItems, hasMore, var exactCount) = await FillAndCountWithPostFilterAsync(
                    caller, sid, scopeKey, candidates, startIndex, first, query.Language, searchText, query.ProjectedPredicate, ct).ConfigureAwait(false);
                totalCount = exactCount;
            }
            else
            {
                (pageItems, hasMore) = await FillWindowWithPostFilterAsync(
                    caller, sid, scopeKey, candidates, startIndex, first, query.Language, searchText, query.ProjectedPredicate, ct).ConfigureAwait(false);
                totalCount = null;
            }

            if (query.Access is { } listedAccess && ContradictsCachedView(scopeKey, listedAccess, pageItems.Select(static i => i.Object)))
            {
                return await ListKeysetCoreAsync(query, caller, sid, ct).ConfigureAwait(false);
            }

            var nextKey = hasMore && pageItems.Count > 0
                ? pageItems[^1].Table.Identifier.ToString()
                : null;

            await WriteKeysetDiscoveryAuditAsync(
                caller.Tenant, sid, query, pageItems, searchText, ct).ConfigureAwait(false);

            return new DiscoveryKeysetPage(pageItems, totalCount, nextKey);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (DiscoveryStatusException)
        {
            throw;
        }
        catch (Exception ex)
        {
            RecordFailure(ex, "Discovery ListKeysetAsync failed closed.");
            return new DiscoveryKeysetPage([], query.CountTotal ? 0 : null, null);
        }
    }

    internal static int CompareTableKeys(string a, string b)
    {
        var cmp = StringComparer.OrdinalIgnoreCase.Compare(a, b);
        return cmp != 0 ? cmp : StringComparer.Ordinal.Compare(a, b);
    }

    internal static int CompareTableKeys(TableIdentifier a, TableIdentifier b)
    {
        var cmp = CompareKeyCore(a, true, b, default, StringComparison.OrdinalIgnoreCase);
        return cmp != 0 ? cmp : CompareKeyCore(a, true, b, default, StringComparison.Ordinal);
    }

    internal static int CompareTableKey(TableIdentifier a, ReadOnlySpan<char> key)
    {
        var cmp = CompareKeyCore(a, false, default, key, StringComparison.OrdinalIgnoreCase);
        return cmp != 0 ? cmp : CompareKeyCore(a, false, default, key, StringComparison.Ordinal);
    }

    internal static bool EqualsTableKey(TableIdentifier id, ReadOnlySpan<char> key)
    {
        var d = id.Domain.Length;
        var s = id.Schema.Length;
        return key.Length == d + 1 + s + 1 + id.TableName.Length
            && key[..d].Equals(id.Domain, StringComparison.OrdinalIgnoreCase)
            && key[d] == '.'
            && key.Slice(d + 1, s).Equals(id.Schema, StringComparison.OrdinalIgnoreCase)
            && key[d + 1 + s] == '.'
            && key[(d + 2 + s)..].Equals(id.TableName, StringComparison.OrdinalIgnoreCase);
    }

    private static int CompareKeyCore(
        TableIdentifier a,
        bool rightIsIdentifier,
        TableIdentifier b,
        ReadOnlySpan<char> rightSpan,
        StringComparison comparison)
    {
        int segA = 0, offA = 0, segB = 0, offB = 0;
        var bLimit = rightIsIdentifier ? 4 : 0;
        while (true)
        {
            var spanA = AdvanceSegment(a, ref segA, ref offA);
            var spanB = rightIsIdentifier
                ? AdvanceSegment(b, ref segB, ref offB)
                : (segB == 0 && offB < rightSpan.Length ? rightSpan : AdvanceSingle(ref segB));

            if (segA > 4 || segB > bLimit)
            {
                return segA > 4 && segB > bLimit ? 0 : segA > 4 ? -1 : 1;
            }

            var sliceA = spanA[offA..];
            var sliceB = spanB[offB..];
            var len = Math.Min(sliceA.Length, sliceB.Length);
            var cmp = sliceA[..len].CompareTo(sliceB[..len], comparison);
            if (cmp != 0)
            {
                return cmp;
            }

            offA += len;
            offB += len;
        }
    }

    private static ReadOnlySpan<char> AdvanceSingle(ref int seg)
    {
        seg = 1;
        return ReadOnlySpan<char>.Empty;
    }

    private static ReadOnlySpan<char> AdvanceSegment(TableIdentifier id, ref int seg, ref int off)
    {
        while (seg <= 4)
        {
            ReadOnlySpan<char> span = seg switch { 0 => id.Domain, 1 => ".", 2 => id.Schema, 3 => ".", _ => id.TableName };
            if (off < span.Length)
            {
                return span;
            }

            seg++;
            off = 0;
        }

        return ReadOnlySpan<char>.Empty;
    }

    internal static int FindFirstIndexAfter(List<TableMetadata> sorted, string afterKey)
    {
        var afterSpan = afterKey.AsSpan();
        int lo = 0, hi = sorted.Count;
        while (lo < hi)
        {
            var mid = lo + ((hi - lo) >> 1);
            if (CompareTableKey(sorted[mid].Identifier, afterSpan) <= 0) lo = mid + 1;
            else hi = mid;
        }

        return lo;
    }

    private async Task<List<TableMetadata>> LoadPreFilteredTablesAsync(
        CatalogCaller caller,
        Sid sid,
        ScopeMemoKey scopeKey,
        string? domain,
        string? schema,
        DiscoveryObjectKind? kind,
        string? tag,
        string? protectionClass,
        string? search,
        string? mode,
        string? language,
        bool orderByRelevance,
        DiscoveryAccessState? access,
        Func<TableMetadata, bool>? metadataPredicate,
        CancellationToken ct)
    {
        var matched = await LoadPreSearchTablesAsync(
            caller, sid, scopeKey, domain, schema, kind, tag, protectionClass, access, metadataPredicate, ct).ConfigureAwait(false);
        var trimmedSearch = TrimOrNull(search);
        if (trimmedSearch is not null)
        {
            matched = await FilterAndRankBySearchAsync(
                caller, sid, scopeKey, matched, trimmedSearch, TrimOrNull(domain), mode, language, orderByRelevance, ct).ConfigureAwait(false);
        }

        return matched;
    }

    private static string? TrimOrNull(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    /// <summary>The caller-visible tables after every filter except the search text.</summary>
    private async Task<List<TableMetadata>> LoadPreSearchTablesAsync(
        CatalogCaller caller,
        Sid sid,
        ScopeMemoKey scopeKey,
        string? domain,
        string? schema,
        DiscoveryObjectKind? kind,
        string? tag,
        string? protectionClass,
        DiscoveryAccessState? access,
        Func<TableMetadata, bool>? metadataPredicate,
        CancellationToken ct)
    {
        var trimmedDomain = string.IsNullOrWhiteSpace(domain) ? null : domain.Trim();
        var trimmedSchema = string.IsNullOrWhiteSpace(schema) ? null : schema.Trim();
        var scoped = await LoadScopedCatalogAsync(caller, sid, scopeKey, trimmedDomain, trimmedSchema, ct).ConfigureAwait(false);
        var trimmedTag = string.IsNullOrWhiteSpace(tag) ? null : tag.Trim();
        var trimmedClass = string.IsNullOrWhiteSpace(protectionClass) ? null : protectionClass.Trim();

        IReadOnlyDictionary<TableIdentifier, EffectiveProtection>? batchProtections = null;
        if (trimmedClass is not null && _protectionProvider is not null && scoped.VisibleTables.Count > 0)
        {
            batchProtections = await _protectionProvider.ResolveManyAsync(caller.Tenant, scoped.VisibleTables, ct).ConfigureAwait(false);
        }

        IReadOnlyDictionary<TableIdentifier, ResolvedProductOrigin>? productOrigins = null;
        IReadOnlyDictionary<TableIdentifier, IReadOnlyList<TableIdentifier>>? semanticOrigins = null;
        if ((trimmedDomain is not null || trimmedSchema is not null) && scoped.VisibleTables.Count > 0)
        {
            productOrigins = await ProductOriginResolver
                .ResolveBatchAsync(scoped.VisibleTables, caller.Tenant, _procedureRegistry, _productRepository, CreateOriginVisibility(caller, sid, scopeKey), ct)
                .ConfigureAwait(false);
            semanticOrigins = await Semantic.SemanticOriginResolver
                .ResolveBatchAsync(scoped.VisibleTables, caller.Tenant, CreateOriginVisibility(caller, sid, scopeKey), _semanticCatalog, _metadataRepository, _productRepository, ct)
                .ConfigureAwait(false);
        }

        var matched = new List<TableMetadata>(scoped.VisibleTables.Count);
        foreach (var table in scoped.VisibleTables)
        {
            if ((trimmedDomain is not null || trimmedSchema is not null) &&
                !MatchesOriginDomainAndSchema(table, trimmedDomain, trimmedSchema, productOrigins, semanticOrigins))
            {
                continue;
            }

            if (kind is { } k && table.Table.ObjectKind != k)
            {
                continue;
            }

            if (trimmedTag is not null && !HasEffectiveTag(table, trimmedTag))
            {
                continue;
            }

            if (trimmedClass is not null)
            {
                var resolved = _protectionProvider is null
                    ? null
                    : batchProtections is not null && batchProtections.TryGetValue(table.Identifier, out var batchProtection)
                        ? batchProtection
                        : await _protectionProvider.GetAsync(caller.Tenant, table.Identifier, ct).ConfigureAwait(false);
                var tableClass = (resolved?.TableClass ?? Autheris.Domain.Security.ProtectionClass.Confidential).ToCanonicalName();
                if (!string.Equals(tableClass, trimmedClass, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
            }

            if (metadataPredicate is not null && !metadataPredicate(table))
            {
                continue;
            }

            matched.Add(table);
        }

        if (access is { } wantedAccess)
        {
            var view = await LoadAccessViewAsync(caller, sid, scopeKey, matched, wantedAccess, ct).ConfigureAwait(false);
            matched = matched.FindAll(t => view.StateOf(t.Identifier) == wantedAccess);
        }

        return matched;
    }

    /// <summary>
    /// The resolved prefix of a relevance order and the index after <paramref name="afterKey"/> in it. The prefix reaches at least
    /// <paramref name="first"/> tables past that index, or is the whole order. An unknown key starts past the end, as before.
    /// </summary>
    private static async Task<(List<TableMetadata> Prefix, int StartIndex)> ResolveRelevanceStartAsync(
        RelevanceRanking ranking,
        string? afterKey,
        int first,
        CancellationToken ct)
    {
        if (string.IsNullOrEmpty(afterKey))
        {
            return (await ranking.GetPrefixAsync(first, ct).ConfigureAwait(false), 0);
        }

        if (!ranking.Contains(afterKey.AsSpan()))
        {
            return ([], ranking.Count);
        }

        var length = 0;
        while (true)
        {
            length = length > int.MaxValue - first ? int.MaxValue : length + first;
            var prefix = await ranking.GetPrefixAsync(length, ct).ConfigureAwait(false);
            for (var i = 0; i < prefix.Count; i++)
            {
                if (EqualsTableKey(prefix[i].Identifier, afterKey.AsSpan()))
                {
                    var startIndex = i + 1;
                    return startIndex + first <= prefix.Count || prefix.Count == ranking.Count
                        ? (prefix, startIndex)
                        : (await ranking.GetPrefixAsync(startIndex + first, ct).ConfigureAwait(false), startIndex);
                }
            }

            if (prefix.Count == ranking.Count)
            {
                return (prefix, ranking.Count);
            }

            length = Math.Max(length, prefix.Count);
        }
    }

    /// <summary>One relevance page without a projected filter: the count is the ranking's, only the page tables are projected for it.</summary>
    private async Task<DiscoveryKeysetPage> CompleteRelevancePageAsync(
        DiscoveryKeysetQuery query,
        CatalogCaller caller,
        Sid sid,
        ScopeMemoKey scopeKey,
        string? searchText,
        RelevanceRanking ranking,
        List<TableMetadata> prefix,
        int startIndex,
        int first,
        CancellationToken ct)
    {
        var takeCount = Math.Min(first, Math.Max(0, Math.Min(prefix.Count, ranking.Count) - startIndex));
        var hasMore = startIndex + takeCount < ranking.Count;
        var pageItems = new List<DiscoveryKeysetItem>(takeCount);
        if (takeCount > 0)
        {
            var slice = prefix.GetRange(startIndex, takeCount);
            var projected = await ResolveObjectsBatchAsync(caller, sid, scopeKey, slice, query.Language, ct).ConfigureAwait(false);
            for (var i = 0; i < projected.Count; i++)
            {
                pageItems.Add(new DiscoveryKeysetItem(projected[i], slice[i], TryGetMemoizedProtection(caller.Tenant, slice[i].Identifier)));
            }
        }

        if (query.Access is { } listedAccess && ContradictsCachedView(scopeKey, listedAccess, pageItems.Select(static i => i.Object)))
        {
            return await ListKeysetCoreAsync(query, caller, sid, ct).ConfigureAwait(false);
        }

        var nextKey = hasMore && pageItems.Count > 0
            ? pageItems[^1].Table.Identifier.ToString()
            : null;

        await WriteKeysetDiscoveryAuditAsync(caller.Tenant, sid, query, pageItems, searchText, ct).ConfigureAwait(false);
        return new DiscoveryKeysetPage(pageItems, query.CountTotal ? ranking.Count : null, nextKey);
    }

    private async Task<(List<DiscoveryKeysetItem> PageItems, bool HasMore, int TotalCount)> FillAndCountWithPostFilterAsync(
        CatalogCaller caller,
        Sid sid,
        ScopeMemoKey scopeKey,
        List<TableMetadata> candidates,
        int startIndex,
        int first,
        string? language,
        string? searchText,
        Func<DiscoveryObject, bool>? projectedPredicate,
        CancellationToken ct)
    {
        var pageItems = new List<DiscoveryKeysetItem>(first);
        var hasMore = false;
        var totalCount = 0;

        for (var offset = 0; offset < candidates.Count; offset += MaxPageSize)
        {
            var chunkLen = Math.Min(MaxPageSize, candidates.Count - offset);
            var batch = candidates.GetRange(offset, chunkLen);
            var projected = await ResolveObjectsBatchAsync(caller, sid, scopeKey, batch, language, ct).ConfigureAwait(false);
            if (projected.Count != batch.Count)
            {
                throw new InvalidOperationException("Discovery projection returned a mismatched object count.");
            }

            for (var i = 0; i < batch.Count; i++)
            {
                if (!MatchesPostProjection(batch[i], projected[i], searchText, projectedPredicate))
                {
                    continue;
                }

                totalCount++;
                if (offset + i < startIndex)
                {
                    continue;
                }

                if (pageItems.Count < first)
                {
                    pageItems.Add(new DiscoveryKeysetItem(projected[i], batch[i], TryGetMemoizedProtection(caller.Tenant, batch[i].Identifier)));
                }
                else
                {
                    hasMore = true;
                }
            }
        }

        return (pageItems, hasMore, totalCount);
    }

    private async Task<(List<DiscoveryKeysetItem> PageItems, bool HasMore)> FillWindowWithPostFilterAsync(
        CatalogCaller caller,
        Sid sid,
        ScopeMemoKey scopeKey,
        List<TableMetadata> candidates,
        int startIndex,
        int first,
        string? language,
        string? searchText,
        Func<DiscoveryObject, bool>? projectedPredicate,
        CancellationToken ct)
    {
        var windowSize = Math.Min(first + 1, MaxPageSize);
        var collected = new List<DiscoveryKeysetItem>(first + 1);

        for (var offset = startIndex; offset < candidates.Count && collected.Count < first + 1; offset += windowSize)
        {
            var chunkLen = Math.Min(windowSize, candidates.Count - offset);
            var window = candidates.GetRange(offset, chunkLen);
            var projected = await ResolveObjectsBatchAsync(caller, sid, scopeKey, window, language, ct).ConfigureAwait(false);
            if (projected.Count != window.Count)
            {
                throw new InvalidOperationException("Discovery projection returned a mismatched object count.");
            }

            for (var i = 0; i < window.Count; i++)
            {
                if (!MatchesPostProjection(window[i], projected[i], searchText, projectedPredicate))
                {
                    continue;
                }

                collected.Add(new DiscoveryKeysetItem(projected[i], window[i], TryGetMemoizedProtection(caller.Tenant, window[i].Identifier)));
                if (collected.Count >= first + 1)
                {
                    break;
                }
            }
        }

        var hasMore = collected.Count > first;
        var pageItems = hasMore ? collected.GetRange(0, first) : collected;
        return (pageItems, hasMore);
    }

    private static bool MatchesPostProjection(
        TableMetadata table,
        DiscoveryObject projected,
        string? searchText,
        Func<DiscoveryObject, bool>? projectedPredicate)
    {
        if (searchText is not null && !DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, projected, searchText))
        {
            return false;
        }

        return projectedPredicate is null || projectedPredicate(projected);
    }

    private async Task WriteKeysetDiscoveryAuditAsync(
        TenantId tenant,
        Sid actorSid,
        DiscoveryKeysetQuery query,
        IReadOnlyList<DiscoveryKeysetItem> items,
        string? searchText,
        CancellationToken ct)
    {
        if (_auditWriter is null)
        {
            return;
        }

        var objectIds = items
            .Select(static item => $"{item.Object.Domain}.{item.Object.Schema}.{item.Object.Name}")
            .ToList();

        var appliedFilters = CollectAppliedFilterNames(query, searchText);
        var queryHash = searchText is null ? null : ComputeQueryHash(searchText);

        var entry = new AuditLogEntry
        {
            TenantId = tenant,
            OccurredAt = _timeProvider.GetUtcNow(),
            ActorSid = actorSid,
            EventType = AuditEventTypes.CatalogRead,
            TargetTable = objectIds.Count == 1 ? objectIds[0] : "*",
            Decision = "ALLOW",
            DetailsJson = JsonSerializer.Serialize(new
            {
                surface = SurfaceName(query.Surface),
                objectCount = items.Count,
                objectIds,
                appliedFilters,
                queryHash,
                tenant = tenant.Value
            })
        };

        await _auditWriter.RecordAsync(entry, ct).ConfigureAwait(false);
    }

    private static List<string> CollectAppliedFilterNames(DiscoveryKeysetQuery query, string? searchText)
    {
        var names = new List<string>();
        if (!string.IsNullOrWhiteSpace(query.Domain)) names.Add("domain");
        if (!string.IsNullOrWhiteSpace(query.Schema)) names.Add("schema");
        if (query.Kind.HasValue) names.Add("kind");
        if (!string.IsNullOrWhiteSpace(query.Tag)) names.Add("tag");
        if (!string.IsNullOrWhiteSpace(query.ProtectionClass)) names.Add("protectionClass");
        if (query.Access.HasValue) names.Add("accessStatus");
        if (searchText is not null) names.Add("q");
        if (!string.IsNullOrEmpty(query.AfterKey)) names.Add("cursor");

        if (query.AppliedFilterNames is { Count: > 0 })
        {
            foreach (var extra in query.AppliedFilterNames)
            {
                if (!string.IsNullOrWhiteSpace(extra) && !names.Contains(extra, StringComparer.OrdinalIgnoreCase))
                {
                    names.Add(extra);
                }
            }
        }

        return names;
    }
}
