namespace Autheris.Application.OData;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Domain.Common;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;

/// <summary>
/// The entity set names of <c>@odata.context</c>: the principal-independent name index of the catalog version and the per-caller name of
/// a table whose base name collides with other catalog tables.
/// </summary>
public sealed partial class ODataHandler
{
    /// <summary>
    /// The entity set name <c>$metadata</c> shows <paramref name="principal"/> for <paramref name="table"/>, for <c>@odata.context</c>.
    /// A table whose name never depends on another catalog table keeps its base name without further work. For a table that shares a
    /// candidate name with other tables, the name is computed over the members of that group the caller passes the metadata rules for,
    /// which gives the same name as the full authorized set without reading the catalog per query.
    /// </summary>
    private async Task<string> EntitySetNameForAsync(ClaimsPrincipal? principal, TableIdentifier table, CancellationToken ct)
    {
        var baseName = ODataEntityNames.BaseName(table);
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return baseName;
        }

        ODataEntityNameIndex index;
        try
        {
            index = await GetEntityNameIndexAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Could not build the OData entity name index; the context of {Table} uses its base name.", table);
            return baseName;
        }

        if (!index.TryGetGroup(table, out var group))
        {
            return baseName;
        }

        // Group members the caller can never see (another tenant's domain, a foreign virtual table, a hidden transport) are dropped
        // before any decision, so they cost no decision call: a table left alone among the candidates keeps its base name.
        var candidates = CandidateTablesFor(principal, group);
        if (candidates.Count < 2)
        {
            return baseName;
        }

        var visible = new List<Autheris.Domain.Model.TableMetadata>(candidates.Count);
        foreach (var member in candidates)
        {
            if ((await AuthorizeForMetadataAsync(principal, member, ct).ConfigureAwait(false)).Visible is { } allowed)
            {
                visible.Add(allowed);
            }
        }

        return ODataEntityNames.For(visible).NameOf(table) ?? baseName;
    }

    /// <summary>
    /// The principal-independent entity name index of the current catalog version. One catalog read per catalog version serves every
    /// caller; a cold entry is rebuilt with the same content, so the names never depend on the cache state. Concurrent cold callers of
    /// one version share a single build (each caller only stops waiting when it is cancelled), and an index in use stays cached while
    /// its version is current instead of being rebuilt on a fixed interval.
    /// </summary>
    private async Task<ODataEntityNameIndex> GetEntityNameIndexAsync(CancellationToken ct)
    {
        var version = await _versionProvider.GetCatalogVersionAsync(ct).ConfigureAwait(false);
        var cacheKey = $"odata:names:s{version.StructureVersion}:c{version.ContentVersion}";
        if (_memoryCache.TryGetValue(cacheKey, out ODataEntityNameIndex? cached) && cached != null)
        {
            return cached;
        }

        var inFlight = EntityNameIndexBuilds.GetValue(_memoryCache, static _ => new ConcurrentDictionary<string, Lazy<Task<ODataEntityNameIndex>>>(StringComparer.Ordinal));
        var build = inFlight.GetOrAdd(
            cacheKey,
            key => new Lazy<Task<ODataEntityNameIndex>>(() => BuildEntityNameIndexAsync(key, inFlight), LazyThreadSafetyMode.ExecutionAndPublication));
        return await build.Value.WaitAsync(ct).ConfigureAwait(false);
    }

    // The builds in flight per memory cache (the cache is the scope the index is shared in; the handler itself is scoped).
    private static readonly ConditionalWeakTable<IMemoryCache, ConcurrentDictionary<string, Lazy<Task<ODataEntityNameIndex>>>> EntityNameIndexBuilds = new();

    private async Task<ODataEntityNameIndex> BuildEntityNameIndexAsync(string cacheKey, ConcurrentDictionary<string, Lazy<Task<ODataEntityNameIndex>>> inFlight)
    {
        try
        {
            if (_memoryCache.TryGetValue(cacheKey, out ODataEntityNameIndex? cached) && cached != null)
            {
                return cached;
            }

            // The shared build is detached from the caller that started it, so its cancellation never fails the other waiters.
            var allTables = await CatalogTablePageReader.ReadAllAsync(
                _metadataRepo,
                new CatalogTableQuery(IncludeInactive: false),
                static t => t.Table.IsActive,
                ct: CancellationToken.None).ConfigureAwait(false);
            var index = ODataEntityNameIndex.For(allTables);
            _memoryCache.Set(cacheKey, index, new MemoryCacheEntryOptions
            {
                SlidingExpiration = EntityNameIndexIdleLifetime,
                Size = 256L + index.GroupedTableCount * 1024L
            });

            return index;
        }
        finally
        {
            inFlight.TryRemove(cacheKey, out _);
        }
    }
}
