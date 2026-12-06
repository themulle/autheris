namespace Autheris.GraphQL.Interceptors;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.GraphQL.Security;
using HotChocolate.Resolvers;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

/// <summary>
/// Per-request collector of the opt-in <c>extensions.autheris.roots</c> facts. Resolvers record the facts of a root that was
/// read successfully; <see cref="DatasetFactsMiddleware"/> turns them into plain response data. A fact entry exists only
/// when the read succeeded and the table is catalog-visible to the caller. <c>rowFilterApplied</c> means "a row filter
/// defined by the data owner or by consent (including per-cell consent) applies to you", not "all rows are returned"; tenant isolation, virtual and
/// mandatory filters are intentionally not reported.
/// </summary>
public sealed class DatasetFactsCollector
{
    public const string ContextKey = "Autheris.DatasetFactsCollector";

    internal const int MaxTags = 64;
    internal const int MaxTagLength = 128;
    internal const int MaxRelations = 200;

    private readonly ConcurrentDictionary<string, RootFacts> _roots = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<TableIdentifier, Lazy<Task<VisibleDataset?>>> _visibility = new();

    internal sealed record VisibleDataset(string Dataset, IReadOnlyList<string> Tags);

    internal sealed record Facts(VisibleDataset Visible, IReadOnlyList<string> RowFilters);

    internal sealed record RelationFacts(string Path, Facts Facts);

    internal sealed record AggregateFacts(int? SuppressedGroupsCount, int MinimumGroupSize, bool MergedIntoOther);

    internal sealed record RootFacts(Facts Facts, bool Truncated, IReadOnlyList<RelationFacts>? Relations, AggregateFacts? Aggregate);

    internal IReadOnlyDictionary<string, RootFacts> Roots => _roots;

    internal static DatasetFactsCollector? From(IResolverContext ctx) =>
        ctx.ContextData.TryGetValue(ContextKey, out var value) ? value as DatasetFactsCollector : null;

    internal static async ValueTask RecordTreeRootAsync(
        IResolverContext ctx,
        IGovernedTreeQueryService tree,
        ClaimsPrincipal? principal,
        TreeQueryNode node,
        string operationId,
        bool truncated)
    {
        var collector = From(ctx);
        if (collector is null)
        {
            return;
        }

        try
        {
            var facts = tree.GetDatasetFacts(principal, node, operationId);
            if (facts.Count == 0 || facts[0].Path.Count != 0)
            {
                return;
            }

            collector.PrefetchVisibility(ctx, principal, facts);
            var root = await collector.ResolveAsync(ctx, principal, facts[0]).ConfigureAwait(false);
            if (root is null)
            {
                return;
            }

            var relations = new List<RelationFacts>();
            for (var i = 1; i < facts.Count && relations.Count < MaxRelations; i++)
            {
                if (await collector.ResolveAsync(ctx, principal, facts[i]).ConfigureAwait(false) is { } relation)
                {
                    relations.Add(new RelationFacts(ctx.ResponseName + "." + string.Join('.', facts[i].Path), relation));
                }
            }

            collector._roots[ctx.ResponseName] = new RootFacts(root, truncated, relations, null);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogSkipped(ctx, ex);
        }
    }

    internal static async ValueTask RecordAggregateRootAsync(IResolverContext ctx, ClaimsPrincipal? principal, Autheris.Application.Analytics.AggregationResult result)
    {
        var collector = From(ctx);
        if (collector is null || result.AccessFacts is not { } facts)
        {
            return;
        }

        try
        {
            if (await collector.ResolveAsync(ctx, principal, facts).ConfigureAwait(false) is not { } root)
            {
                return;
            }

            var aggregate = new AggregateFacts(
                result.SuppressedCountsExposed ? result.SuppressedGroupsCount : null,
                result.MinimumGroupSize,
                result.MergedIntoOther);
            collector._roots[ctx.ResponseName] = new RootFacts(root, result.Truncated, null, aggregate);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogSkipped(ctx, ex);
        }
    }

    private static void LogSkipped(IResolverContext ctx, Exception ex) =>
        ctx.Services.GetService<ILoggerFactory>()?.CreateLogger<DatasetFactsCollector>()
            .LogDebug("Dataset facts skipped for a root: {ExceptionType}", ex.GetType().Name);

    private async ValueTask<Facts?> ResolveAsync(IResolverContext ctx, ClaimsPrincipal? principal, DatasetAccessFacts facts)
    {
        var lazy = _visibility.GetOrAdd(facts.Table, table => new Lazy<Task<VisibleDataset?>>(() => LoadAsync(ctx, principal, table)));
        var visible = await lazy.Value.ConfigureAwait(false);
        return visible is null ? null : new Facts(visible, facts.RowFilterDescriptions);
    }

    /// <summary>
    /// Starts one batched visibility lookup for the distinct tables of a root and its relations that are not cached yet, so a tree
    /// read costs one catalog round-trip per root instead of one per related table. The caller, tenant and channel are the same as
    /// for a single lookup; a table missing from the batch result is invisible.
    /// </summary>
    private void PrefetchVisibility(IResolverContext ctx, ClaimsPrincipal? principal, IReadOnlyList<DatasetAccessFacts> facts)
    {
        List<TableIdentifier>? missing = null;
        var seen = new HashSet<TableIdentifier>(facts.Count);
        foreach (var fact in facts)
        {
            if (seen.Add(fact.Table) && !_visibility.ContainsKey(fact.Table))
            {
                (missing ??= []).Add(fact.Table);
            }
        }

        if (missing is null)
        {
            return;
        }

        var batch = new Lazy<Task<IReadOnlyDictionary<TableIdentifier, VisibleDataset>>>(() => LoadManyAsync(ctx, principal, missing));
        foreach (var table in missing)
        {
            _visibility.TryAdd(table, new Lazy<Task<VisibleDataset?>>(() => PickAsync(batch.Value, table)));
        }
    }

    private static async Task<VisibleDataset?> PickAsync(Task<IReadOnlyDictionary<TableIdentifier, VisibleDataset>> batch, TableIdentifier table) =>
        (await batch.ConfigureAwait(false)).TryGetValue(table, out var visible) ? visible : null;

    private static async Task<VisibleDataset?> LoadAsync(IResolverContext ctx, ClaimsPrincipal? principal, TableIdentifier table) =>
        (await LoadManyAsync(ctx, principal, [table]).ConfigureAwait(false)).TryGetValue(table, out var visible) ? visible : null;

    private static async Task<IReadOnlyDictionary<TableIdentifier, VisibleDataset>> LoadManyAsync(
        IResolverContext ctx,
        ClaimsPrincipal? principal,
        IReadOnlyCollection<TableIdentifier> tables)
    {
        var result = new Dictionary<TableIdentifier, VisibleDataset>();
        var visibility = ctx.Services.GetService<ICatalogVisibilityService>();
        if (visibility is null)
        {
            return result;
        }

        var caller = new CatalogCaller(principal, ResolveTenant(ctx, principal), CatalogChannel.GraphQl);
        var batch = await visibility.FindVisibleManyAsync(caller, tables, ctx.RequestAborted).ConfigureAwait(false);
        foreach (var table in tables)
        {
            if (batch.Rows.TryGetValue(table, out var row))
            {
                result[table] = new VisibleDataset(McpDatasetCatalog.DatasetId(row.Table.Identifier), McpDatasetCatalog.BoundedTags(row.Table, MaxTags, MaxTagLength));
            }
        }

        return result;
    }

    // Same tenant the governed tree read decided access with (the principal's tenant claim); the HTTP context is only a fallback.
    private static TenantId ResolveTenant(IResolverContext ctx, ClaimsPrincipal? principal)
    {
        var tenant = principal.GetTenantId();
        return string.IsNullOrWhiteSpace(tenant.Value)
            ? GraphQlCallerPrincipal.ResolveContextTenantId(ctx, ctx.Services.GetService<IHttpContextAccessor>())
            : tenant;
    }
}
