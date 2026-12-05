using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Application.Sql.Tree;

/// <summary>Governance container of a dataset reported in <c>datasetFacts</c>, matching the catalog container shape.</summary>
public sealed record SqlDatasetFactContainer(string Kind, Guid Id);

/// <summary>One table a read statement used, as the caller may learn about it: dataset id, tags, fixed row-filter text, container and optional origin.</summary>
public sealed record SqlDatasetFact(
    string Dataset,
    IReadOnlyList<string> Tags,
    bool RowFilterApplied,
    IReadOnlyList<string> RowFilters,
    SqlDatasetFactContainer? Container = null,
    DiscoveryObjectOrigin? Origin = null,
    IReadOnlyList<DiscoveryObjectOrigin>? Origins = null);

/// <summary>Optional dependencies used to enrich visible <see cref="SqlDatasetFact"/> entries with governance containers and physical origins.</summary>
public sealed record SqlDatasetFactsContext(
    IProtectionSnapshotProvider? ProtectionProvider = null,
    IProcedureRegistry? ProcedureRegistry = null,
    IDataProductRepository? ProductRepository = null,
    ISemanticCatalogService? SemanticCatalog = null,
    ITableMetadataRepository? MetadataRepository = null);

/// <summary>
/// Opt-in facts of a WebSQL read, with the same rules as the GraphQL <c>extensions.autheris.roots</c>: only tables the caller
/// can see in the catalog of the channel get an entry (an invisible table is left out, never named), descriptions are the
/// fixed constants shared with <c>describe_my_access</c>, and neither the statement nor any parameter or value is echoed.
/// <c>RowFilterApplied</c> means "a row filter defined by the data owner or by consent applies to you", not "all rows are
/// returned"; tenant isolation, virtual and mandatory filters are intentionally not reported.
/// </summary>
public static class SqlDatasetFacts
{
    public const int MaxTables = 64;
    internal const int MaxTags = 64;
    internal const int MaxTagLength = 128;

    /// <summary>Resolves the facts; any failure yields no facts (fail closed), cancellation propagates.</summary>
    public static Task<IReadOnlyList<SqlDatasetFact>> ResolveAsync(
        ICatalogVisibilityService? visibility,
        CatalogCaller caller,
        IReadOnlyList<DatasetAccessFacts>? facts,
        CancellationToken ct) =>
        ResolveAsync(visibility, caller, facts, context: null, ct);

    /// <summary>Resolves the facts with optional governance container and origin metadata; any visibility failure yields no facts (fail closed), cancellation propagates.</summary>
    public static async Task<IReadOnlyList<SqlDatasetFact>> ResolveAsync(
        ICatalogVisibilityService? visibility,
        CatalogCaller caller,
        IReadOnlyList<DatasetAccessFacts>? facts,
        SqlDatasetFactsContext? context,
        CancellationToken ct = default)
    {
        if (visibility is null || facts is not { Count: > 0 })
        {
            return [];
        }

        try
        {
            var tables = facts.Select(f => f.Table).Distinct().Take(MaxTables).ToList();
            var batch = await visibility.FindVisibleManyAsync(caller, tables, ct).ConfigureAwait(false);
            var visibleEntries = new List<(DatasetAccessFacts Fact, TableMetadata Table)>();
            var seen = new HashSet<TableIdentifier>();
            foreach (var fact in facts)
            {
                if (visibleEntries.Count >= MaxTables || !seen.Add(fact.Table) || !batch.Rows.TryGetValue(fact.Table, out var row))
                {
                    continue;
                }

                visibleEntries.Add((fact, row.Table));
            }

            if (visibleEntries.Count == 0)
            {
                return [];
            }

            var visibleTables = visibleEntries.Select(static x => x.Table).ToList();
            var containers = await ResolveContainersAsync(context?.ProtectionProvider, caller.Tenant, visibleTables, ct).ConfigureAwait(false);
            var origins = await ResolveOriginsAsync(context, visibility, caller, visibleTables, ct).ConfigureAwait(false);

            var result = new List<SqlDatasetFact>(visibleEntries.Count);
            foreach (var (fact, table) in visibleEntries)
            {
                containers.TryGetValue(table.Identifier, out var container);
                origins.TryGetValue(table.Identifier, out var resolvedOrigin);
                result.Add(new SqlDatasetFact(
                    McpDatasetCatalog.DatasetId(table.Identifier),
                    McpDatasetCatalog.BoundedTags(table, MaxTags, MaxTagLength),
                    fact.RowFilterApplied,
                    fact.RowFilterDescriptions.Distinct(StringComparer.Ordinal).Take(2).ToList(),
                    container,
                    resolvedOrigin.Origin,
                    resolvedOrigin.Origins));
            }

            return result;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            return [];
        }
    }

    private static async Task<Dictionary<TableIdentifier, SqlDatasetFactContainer>> ResolveContainersAsync(
        IProtectionSnapshotProvider? protectionProvider,
        TenantId tenant,
        IReadOnlyList<TableMetadata> visibleTables,
        CancellationToken ct)
    {
        var result = new Dictionary<TableIdentifier, SqlDatasetFactContainer>();
        if (protectionProvider is null || visibleTables.Count == 0)
        {
            return result;
        }

        IReadOnlyDictionary<TableIdentifier, EffectiveProtection>? batch = null;
        try
        {
            batch = await protectionProvider.ResolveManyAsync(tenant, visibleTables, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            batch = null;
        }

        foreach (var table in visibleTables)
        {
            EffectiveProtection? protection = null;
            if (batch is not null && batch.TryGetValue(table.Identifier, out var batchProtection))
            {
                protection = batchProtection;
            }
            else
            {
                try
                {
                    protection = await protectionProvider.GetAsync(tenant, table.Identifier, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception)
                {
                    protection = null;
                }
            }

            if (protection is not null && protection.Container.Id != Guid.Empty)
            {
                var kind = protection.Container.Kind.ToString();
                if (!string.IsNullOrWhiteSpace(kind))
                {
                    result[table.Identifier] = new SqlDatasetFactContainer(kind, protection.Container.Id);
                }
            }
        }

        return result;
    }

    private static async Task<Dictionary<TableIdentifier, (DiscoveryObjectOrigin? Origin, IReadOnlyList<DiscoveryObjectOrigin>? Origins)>> ResolveOriginsAsync(
        SqlDatasetFactsContext? context,
        ICatalogVisibilityService visibility,
        CatalogCaller caller,
        IReadOnlyList<TableMetadata> visibleTables,
        CancellationToken ct)
    {
        var tenant = caller.Tenant;
        var originVisibility = OriginVisibility.FromProbe(async (candidates, token) =>
        {
            var batch = await visibility.FindVisibleManyAsync(caller, candidates, token).ConfigureAwait(false);
            var visible = new HashSet<TableIdentifier>();
            if (batch.IsAuthoritative)
            {
                foreach (var (id, row) in batch.Rows)
                {
                    if (!row.Table.Table.DiscoveryHidden)
                    {
                        visible.Add(id);
                    }
                }
            }

            return (IReadOnlySet<TableIdentifier>)visible;
        });
        var result = new Dictionary<TableIdentifier, (DiscoveryObjectOrigin? Origin, IReadOnlyList<DiscoveryObjectOrigin>? Origins)>();
        if (context is null || visibleTables.Count == 0)
        {
            return result;
        }

        if ((context.ProcedureRegistry is not null || context.ProductRepository is not null) &&
            visibleTables.Any(static t => ProductSource.IsProductSource(t.Identifier.Domain)))
        {
            try
            {
                var productOrigins = await ProductOriginResolver
                    .ResolveBatchAsync(visibleTables, tenant, context.ProcedureRegistry, context.ProductRepository, originVisibility, ct)
                    .ConfigureAwait(false);
                foreach (var (id, resolved) in productOrigins)
                {
                    if (resolved.Origin is not null || resolved.Origins is { Count: > 0 })
                    {
                        result[id] = (resolved.Origin, resolved.Origins);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception)
            {
                // Best-effort metadata: never fail or suppress visible dataset facts.
            }
        }

        if ((context.SemanticCatalog is not null || context.MetadataRepository is not null || context.ProductRepository is not null) &&
            visibleTables.Any(static t => t.Table.ObjectKind == DiscoveryObjectKind.SemanticModel || SemanticVirtualTables.IsVirtualTable(t)))
        {
            try
            {
                var semanticOrigins = await SemanticOriginResolver
                    .ResolveBatchAsync(visibleTables, tenant, originVisibility, context.SemanticCatalog, context.MetadataRepository, context.ProductRepository, ct)
                    .ConfigureAwait(false);
                foreach (var (id, baseTables) in semanticOrigins)
                {
                    if (baseTables.Count == 0)
                    {
                        continue;
                    }

                    var first = new DiscoveryObjectOrigin(baseTables[0].Domain, baseTables[0].Schema, baseTables[0].TableName);
                    IReadOnlyList<DiscoveryObjectOrigin>? multi = baseTables.Count > 1
                        ? baseTables.Select(static o => new DiscoveryObjectOrigin(o.Domain, o.Schema, o.TableName)).ToList()
                        : null;
                    result[id] = (first, multi);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception)
            {
                // Best-effort metadata: never fail or suppress visible dataset facts.
            }
        }

        return result;
    }

    /// <summary>The response object: <c>{ truncated, tables: [{ dataset, tags, rowFilterApplied, rowFilters: [{ description }], container?, origin?, origins? }] }</c>.</summary>
    public static IReadOnlyDictionary<string, object?> ToResponse(IReadOnlyList<SqlDatasetFact> tables, bool truncated)
    {
        var entries = new List<object?>(tables.Count);
        foreach (var table in tables)
        {
            var entry = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["dataset"] = table.Dataset,
                ["tags"] = new List<object?>(table.Tags),
                ["rowFilterApplied"] = table.RowFilterApplied,
                ["rowFilters"] = table.RowFilters
                    .Select(d => (object?)new Dictionary<string, object?>(StringComparer.Ordinal) { ["description"] = d })
                    .ToList(),
            };

            if (table.Container is { } container && container.Id != Guid.Empty && !string.IsNullOrWhiteSpace(container.Kind))
            {
                entry["container"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["kind"] = container.Kind,
                    ["id"] = container.Id,
                };
            }

            if (table.Origin is { } origin)
            {
                entry["origin"] = ToOriginEntry(origin);
            }

            if (table.Origins is { Count: > 0 } origins)
            {
                entry["origins"] = origins.Select(static o => (object?)ToOriginEntry(o)).ToList();
            }

            entries.Add(entry);
        }

        return new Dictionary<string, object?>(StringComparer.Ordinal) { ["truncated"] = truncated, ["tables"] = entries };
    }

    private static Dictionary<string, object?> ToOriginEntry(DiscoveryObjectOrigin origin) =>
        new(StringComparer.Ordinal)
        {
            ["domain"] = origin.Domain,
            ["schema"] = origin.Schema,
            ["name"] = origin.Name,
        };
}
