namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Catalog detail visibility: only the listed datasets resolve; every other id looks unknown.</summary>
internal sealed class VisibleDatasetsDiscovery(params string[] visible) : ICatalogDiscoveryService
{
    private readonly HashSet<string> _visible = new(visible, StringComparer.OrdinalIgnoreCase);

    public List<TableIdentifier> DetailRequests { get; } = [];

    public Task<CatalogDatasetDetail?> GetDatasetDetailAsync(TableIdentifier table, RequestContext context, CancellationToken ct = default)
    {
        DetailRequests.Add(table);
        return Task.FromResult(_visible.Contains(table.ToString())
            ? new CatalogDatasetDetail(table.ToString(), table.Domain, table.Schema, table.TableName, [], [], "Public", true)
            : null);
    }

    public Task<IReadOnlyList<CatalogDatasetSummary>> ListDatasetsAsync(RequestContext context, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<DiscoveryFacets> ListFacetsAsync(RequestContext context, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IReadOnlyList<CatalogDatasetSummary>> SearchCatalogAsync(string query, string? domain, RequestContext context, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IReadOnlyList<CatalogSearchHit>> SearchCatalogDetailedAsync(CatalogSearchQuery query, RequestContext context, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IReadOnlyList<CatalogDatasourceSummary>> ListDatasourcesAsync(RequestContext context, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<DatasourceRegistrationResult> RegisterDatasourceAsync(DatasourceRegistrationRequest request, RequestContext context, CancellationToken ct = default) => throw new NotSupportedException();
}

/// <summary>A describe path that serves fixed examples and records the narrowing it was asked for; a dataset outside <c>Known</c> is unknown.</summary>
internal sealed class ExamplesDatasetCatalog(params McpDatasetExample[] examples) : IMcpDatasetCatalog
{
    public HashSet<string>? Known { get; init; }

    public List<(string? Dataset, McpDescribeNarrowing.Request? Narrowing)> Calls { get; } = [];

    public Task<McpDatasetDescription> DescribeDatasetAsync(
        ClaimsPrincipal principal,
        string? dataset,
        string? graphQlField,
        string? sqlName,
        string? language,
        bool brief,
        McpDescribeNarrowing.Request? narrowing,
        CancellationToken ct = default)
    {
        Calls.Add((dataset, narrowing));
        if (Known is not null && !Known.Contains(dataset ?? string.Empty))
        {
            throw new Autheris.Domain.Exceptions.TableNotFoundException(TableIdentifier.Parse(dataset!));
        }

        return Task.FromResult(new McpDatasetDescription(dataset!, "Orders", "sales", "dbo", "orders", null, null, "INTERNAL", false, [], examples.ToList()));
    }

    public Task<McpDatasetList> ListDatasetsAsync(ClaimsPrincipal principal, string? search, string? domain, CancellationToken ct) => throw new NotSupportedException();
    public Task<McpDatasetList> ListDatasetsAsync(ClaimsPrincipal principal, string? search, string? domain, int? offset, int? limit, CancellationToken ct) => throw new NotSupportedException();
    public Task<McpDatasetList> ListDatasetsAsync(ClaimsPrincipal principal, string? search, string? domain, int? offset, int? limit, string? tag, CancellationToken ct) => throw new NotSupportedException();
    public Task<McpDatasetList> ListDatasetsAsync(ClaimsPrincipal principal, string? search = null, string? domain = null, int? offset = null, int? limit = null, string? tag = null, string? language = null, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<McpDatasetDescription> DescribeDatasetAsync(ClaimsPrincipal principal, string dataset, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<McpDatasetDescription> DescribeDatasetAsync(ClaimsPrincipal principal, string dataset, string? language, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<EffectiveTableAccessDto> DescribeMyAccessAsync(ClaimsPrincipal principal, string dataset, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<McpDatasetSample> SampleRowsAsync(ClaimsPrincipal principal, string dataset, int? count, CancellationToken ct = default) => throw new NotSupportedException();
}

/// <summary>An in-memory lineage graph.</summary>
internal sealed class InMemoryLineageStore(params LineageNode[] nodes) : ILineageGraphStore
{
    private readonly Dictionary<string, LineageNode> _nodes = nodes.ToDictionary(n => n.Id, StringComparer.Ordinal);

    public int Reads { get; private set; }

    public LineageNode? GetNode(string nodeId)
    {
        Reads++;
        return _nodes.GetValueOrDefault(nodeId);
    }

    public bool ContainsNode(string nodeId) => _nodes.ContainsKey(nodeId);
    public void UpdateGraph(IEnumerable<LineageNode> nodes) => throw new NotSupportedException();
    public IReadOnlyCollection<LineageNode> GetAllNodes() => _nodes.Values;
    public int Count => _nodes.Count;
}
