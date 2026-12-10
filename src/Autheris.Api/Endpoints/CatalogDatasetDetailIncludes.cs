namespace Autheris.Api.Endpoints;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

/// <summary>
/// Opt-in sections of the REST dataset detail (<c>GET /api/v1/catalog/datasets/{id}?include=examples,lineage</c>). They reuse the filtered
/// reads of the MCP tools: <c>examples</c> are the <c>describe_dataset</c> golden queries (the caller view <c>get_golden_queries</c> also uses),
/// <c>lineage</c> is the <c>get_data_lineage</c> read with the caller's catalog visibility. Both are computed only after the detail itself
/// resolved as visible, and only when requested, so the default detail stays unchanged and cheap.
/// </summary>
internal static class CatalogDatasetDetailIncludes
{
    public const string InvalidMessage = "The include parameter is invalid. Allowed values: examples, lineage (not with brief=true).";

    [Flags]
    public enum Sections
    {
        None = 0,
        Examples = 1,
        Lineage = 2
    }

    /// <summary>Reads <c>include</c> (comma-separated, case-insensitive, may repeat). Any other value is invalid.</summary>
    public static bool TryParse(IQueryCollection query, out Sections sections)
    {
        sections = Sections.None;
        if (!query.TryGetValue("include", out var values))
        {
            return true;
        }

        foreach (var value in values)
        {
            foreach (var part in (value ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                if (string.Equals(part, "examples", StringComparison.OrdinalIgnoreCase))
                {
                    sections |= Sections.Examples;
                }
                else if (string.Equals(part, "lineage", StringComparison.OrdinalIgnoreCase))
                {
                    sections |= Sections.Lineage;
                }
                else
                {
                    return false;
                }
            }
        }

        return true;
    }

    public static async Task<CatalogDatasetDetail> ApplyAsync(
        CatalogDatasetDetail detail,
        TableIdentifier table,
        Sections sections,
        ICatalogDiscoveryService discoveryService,
        RequestContext context,
        HttpContext httpContext,
        CancellationToken ct)
    {
        var services = httpContext.RequestServices;
        if (sections.HasFlag(Sections.Examples))
        {
            var examples = await CatalogDatasetExamples.ReadAsync(
                services?.GetService<IMcpDatasetCatalog>(),
                httpContext.User,
                table,
                services?.GetService<IOptions<GatewayOptions>>()?.Value.IsMcpAuthBypassed == true,
                ct).ConfigureAwait(false);
            detail = detail with { Examples = examples };
        }

        if (sections.HasFlag(Sections.Lineage))
        {
            var store = services?.GetService<ILineageGraphStore>();
            var view = store is null
                ? null
                : await DatasetLineageReader.ReadAsync(
                    store,
                    async (id, token) => await discoveryService.GetDatasetDetailAsync(id, context, token).ConfigureAwait(false) != null,
                    table.ToString(),
                    context.TenantId.Value,
                    httpContext.User.GetUserRoles().Any(ClusterAdminPolicy.IsClusterAdminRole),
                    LineageReadLimits.Default,
                    ct).ConfigureAwait(false);
            detail = detail with
            {
                Lineage = view is null
                    ? new CatalogDatasetLineage(false, [], UpstreamNodes: [])
                    : new CatalogDatasetLineage(true, view.DownstreamNodes, view.Name, view.Type.ToString(), view.OwnerTeam, view.UpstreamNodes, view.Truncated)
            };
        }

        return detail;
    }
}
