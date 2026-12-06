namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;

/// <summary>
/// Golden queries (curated example queries) of one dataset for the REST catalog and the GraphQL catalog object. They come from the
/// <c>describe_dataset</c> examples section, so the caller view is the one shared <see cref="GoldenQueryCallerView"/> that
/// <c>get_golden_queries</c> also uses: an example that reaches an invisible relation target or selects a hidden column is dropped.
/// The caller must have resolved the dataset as visible on its own channel first; a dataset the describe path cannot see yields no example.
/// </summary>
public static class CatalogDatasetExamples
{
    private static readonly McpDescribeNarrowing.Request ExamplesOnly = new(
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { McpDescribeNarrowing.SectionExamples },
        Columns: null,
        ColumnOffset: 0,
        ColumnLimit: null,
        RelationTerm: null);

    /// <param name="catalog">The dataset catalog; null serves no example.</param>
    /// <param name="principal">The caller.</param>
    /// <param name="table">The dataset.</param>
    /// <param name="mcpAuthBypassed">
    /// <c>danger_bypass_mcp_auth</c>: the describe path then skips its visibility checks, so no example is served on these channels (fail closed).
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<IReadOnlyList<McpDatasetExample>> ReadAsync(
        IMcpDatasetCatalog? catalog,
        ClaimsPrincipal principal,
        TableIdentifier table,
        bool mcpAuthBypassed,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(principal);
        if (catalog is null || mcpAuthBypassed)
        {
            return [];
        }

        try
        {
            var description = await catalog.DescribeDatasetAsync(
                principal,
                table.ToString(),
                graphQlField: null,
                sqlName: null,
                language: null,
                brief: false,
                ExamplesOnly,
                ct).ConfigureAwait(false);
            return description.Examples ?? [];
        }
        catch (Exception ex) when (ex is TableNotFoundException or UnauthorizedAccessException or ArgumentException)
        {
            // Unknown, hidden and malformed datasets look alike: no example.
            return [];
        }
    }
}
