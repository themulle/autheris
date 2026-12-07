namespace Autheris.Application.Sql.Paging;

using System;
using System.Collections.Generic;
using TrinoSqlEngine.Analysis;

/// <summary>
/// The single rule that decides whether a SELECT can take a WebSQL page: execution and the cost analysis both use it.
/// </summary>
public static class WebSqlPageability
{
    public const string Federated = "federated";
    public const string StatementHasLimit = "statement_has_limit";
    public const string OrderByRequired = "order_by_required";

    /// <summary>The fixed-vocabulary reason a page cannot be applied to <paramref name="metadata"/>, or null when it can.</summary>
    public static string? UnavailableReason(SqlQueryMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);

        if (DistinctCatalogCount(metadata) > 1)
        {
            return Federated;
        }

        if (metadata.HasRootOffset || metadata.HasExplicitLimit)
        {
            return StatementHasLimit;
        }

        return metadata.HasRootOrderBy ? null : OrderByRequired;
    }

    private static int DistinctCatalogCount(SqlQueryMetadata metadata)
    {
        HashSet<string>? seen = null;
        if (metadata.ReferencedTables == null)
        {
            return 0;
        }

        foreach (var t in metadata.ReferencedTables)
        {
            if (string.IsNullOrWhiteSpace(t.Catalog))
            {
                continue;
            }

            seen ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            seen.Add(t.Catalog);
        }

        return seen?.Count ?? 0;
    }
}
