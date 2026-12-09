namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Text.Json;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Model;

public sealed partial class McpDatasetCatalog
{
    private const string MetricPlaceholder = "<metric>";

    /// <summary>
    /// Issue #1761: the ways to query a semantic model. A model is not read row by row: it is queried with WebSQL
    /// (<c>SELECT &lt;dimension&gt;, MEASURE(&lt;metric&gt;) FROM semantic.&lt;model&gt; GROUP BY &lt;dimension&gt;</c>) or the MCP
    /// <c>query_metrics</c> tool. Sample rows and the Arrow export do not apply. Only enabled channels are named.
    /// </summary>
    private IReadOnlyList<McpAccessPath> SemanticModelAccess(string modelName, DiscoveryObject? obj)
    {
        var o = options?.Value ?? new Autheris.Domain.Options.GatewayOptions();
        var (metric, dimension) = SemanticExampleMembers(obj);
        var paths = new List<McpAccessPath>(2);
        if (o.WebSql.Enabled)
        {
            paths.Add(new("WebSQL", "POST", "/api/v1/sql",
                $"Body {{\"sql\": \"{SemanticModelSql(modelName, metric ?? MetricPlaceholder, dimension)}\"}}: governed metric query. " +
                $"Select dimensions and MEASURE(<metric>) FROM {SemanticModelSqlName(modelName)} and GROUP BY the dimensions."));
        }

        if (EffectiveHints.Tool(McpSemanticTools.QueryMetrics))
        {
            paths.Add(new("MCP query_metrics", "MCP", McpSemanticTools.QueryMetrics,
                $"Arguments {QueryMetricsArguments(metric ?? MetricPlaceholder, dimension)}: governed metric query of this model's metrics."));
        }

        return paths;
    }

    /// <summary>Issue #1761: ready-to-run examples for a semantic model, built from one of its metrics and a dimension the caller can see.</summary>
    private IReadOnlyList<McpDatasetExample> SemanticModelExamples(string modelName, DiscoveryObject obj)
    {
        var (metric, dimension) = SemanticExampleMembers(obj);
        if (metric is null)
        {
            return [];
        }

        var o = options?.Value ?? new Autheris.Domain.Options.GatewayOptions();
        var examples = new List<McpDatasetExample>(2);
        if (o.WebSql.Enabled)
        {
            examples.Add(new McpDatasetExample(
                "WebSQL metric query",
                $"POST /api/v1/sql with this statement as \"sql\": metric '{metric}'" + (dimension is null ? "." : $" by '{dimension}'."),
                SemanticModelSql(modelName, metric, dimension),
                Variables: null));
        }

        if (EffectiveHints.Tool(McpSemanticTools.QueryMetrics))
        {
            examples.Add(new McpDatasetExample(
                "MCP query_metrics",
                "Call the query_metrics tool with these arguments.",
                QueryMetricsArguments(metric, dimension),
                Variables: null));
        }

        return examples;
    }

    /// <summary>The model name as WebSQL takes it in FROM (the short form <c>semantic.&lt;model&gt;</c>).</summary>
    internal static string SemanticModelSqlName(string modelName) => $"{SemanticVirtualTables.Domain}.{modelName}";

    internal static string SemanticModelSql(string modelName, string metric, string? dimension) =>
        dimension is null
            ? $"SELECT MEASURE({metric}) FROM {SemanticModelSqlName(modelName)}"
            : $"SELECT {dimension}, MEASURE({metric}) FROM {SemanticModelSqlName(modelName)} GROUP BY {dimension}";

    private static string QueryMetricsArguments(string metric, string? dimension) =>
        dimension is null
            ? JsonSerializer.Serialize(new { metrics = new[] { metric } })
            : JsonSerializer.Serialize(new { metrics = new[] { metric }, groupBy = new[] { dimension } });

    /// <summary>
    /// The first metric of the model and the first dimension the caller may see (categorical before time): a dimension whose column is
    /// listed for the caller and whose text is not withheld (restricted scopes withhold masked column text). Never a hidden or withheld column.
    /// </summary>
    internal static (string? Metric, string? Dimension) SemanticExampleMembers(DiscoveryObject? obj)
    {
        if (obj?.Semantic is not { } semantic)
        {
            return (null, null);
        }

        string? metric = null;
        if (semantic.Metrics is { Count: > 0 } metrics)
        {
            foreach (var m in metrics)
            {
                if (!string.IsNullOrWhiteSpace(m.Name))
                {
                    metric = m.Name;
                    break;
                }
            }
        }

        // A categorical dimension groups without a time grain; a time dimension is the fallback.
        string? dimension = null;
        string? timeDimension = null;
        if (semantic.Dimensions is { Count: > 0 } dimensions)
        {
            foreach (var d in dimensions)
            {
                if (string.IsNullOrWhiteSpace(d.Name) || obj.HiddenTextColumns.Contains(d.Name) || !ListsColumn(obj, d.Name))
                {
                    continue;
                }

                if (!string.Equals(d.Type, "time", StringComparison.OrdinalIgnoreCase))
                {
                    dimension = d.Name;
                    break;
                }

                timeDimension ??= d.Name;
            }
        }

        return (metric, dimension ?? timeDimension);
    }

    private static bool ListsColumn(DiscoveryObject obj, string name)
    {
        foreach (var column in obj.Columns)
        {
            if (string.Equals(column.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
