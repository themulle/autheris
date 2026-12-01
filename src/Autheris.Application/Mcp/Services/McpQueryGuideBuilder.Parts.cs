namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Analytics;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Options;

public static partial class McpQueryGuideBuilder
{
    internal const string SkillName = "autheris-query";
    internal const string SkillFileName = "SKILL.md";
    internal const string SkillBaseUri = "skill://autheris-query/";
    internal const string SkillDescription =
        "Autheris governed query guide. Load only the parts needed for your current query task.";

    internal const string ExecutionPathsFileName = "execution-paths.md";
    internal const string GraphQlPagingFileName = "graphql-paging.md";
    internal const string AggregatesFileName = "aggregates.md";
    internal const string MaskedColumnsFileName = "masked-columns.md";
    internal const string StoredQueriesFileName = "stored-queries.md";
    internal const string ErrorsFileName = "errors.md";
    internal const string SubscriptionsFileName = "subscriptions.md";
    internal const string SqlFileName = "sql.md";
    internal const string YourLimitsFileName = "your-limits.md";

    internal const string YourLimitsTitle = "Your Effective Limits";
    internal const string YourLimitsSummary =
        "Load to see your token's effective concurrency, row, duration, and query cost limits.";

    internal static readonly string GuideIntro = RenderPart(static sb =>
    {
        sb.AppendLine("# Autheris Agent Query Guide");
        sb.AppendLine();
        sb.AppendLine("This guide describes the gateway's GraphQL query dialect and the query features currently enabled on this instance.");
        sb.AppendLine();
    });

    private static readonly FrozenSet<string> KnownSkillFiles = FrozenSet.ToFrozenSet(
        [
            SkillFileName,
            ExecutionPathsFileName,
            GraphQlPagingFileName,
            AggregatesFileName,
            MaskedColumnsFileName,
            StoredQueriesFileName,
            ErrorsFileName,
            SubscriptionsFileName,
            SqlFileName,
            YourLimitsFileName
        ],
        StringComparer.Ordinal);

    internal static string BuildGuideIntro(IReadPathSwitches? switches, WebSqlOptions? webSqlOptions = null)
    {
        var isEffectiveSet = switches is McpEffectiveToolSet;
        var hasGraphQl = !isEffectiveSet || Tool(switches, McpDatasetTools.QueryGraphQl);
        var hasSql = webSqlOptions is { Enabled: true } && (!isEffectiveSet || Tool(switches, McpDatasetTools.QuerySql));

        if (hasGraphQl && !hasSql)
        {
            return GuideIntro;
        }

        if (hasGraphQl && hasSql)
        {
            return RenderPart(static sb =>
            {
                sb.AppendLine("# Autheris Agent Query Guide");
                sb.AppendLine();
                sb.AppendLine("This guide describes the gateway's GraphQL and SQL (WebSQL) query dialects and the query features currently enabled on this instance.");
                sb.AppendLine();
            });
        }

        if (hasSql)
        {
            return RenderPart(static sb =>
            {
                sb.AppendLine("# Autheris Agent Query Guide");
                sb.AppendLine();
                sb.AppendLine("This guide describes the gateway's SQL (WebSQL) query dialect and the query features currently enabled for your current tool selection.");
                sb.AppendLine();
            });
        }

        var hasAnyQueryOrFeature =
            (switches is not null && switches.RestDataEndpointEnabled && Tool(switches, McpDatasetTools.QueryDataset)) ||
            Tool(switches, McpSemanticTools.QueryMetrics) ||
            Tool(switches, McpDatasetTools.CallProcedure);

        return RenderPart(sb =>
        {
            sb.AppendLine("# Autheris Agent Query Guide");
            sb.AppendLine();
            sb.AppendLine(hasAnyQueryOrFeature
                ? "This guide describes the query features currently enabled for your current tool selection."
                : "This guide describes governance rules and catalog guidance for your current tool selection.");
            sb.AppendLine();
        });
    }

    internal static bool IsKnownSkillFile(string fileName) =>
        !string.IsNullOrEmpty(fileName) && KnownSkillFiles.Contains(fileName);

    internal static bool IsPartEnabled(
        string fileName,
        GraphQLOptions? graphQlOptions,
        WebSqlOptions? webSqlOptions,
        IReadPathSwitches? switches = null)
    {
        var isEffectiveSet = switches is McpEffectiveToolSet;
        var hasGraphQl = !isEffectiveSet || Tool(switches, McpDatasetTools.QueryGraphQl);
        var hasSql = !isEffectiveSet || Tool(switches, McpDatasetTools.QuerySql);
        var hasMetrics = !isEffectiveSet || Tool(switches, McpSemanticTools.QueryMetrics);

        return fileName switch
        {
            ExecutionPathsFileName or
            MaskedColumnsFileName or
            ErrorsFileName => true,
            GraphQlPagingFileName or
            StoredQueriesFileName => hasGraphQl,
            AggregatesFileName => hasGraphQl || hasMetrics,
            SubscriptionsFileName => hasGraphQl && graphQlOptions?.Subscriptions.Enabled == true,
            SqlFileName => hasSql && webSqlOptions is { Enabled: true },
            _ => false
        };
    }

    internal static IReadOnlyList<QueryGuidePart> BuildParts(
        IReadPathSwitches? switches,
        GraphQLOptions? graphQlOptions = null,
        AggregationOptions? aggregationOptions = null,
        WebSqlOptions? webSqlOptions = null)
    {
        var gql = graphQlOptions ?? new GraphQLOptions();
        var agg = aggregationOptions ?? new AggregationOptions();
        var isEffectiveSet = switches is McpEffectiveToolSet;
        var hasGraphQl = !isEffectiveSet || Tool(switches, McpDatasetTools.QueryGraphQl);
        var hasSql = !isEffectiveSet || Tool(switches, McpDatasetTools.QuerySql);
        var hasRestDataset = switches is not null && switches.RestDataEndpointEnabled && Tool(switches, McpDatasetTools.QueryDataset);
        var hasMetrics = !isEffectiveSet || Tool(switches, McpSemanticTools.QueryMetrics);
        var hasQuerySurface = hasGraphQl || hasSql || hasRestDataset;

        var parts = new List<QueryGuidePart>(8)
        {
            new(
                ExecutionPathsFileName,
                "Execution Paths & Discovery",
                "Read first to see which query, discovery, and schema paths are enabled on this gateway.",
                RenderPart(sb => AppendExecutionPaths(sb, switches, gql, hasGraphQl)))
        };

        if (hasGraphQl)
        {
            parts.Add(new(
                GraphQlPagingFileName,
                "Paging, Ordering & Filter Operators",
                "Load when writing GraphQL collection queries: cursor connections, sorting rules, operation bounds, and filter operators.",
                RenderPart(sb =>
                {
                    AppendPagingAndLimits(sb, gql);
                    AppendOrdering(sb);
                    AppendFilterOperators(sb);
                })));
        }

        if (hasGraphQl)
        {
            parts.Add(new(
                AggregatesFileName,
                "Aggregates, Time Buckets & Semantic Metrics",
                "Load when aggregating rows, grouping by time buckets, reading flat group rows, or querying semantic metrics.",
                RenderPart(sb =>
                {
                    AppendAggregationAndTimeBuckets(sb, gql, agg);
                    if (hasMetrics)
                    {
                        AppendMetrics(sb);
                    }
                })));
        }
        else if (hasMetrics)
        {
            parts.Add(new(
                AggregatesFileName,
                "Semantic Metrics",
                "Load when querying governed semantic metrics.",
                RenderPart(AppendMetrics)));
        }

        parts.Add(new(
            MaskedColumnsFileName,
            "Masked Columns, Keys & Restricted Scopes",
            "Load when encountering masked columns, planning key-based queries, or handling restricted token scopes.",
            RenderPart(sb => AppendMaskedColumnsAndRestrictedScopes(sb, switches, hasQuerySurface))));

        if (hasGraphQl)
        {
            parts.Add(new(
                StoredQueriesFileName,
                "Stored Queries with Variables",
                "Load when authoring parameterized, trusted, or saved GraphQL queries with variables.",
                RenderPart(AppendStoredQueriesWithVariables)));
        }

        parts.Add(new(
            ErrorsFileName,
            "Tool Errors",
            "Load when handling failed MCP tool calls and actionable error codes.",
            RenderPart(sb => AppendToolErrors(sb, isEffectiveSet, hasGraphQl, hasSql, hasRestDataset, hasMetrics))));

        if (hasGraphQl && gql.Subscriptions.Enabled)
        {
            parts.Add(new(
                SubscriptionsFileName,
                "GraphQL Subscriptions",
                "Load when using GraphQL subscriptions and checking subscription limits.",
                RenderPart(sb => AppendSubscriptions(sb, gql))));
        }

        if (hasSql && webSqlOptions is { Enabled: true })
        {
            parts.Add(new(
                SqlFileName,
                "SQL Queries (WebSQL)",
                "Load when writing governed SQL statements: dialect, parameters, paging, structured views, and SQL errors.",
                RenderPart(sb => AppendSql(sb, switches, webSqlOptions))));
        }

        return parts;
    }

    internal static string BuildSkillIndex(IReadOnlyList<QueryGuidePart> parts)
    {
        ArgumentNullException.ThrowIfNull(parts);

        var sb = new StringBuilder();
        sb.AppendLine("---");
        sb.AppendLine(CultureInfo.InvariantCulture, $"name: {SkillName}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"description: {SkillDescription}");
        sb.AppendLine("---");
        sb.AppendLine();
        sb.AppendLine("# Autheris Query Guide Skill");
        sb.AppendLine();
        sb.AppendLine("Load only the reference parts needed for your task via `resources/read`:");
        sb.AppendLine();

        foreach (var part in parts)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"- `{SkillBaseUri}{part.FileName}` — **{part.Title}**: {part.Summary}");
        }

        return sb.ToString();
    }

    internal static McpSkillResource ComputeSkillResource(string uri, string content)
    {
        ArgumentException.ThrowIfNullOrEmpty(uri);
        ArgumentNullException.ThrowIfNull(content);

        var utf8Bytes = Encoding.UTF8.GetBytes(content);
        var digest = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(utf8Bytes));
        return new McpSkillResource(uri, digest, utf8Bytes.Length);
    }

    private static string RenderPart(Action<StringBuilder> append)
    {
        var sb = new StringBuilder();
        append(sb);
        return sb.ToString();
    }
}
