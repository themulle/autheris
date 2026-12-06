namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using Autheris.Application.Analytics;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Options;

/// <summary>
/// Builds the agent query guide dynamically from the active startup switches and GraphQL options,
/// matching <see cref="McpAccessHints"/>: null switches fail closed for tool names, and disabled
/// features or tools are never named.
/// </summary>
public static partial class McpQueryGuideBuilder
{
    public static string Build(IReadPathSwitches? switches, GraphQLOptions? graphQlOptions = null, AggregationOptions? aggregationOptions = null, WebSqlOptions? webSqlOptions = null)
    {
        var parts = BuildParts(switches, graphQlOptions, aggregationOptions, webSqlOptions);
        var sb = new StringBuilder(BuildGuideIntro(switches, webSqlOptions));
        foreach (var part in parts)
        {
            sb.Append(part.Content);
        }

        return sb.ToString();
    }

    private static bool Tool(IReadPathSwitches? switches, string name) =>
        switches is not null && switches.IsToolEnabled(name);

    private static void AppendExecutionPaths(StringBuilder sb, IReadPathSwitches? switches, GraphQLOptions gql, bool hasGraphQl)
    {
        sb.AppendLine("## 1. Execution Paths & Discovery");
        sb.AppendLine();
        if (hasGraphQl)
        {
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
                $"- **GraphQL Endpoint:** `POST {gql.EndpointPath}`"));
        }

        if (Tool(switches, McpDatasetTools.QueryGraphQl))
        {
            sb.AppendLine($"- **MCP GraphQL Tool:** `{McpDatasetTools.QueryGraphQl}` executes governed GraphQL queries directly. Results equal `POST {gql.EndpointPath}`; a failure answers `{{error:{{code,message}}, errors:[...]}}` with the GraphQL errors list, and data next to errors is a normal result.");
        }

        var discoveryTools = new List<string>();
        if (Tool(switches, McpDatasetTools.FindRelevantTables)) discoveryTools.Add($"`{McpDatasetTools.FindRelevantTables}`");
        if (Tool(switches, McpDatasetTools.SearchCatalog)) discoveryTools.Add($"`{McpDatasetTools.SearchCatalog}`");
        if (Tool(switches, McpDatasetTools.ListDatasets)) discoveryTools.Add($"`{McpDatasetTools.ListDatasets}`");
        if (discoveryTools.Count > 0)
        {
            var discoverySuffix = hasGraphQl
                ? "to find datasets and their GraphQL field names."
                : Tool(switches, McpDatasetTools.QuerySql)
                    ? "to find datasets and their SQL names (`sqlName`)."
                    : "to find datasets, descriptions and identifiers.";
            sb.AppendLine($"- **Dataset Discovery:** Use {string.Join(", ", discoveryTools)} {discoverySuffix}");
        }

        var schemaTools = new List<string>();
        if (Tool(switches, McpDatasetTools.GetTableSchema)) schemaTools.Add($"`{McpDatasetTools.GetTableSchema}`");
        if (Tool(switches, McpDatasetTools.DescribeDataset)) schemaTools.Add($"`{McpDatasetTools.DescribeDataset}`");
        if (schemaTools.Count > 0)
        {
            var schemaSuffix = hasGraphQl
                ? "to inspect columns, filter/sort types, and relations."
                : "to inspect columns, keys, sensitivity, and relations.";
            sb.AppendLine($"- **Schema Inspection:** Use {string.Join(", ", schemaTools)} {schemaSuffix}");
        }

        if (Tool(switches, McpDatasetTools.QuerySql))
        {
            sb.AppendLine($"- **SQL Query Tool:** `{McpDatasetTools.QuerySql}` executes governed SQL queries (input `sql`, `dataSource`, `page.size`, `next`, `parameters`; the result has the same fields as the governed SQL HTTP body). Pass values in `parameters` bound to `@name` placeholders (`IN (@ids)` for a list); a statement rejected with `SQL_LITERAL_NOT_PERMITTED` is resent with the value as a parameter; a `next` call repeats the same `parameters`.");
            sb.AppendLine($"- **Optional Filters:** `{OptionalFilterPattern}` is an optional filter: JSON `null` drops it, an absent parameter is an error.");
            sb.AppendLine($"- **Selectable Sort:** `{SelectableSortPattern}`; end with a unique tie-breaker, a `null` sort orders by it alone.");
            sb.AppendLine("- **Timestamp Parameters:** Date-time strings may end in `Z` or `+HH:mm`; they are converted to UTC.");
        }

        if (switches is not null && switches.RestDataEndpointEnabled && Tool(switches, McpDatasetTools.QueryDataset))
        {
            sb.AppendLine($"- **REST Data Tool:** `{McpDatasetTools.QueryDataset}` queries individual datasets over the REST data contract.");
        }

        if (Tool(switches, McpDatasetTools.CallProcedure))
        {
            sb.AppendLine($"- **Stored Procedures:** `{McpDatasetTools.CallProcedure}` invokes governed stored procedures.");
        }

        if (Tool(switches, McpDatasetTools.SubmitQueryJob))
        {
            sb.AppendLine($"- **Large Extracts:** `{McpDatasetTools.SubmitQueryJob}` starts an async SQL job and returns a job handle (no rows); poll `{McpDatasetTools.GetQueryJob}` and download the result over HTTP from `resultDownloadUrl`.");
        }

        if (Tool(switches, McpDatasetTools.GetChanges))
        {
            sb.AppendLine($"- **Change Detection:** `{McpDatasetTools.GetChanges}` returns the rows upserted and the keys removed since the cursor of your previous call (at most `Mcp:MaxResultRows` per call).");
        }

        sb.AppendLine();
    }

    private static void AppendPagingAndLimits(StringBuilder sb, GraphQLOptions gql)
    {
        sb.AppendLine("## 2. Paging, Connections & Operation Limits");
        sb.AppendLine();
        sb.AppendLine("Collection queries use Relay-style keyset cursor connections (`<tableField>Connection`) for O(1) seek pagination without full sorts:");
        sb.AppendLine();
        sb.AppendLine("```graphql");
        sb.AppendLine("query ($after: String) {");
        sb.AppendLine("  ordersConnection(first: 100, after: $after, orderBy: [{ id: ASC }]) {");
        sb.AppendLine("    edges {");
        sb.AppendLine("      cursor");
        sb.AppendLine("      node { id status amount }");
        sb.AppendLine("    }");
        sb.AppendLine("    pageInfo { hasNextPage hasPreviousPage startCursor endCursor }");
        sb.AppendLine("    totalCount");
        sb.AppendLine("  }");
        sb.AppendLine("}");
        sb.AppendLine("```");
        sb.AppendLine();
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- **Page Size (`first`):** Defaults to `100`; maximum `{gql.MaxResponseRows}` rows per response."));
        sb.AppendLine("- **Total (`totalCount`):** Rows matching `where` under your row rules, independent of `first`/`after`. It runs an extra count statement and adds to the query cost, so select it only when needed (for example on the first page). It is `null` when the count could not be determined.");
        sb.AppendLine("- **Keyset Cursor (`after`):** Pass `pageInfo.endCursor` from the previous response. Cursors are HMAC-signed and bound to the caller, the table, the key directions, the `where` filter and the selected fields; a cursor sent with a different filter, direction or selection is rejected (`The supplied cursor is invalid.`). Only `first` may change between pages.");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- **Offset Bound:** `MaxAllowedOffset` is `{gql.MaxAllowedOffset}`."));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- **Operation Bounds:** Max depth `{gql.MaxAllowedExecutionDepth}`, max complexity `{gql.MaxAllowedComplexity}`, max root fields `{gql.MaxRootFieldsPerOperation}`."));
        sb.AppendLine(gql.PersistedQueriesOnly
            ? "- **Persisted Queries Only:** Enabled — only registered persisted queries / trusted documents are accepted."
            : "- **Ad-Hoc Queries:** Enabled — ad-hoc GraphQL operations are accepted within complexity and depth bounds.");
        sb.AppendLine(gql.EnableIntrospection
            ? "- **Schema Introspection:** Enabled (`__schema`, `__type`)."
            : "- **Schema Introspection:** Disabled (`__schema` and `__type` are blocked).");
        sb.AppendLine();
    }

    private static void AppendOrdering(StringBuilder sb)
    {
        sb.AppendLine("## 3. Key Order & Sorting (`orderBy`)");
        sb.AppendLine();
        AppendOrderingRules(sb);
        sb.AppendLine();
    }

    private static void AppendFilterOperators(StringBuilder sb)
    {
        sb.AppendLine("## 4. Filter Operators (`where`)");
        sb.AppendLine();
        AppendFilterOperatorRules(sb);
        sb.AppendLine();
    }

    private static void AppendAggregationAndTimeBuckets(StringBuilder sb, GraphQLOptions gql, AggregationOptions agg)
    {
        sb.AppendLine("## 5. Aggregate Fields & Time Buckets (`_aggregate`)");
        sb.AppendLine();
        sb.AppendLine("Typed governed aggregation is exposed as `<tableField>_aggregate(groupBy, timeBuckets, aggregates, where, orderBy, limit)` with k-anonymity enforcement:");
        sb.AppendLine();
        sb.AppendLine("- **Aggregate Functions (`AggregateFn`):** `COUNT`, `COUNT_DISTINCT`, `SUM`, `AVG`, `MIN`, `MAX`");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- **Time Buckets (`timeBuckets`):** `{{ column: <timestampCol>, bucket: HOUR | DAY | WEEK | MONTH | QUARTER | YEAR, timeZone: \"{agg.DefaultTimeZone}\" }}`; `timeZone` defaults to `\"{agg.DefaultTimeZone}\"` when omitted."));
        sb.AppendLine("- **Aggregate Ordering (`orderBy`):** `{ column: <col> | alias: \"<alias>\", direction: ASC | DESC }`");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- **Aggregation Bounds:** Max `{gql.Aggregation.MaxFieldsPerOperation}` aggregate selections per operation; `MaxAggregateRowBudget` is `{gql.MaxAggregateRowBudget}` rows."));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- **Time-Bucket Limit:** With `timeBuckets`, `limit` must not exceed `{AggregationOptions.MaxTimeBucketedLimit}` groups; a larger value is refused with `{AggregationErrorCodes.TimeBucketLimitExceeded}` before any SQL runs. Lower `limit`, narrow `where`, or use a coarser bucket."));
        sb.AppendLine("- **K-Anonymity Metadata:** Results return `groups { key { ... } rowCount isMergedOther aggregates { alias kind intValue decimalValue floatValue stringValue dateTimeValue } }`, plus `count`, `suppressed`, `suppressedGroupsCount`, `minimumGroupSize`, `minimumGroupSizeSource`, `mergedIntoOther`, and `truncated`.");
        sb.AppendLine();
        sb.AppendLine("```graphql");
        sb.AppendLine("query {");
        sb.AppendLine("  orders_aggregate(");
        sb.AppendLine("    groupBy: [status]");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"    timeBuckets: [{{ column: createdAt, bucket: DAY, timeZone: \"{agg.DefaultTimeZone}\" }}]"));
        sb.AppendLine("    aggregates: [{ fn: SUM, column: amount, alias: \"total_amount\" }, { fn: COUNT, alias: \"order_count\" }]");
        sb.AppendLine("    orderBy: [{ alias: \"total_amount\", direction: DESC }]");
        sb.AppendLine("    limit: 50");
        sb.AppendLine("  ) {");
        sb.AppendLine("    groups { key { status createdAt } rowCount isMergedOther aggregates { alias kind decimalValue intValue } }");
        sb.AppendLine("    suppressed minimumGroupSize mergedIntoOther truncated");
        sb.AppendLine("  }");
        sb.AppendLine("}");
        sb.AppendLine("```");
        sb.AppendLine();
        sb.AppendLine("**Flat rows (`<tableField>_groups`):** the same governed aggregation with the selection as the spec, returning one flat row per group. Selected column fields are the group columns, `count` and `<column>_sum|avg|min|max|count_distinct` are the aggregates (alias them freely), `_isMergedOther` marks the merged OTHER row, and `where`, `orderBy` (`{ column: <col> | alias: \"<responseKey>\" }`) and `limit` work as above. Selecting no column returns one whole-table row. The k-anonymity facts are not part of the rows; they are in `extensions.autherisAggregation.<responseKey>` (`count`, `suppressed`, `suppressedGroupsCount`, `minimumGroupSize`, `minimumGroupSizeSource`, `mergedIntoOther`, `truncated`).");
        sb.AppendLine();
        sb.AppendLine("```graphql");
        sb.AppendLine("query {");
        sb.AppendLine("  demo_main_auftraege_groups(orderBy: [{column: region}], limit: 10) { region anzahl: count summe: betrag_sum }");
        sb.AppendLine("}");
        sb.AppendLine("```");
        sb.AppendLine();
    }

    private static void AppendMaskedColumnsAndRestrictedScopes(StringBuilder sb, IReadPathSwitches? switches, bool hasQuerySurface)
    {
        sb.AppendLine("## 6. Masked Columns, Keys & Restricted Scopes");
        sb.AppendLine();
        if (hasQuerySurface)
        {
            AppendMaskedColumnRules(sb, Tool(switches, McpDatasetTools.DescribeMyAccess), Tool(switches, McpDatasetTools.AnalyzeQuery));
        }
        else
        {
            sb.AppendLine("- **Masked Columns (`access: mask`):** Values are masked for this token and cannot be used for filtering, ordering, joins, grouping or aggregation.");
            sb.AppendLine("- **Keys Over Masked Columns:** Key and index metadata may remain visible when key columns are masked; a key or index over a denied or hidden column is not listed.");
            if (Tool(switches, McpDatasetTools.DescribeMyAccess))
            {
                sb.AppendLine($"- **Restricted Scopes:** `{McpDatasetTools.DescribeMyAccess}` returns `restrictedScope: true` when this token carries a restricted scope (for example an agent scope). A column in `scopeClearRequiredColumns` is masked only for the restricted scope of this token; the same person reads it as the base rule says (for example in an app that runs with the person's own scope), so no access request is needed for it. Do not ask the person to request access for these columns.");
            }

            if (Tool(switches, McpDatasetTools.AnalyzeQuery))
            {
                sb.AppendLine($"- **Cross-Scope Read Check (`{McpDatasetTools.AnalyzeQuery}`):** Use `{McpDatasetTools.AnalyzeQuery}` with `sql` and an allowlisted `targetScope` to verify statically (zero database execution, zero values returned) whether the same person's query is authorized under that scope, its estimated cost against the scope's limit, and query index hints.");
            }
        }

        sb.AppendLine();
    }

    private static void AppendMetrics(StringBuilder sb)
    {
        sb.AppendLine("## Semantic Metrics (`queryMetrics` & WebSQL `semantic.metrics`)");
        sb.AppendLine();
        sb.AppendLine("- Governed semantic metrics can be queried via `queryMetrics` or directly through SQL (`SELECT <dims>, MEASURE(<metric>) FROM semantic.metrics GROUP BY <dims>` or `FROM semantic.<model>`).");
        sb.AppendLine("- Cross-model entity joins, ratios, derived expressions, cumulative totals, and Databricks metric view pushdown are resolved automatically; ad-hoc expressions and window post-processing (`RANK`, `DENSE_RANK`, `ROW_NUMBER`, share of total) are marked `certified: false`.");
        sb.AppendLine();
    }

    private static void AppendToolErrors(
        StringBuilder sb,
        bool isEffectiveSet,
        bool hasGraphQl,
        bool hasSql,
        bool hasRestDataset,
        bool hasMetrics)
    {
        sb.AppendLine("## Tool Errors");
        sb.AppendLine();
        sb.AppendLine("A failed tool call is a result with `isError: true`. Its text and `structuredContent` are `{\"error\":{\"code\",\"message\"}}` with the optional members `detail`, `hint`, `line`, `column`, `limit`, `estimatedCost`, `maxAllowedCost` and `retryAfterSeconds`. The `message` is the fixed text of the `code`; act on the code:");
        sb.AppendLine();
        foreach (var (code, action) in McpErrorCodes.AgentActionable)
        {
            if (isEffectiveSet && !ShouldIncludeErrorCode(code, hasGraphQl, hasSql, hasRestDataset, hasMetrics))
            {
                continue;
            }

            sb.Append("- `").Append(code).Append("`: ").AppendLine(action);
        }

        sb.AppendLine();
    }

    private static bool ShouldIncludeErrorCode(
        string code,
        bool hasGraphQl,
        bool hasSql,
        bool hasRestDataset,
        bool hasMetrics)
    {
        if (McpErrorCodes.IsGovernedSql(code) && !hasSql)
        {
            return false;
        }

        if ((code == McpErrorCodes.InvalidQuery || code == McpErrorCodes.RequiredFilterColumnMissing)
            && !hasGraphQl && !hasSql && !hasRestDataset)
        {
            return false;
        }

        if (code == McpErrorCodes.MetricNotFound && !hasMetrics)
        {
            return false;
        }

        return true;
    }

    private static void AppendSubscriptions(StringBuilder sb, GraphQLOptions gql)
    {
        sb.AppendLine("## GraphQL Subscriptions");
        sb.AppendLine();
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- GraphQL subscriptions are enabled (max `{gql.MaxSubscriptionsPerSubject}` per subject, `{gql.MaxSubscriptionsPerTenant}` per tenant)."));
        sb.AppendLine();
    }
}
