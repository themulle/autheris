namespace Autheris.Tests.Unit.Mcp;

using System;
using System.IO;
using System.Linq;
using Autheris.Api.Errors;
using Autheris.Api.Mcp;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>The WebSQL section of the agent query guide.</summary>
public sealed class McpQueryGuideSqlTests
{
    private const string Heading = "## SQL Queries (WebSQL)";

    private static readonly string[] ReservedPrefixes = ["__gql_", "__param_", "__rls_ks", "p_rls_", "p_pd_", "gw_tf_"];

    private static WebSqlOptions Enabled() => new() { Enabled = true };

    private static string Build(WebSqlOptions? webSql, GatewayOptions? gateway = null) =>
        McpQueryGuideBuilder.Build(ReadPathSwitches.From(gateway ?? new GatewayOptions()), new GraphQLOptions(), webSqlOptions: webSql);

    private static string RepoRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current != null)
        {
            if (File.Exists(Path.Combine(current.FullName, "Autheris.sln")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new InvalidOperationException("Autheris.sln not found above " + AppContext.BaseDirectory);
    }

    [Fact]
    public void Issue1201_SqlSection_OmittedWhenWebSqlDisabledOrOptionsNull()
    {
        foreach (var guide in new[] { Build(null), Build(new WebSqlOptions { Enabled = false }) })
        {
            guide.ShouldNotContain(Heading);
            guide.ShouldNotContain("/api/v1/sql");
        }

        McpQueryGuideBuilder.Build(switches: null, new GraphQLOptions(), webSqlOptions: Enabled()).ShouldContain(Heading);
        McpQueryGuideBuilder.Build(switches: null, new GraphQLOptions(), webSqlOptions: new WebSqlOptions { Enabled = false })
            .ShouldNotContain("/api/v1/sql");
    }

    [Fact]
    public void Issue1201_SqlSection_DescribesDialectParametersPagingRefusalsTimeLimitsErrors()
    {
        var guide = Build(new WebSqlOptions
        {
            Enabled = true,
            MaxListParameterValues = 321,
            MaxListParameters = 6,
            MaxAllowedRows = 7777,
            DefaultMaxRows = 555,
            MaxQueryLength = 12345,
            ExecutionTimeoutSeconds = 47,
            Paging = new WebSqlPagingOptions { MaxOffset = 4321, TokenLifetimeMinutes = 9 }
        });

        foreach (var expected in new[]
        {
            "321", "6 lists", "7777", "555", "12345", "47 s", "4321", "9 minutes",
            "IN (@", "`next`", "`pagingUnavailable`", "order_by_required", "statement_has_limit", "offset_limit",
            "FILTER_ON_MASKED_COLUMN", "AGGREGATION_ON_MASKED_COLUMN", "convert_timezone", "application/problem+json",
            "/api/v1/sql/openapi.json", "SQL_PAGING_TOKEN_INVALID", "ORDER BY",
            "LEFT JOIN LATERAL", "OUTER APPLY", "CROSS APPLY"
        })
        {
            guide.ShouldContain(expected);
        }
    }

    [Fact]
    public void Issue1201_SqlSection_NamesQuerySqlAndSearchCatalogOnlyWhenEnabled()
    {
        var all = Build(Enabled());
        all.ShouldContain("**MCP Tool:** `query_sql`");
        all.ShouldContain("**Table Names:** `search_catalog`");

        var queryOff = Build(Enabled(), new GatewayOptions { Mcp = new McpOptions { DisabledTools = ["query_sql", "search_catalog"] } });
        queryOff.ShouldContain(Heading);
        queryOff.ShouldNotContain("**MCP Tool:**");
        queryOff.ShouldNotContain("**Table Names:**");
        queryOff.ShouldNotContain("query_sql");
        queryOff.ShouldNotContain("search_catalog");
    }

    [Fact]
    public void Issue1201_SqlSection_ContainsSharedExampleVerbatim()
    {
        var guide = Build(Enabled());

        guide.ShouldContain(WebSqlGuideExample.Sql);
        guide.ShouldContain(WebSqlGuideExample.ParametersJson);
        guide.ShouldContain(WebSqlGuideExample.RequestJson);
    }

    [Fact]
    public void Issue1201_SqlSection_DmlSentenceOnlyWhenAllowed()
    {
        Build(Enabled()).ShouldNotContain("`INSERT`");
        Build(new WebSqlOptions { Enabled = true, AllowDml = true }).ShouldContain("`INSERT`, `UPDATE` and `DELETE` are enabled");
    }

    [Fact]
    public void Issue1201_FeatureDoc_ContainsSharedExample()
    {
        var doc = File.ReadAllText(Path.Combine(RepoRoot(), "docs", "features", "f-data-02-governed-websql.md"));

        doc.ShouldContain(WebSqlGuideExample.Sql);
        doc.ShouldContain(WebSqlGuideExample.ParametersJson);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Issue1201_Sql_GivenWebSqlDisabledOrNullOrNullSwitches_WhenBuild_ThenNoSqlSectionAndNoSqlRoute()
    {
        var guides = new[]
        {
            Build(null),
            Build(new WebSqlOptions { Enabled = false }),
            McpQueryGuideBuilder.Build(switches: null, new GraphQLOptions(), webSqlOptions: null),
            McpQueryGuideBuilder.Build(switches: null, new GraphQLOptions(), webSqlOptions: new WebSqlOptions { Enabled = false })
        };

        foreach (var guide in guides)
        {
            guide.ShouldNotContain(Heading);
            guide.ShouldNotContain("/api/v1/sql");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Issue1201_Sql_GivenQuerySqlToolOrGroupOrMcpDisabled_WhenBuild_ThenQuerySqlNotNamedAndHttpExampleStillPresent()
    {
        var variants = new[]
        {
            new GatewayOptions { Mcp = new McpOptions { DisabledTools = ["query_sql"] } },
            new GatewayOptions { Mcp = new McpOptions { Tools = new McpToolGroupOptions { Query = false } } }
        };

        foreach (var gateway in variants)
        {
            var guide = Build(Enabled(), gateway);
            guide.ShouldContain(Heading);
            guide.ShouldContain("POST /api/v1/sql");
            guide.ShouldNotContain("query_sql");
        }

        var nullSwitches = McpQueryGuideBuilder.Build(switches: null, new GraphQLOptions(), webSqlOptions: Enabled());
        nullSwitches.ShouldContain("POST /api/v1/sql");
        nullSwitches.ShouldNotContain("query_sql");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Issue1201_Sql_GivenQuerySqlEnabled_WhenBuild_ThenStatesHttpContractAndExampleIsHttpOnly()
    {
        var guide = Build(Enabled());

        guide.ShouldContain("takes the same fields as the HTTP body (`sql`, `parameters`, `dataSource`, `page.size`, `next`; no `resultCache`)");
        guide.ShouldNotContain("`cursor`");
        guide.ShouldNotContain("`hasMore`");
        guide.ShouldContain("### Example: A Stored Statement Run With Values (HTTP)");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Issue1201_Sql_WhenBuild_ThenNoDataSourceNamesAllowListsReservedPrefixesOrFunctionNames()
    {
        var guide = Build(new WebSqlOptions
        {
            Enabled = true,
            DefaultDataSourceName = "sentinel-default-source"
        });

        guide.ShouldNotContain("sentinel-default-source");
        guide.ShouldNotContain("sentinel-allowed-source");
        guide.ShouldNotContain("AllowedDataSources");
        guide.ShouldNotContain("DefaultDataSourceName");
        guide.ShouldNotContain("DataSourceMappings");
        foreach (var prefix in ReservedPrefixes)
        {
            guide.ShouldNotContain(prefix);
        }

        guide.ShouldNotContain("rls_");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Issue1201_Sql_WhenBuild_ThenLimitIsIntegerLiteralOnlyAndNeverOffersLimitParameter()
    {
        var guide = Build(Enabled());

        guide.ShouldContain(McpQueryGuideBuilder.LimitLiteralSentence);
        guide.Replace(McpQueryGuideBuilder.LimitLiteralSentence, string.Empty).ShouldNotContain("LIMIT @");
        guide.ShouldNotContain("LIMIT @");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Issue1201_Sql_WhenBuild_ThenErrorSectionListsOnlyAllowListedExtensionMembers()
    {
        var guide = Build(Enabled());
        var start = guide.IndexOf("### Errors", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0);
        var errors = guide[start..];
        var end = errors.IndexOf("### Example", StringComparison.Ordinal);
        errors = end > 0 ? errors[..end] : errors;

        // The optional members named in the text must all be members of the problem allow-list.
        foreach (var member in new[] { "line", "column", "limit", "hint", "function", "construct", "columnName", "retryAfterSeconds" })
        {
            errors.ShouldContain($"`{member}`");
            ApiProblems.AllowedExtensionKeys.ShouldContain(member);
        }

        errors.ShouldNotContain("estimatedCost");
        errors.ShouldNotContain("maxAllowedCost");
    }

    [Fact]
    public void Issue1336_SqlSection_DocumentsV220ValueFormsCodesCommentsAndOffsetOrder()
    {
        var guide = Build(Enabled());

        // Value forms: zone-less timestamp & convert_timezone without Z, zoned with Z, date, time.
        guide.ShouldContain("`timestamp with time zone`");
        guide.ShouldContain("without `Z`");
        guide.ShouldContain("`date` values as `YYYY-MM-DD`");
        guide.ShouldContain("`time` values as `HH:mm:ss`");

        // Functions refused with 403 SQL_FUNCTION_NOT_PERMITTED (not SQL_POLICY_VIOLATION).
        guide.ShouldContain("`SQL_FUNCTION_NOT_PERMITTED` (with `function`, and `reason: federated`");

        // Comments: -- and non-nested /* */ stripped, nested/disallowed return 400 SQL_COMMENT_NOT_PERMITTED.
        guide.ShouldContain("400 `SQL_COMMENT_NOT_PERMITTED`");
        guide.ShouldNotContain("nested block comment is a syntax error");

        // Trino OFFSET before LIMIT / FETCH clause order.
        guide.ShouldContain("`OFFSET n` before `LIMIT m` or `FETCH`");
        guide.ShouldContain("`LIMIT m OFFSET n` fails with 400 `SQL_SYNTAX_ERROR`");
        guide.ShouldContain("`LIMIT m OFFSET n` is a syntax error");

        // Common error codes list.
        guide.ShouldContain("`UNKNOWN_COLUMN`");
        guide.ShouldContain("`SQL_COMMENT_NOT_PERMITTED`");
        guide.ShouldContain("`SQL_FUNCTION_NOT_PERMITTED`");
        guide.ShouldContain("`SQL_DATA_ERROR`");
        guide.ShouldContain("`SQL_CONSTRUCT_NOT_SUPPORTED` (with `construct`)");
    }

    [Fact]
    public void Issue1336_IntroAndResourceDescription_MentionSqlWhenEnabledAndRespectEffectiveToolSet()
    {
        var baseSwitches = ReadPathSwitches.From(new GatewayOptions());

        // Guide intro: disabled WebSQL mentions only GraphQL; enabled WebSQL mentions both.
        var noSqlGuide = McpQueryGuideBuilder.Build(baseSwitches, new GraphQLOptions(), webSqlOptions: new WebSqlOptions { Enabled = false });
        noSqlGuide.ShouldContain("gateway's GraphQL query dialect");
        noSqlGuide.ShouldNotContain("SQL (WebSQL) query dialect");

        var bothGuide = McpQueryGuideBuilder.Build(baseSwitches, new GraphQLOptions(), webSqlOptions: Enabled());
        bothGuide.ShouldContain("gateway's GraphQL and SQL (WebSQL) query dialects");

        // Effective tool set with only query_sql: mentions SQL (WebSQL) and never GraphQL.
        var sqlOnly = McpEffectiveToolSet.Create([McpDatasetTools.QuerySql], baseSwitches, session: null, isAuthBypassed: false);
        var sqlOnlyGuide = McpQueryGuideBuilder.Build(sqlOnly, new GraphQLOptions(), webSqlOptions: Enabled());
        sqlOnlyGuide.ShouldContain("gateway's SQL (WebSQL) query dialect");
        sqlOnlyGuide.ShouldNotContain("GraphQL", Case.Insensitive);

        // Resource description for autheris://api/docs/query-guide.
        var bothDesc = GatewayMcpServer.NativeResourceList(baseSwitches, webSqlEnabled: true)
            .Single(r => r.Uri == McpResourceProvider.QueryGuideDocUri).Description!;
        bothDesc.ShouldContain("GraphQL");
        bothDesc.ShouldContain("SQL (WebSQL)");

        var gqlOnlyDesc = GatewayMcpServer.NativeResourceList(baseSwitches, webSqlEnabled: false)
            .Single(r => r.Uri == McpResourceProvider.QueryGuideDocUri).Description!;
        gqlOnlyDesc.ShouldContain("GraphQL");
        gqlOnlyDesc.ShouldNotContain("SQL");

        var sqlOnlyDesc = GatewayMcpServer.NativeResourceList(sqlOnly, webSqlEnabled: true)
            .Single(r => r.Uri == McpResourceProvider.QueryGuideDocUri).Description!;
        sqlOnlyDesc.ShouldContain("SQL (WebSQL)");
        sqlOnlyDesc.ShouldNotContain("GraphQL", Case.Insensitive);
    }

    [Fact]
    public void Issue1375_SqlSection_DocumentsGovernedProcedureCallOnlyWhenProceduresEnabled()
    {
        var disabled = Build(Enabled(), new GatewayOptions
        {
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = false } }
        });
        disabled.ShouldNotContain("CALL <procedure_name>");

        var enabled = Build(Enabled(), new GatewayOptions
        {
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true } }
        });
        enabled.ShouldContain("CALL <procedure_name>(@p1, ...)");
        enabled.ShouldContain("param => @p1");
        enabled.ShouldContain("CALL <procedure_name>()");
    }

    [Fact]
    public void SqlSection_DocumentsMaskedAggregates_WithItsLimits_AndTheToolSchemasOfferIt()
    {
        var guide = Build(Enabled());

        guide.ShouldContain("`\"maskedAggregates\": \"null\"` (the string, not JSON `null`)");
        guide.ShouldContain("Still refused with the option");
        guide.ShouldContain("Send the option again with `next`");
        Build(new WebSqlOptions { Enabled = false }).ShouldNotContain("Shape without values");

        foreach (var tool in new[] { McpDatasetTools.QuerySql, McpDatasetTools.AnalyzeQuery })
        {
            McpDatasetTools.Definitions().Single(t => t.Name == tool).InputJsonSchema.ShouldContain("\"maskedAggregates\"");
        }
    }

    [Fact]
    public void Issue1492_SqlSection_DocumentsHttpResultCacheMaxAgeAndStore_WhileMcpKeepsNoResultCache()
    {
        var guide = Build(Enabled());

        guide.ShouldContain("maxAgeSeconds");
        guide.ShouldContain("store");
        guide.ShouldContain("deprecated `\"bypass\"`");
        guide.ShouldContain("max_age");
        guide.ShouldContain("store_disabled");
        guide.ShouldContain("no `resultCache`");
    }
}
