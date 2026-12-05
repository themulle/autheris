namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Autheris.Api.Cli;
using Autheris.Api.Endpoints;
using Autheris.Application.Analytics;
using Autheris.Application.Common;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Materialization;
using Autheris.Application.Sql.View;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Functions;
using Xunit;

public sealed class QueryLanguageReferenceTests
{
    private static readonly string[] InternalReservedPrefixes =
        ["__gql_", "__param_", "__rls_ks", "p_rls_", "p_pd_", "gw_tf_", "rls_"];

    private static string WriteWebSqlValue(object? value)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            WebSqlValueWriter.Write(writer, value);
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static IReadOnlyList<string> PublicStringConstants(Type type) =>
        type.GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string) && f.GetRawConstantValue() is string)
            .Select(f => (string)f.GetRawConstantValue()!)
            .Distinct(StringComparer.Ordinal)
            .ToList();

    [Fact]
    public void WebSqlReference_Header_StampsVersionWhenProvided_AndOmitsWhenBlank()
    {
        var unversioned = McpQueryGuideBuilder.BuildWebSqlReference();
        unversioned.ShouldStartWith("# Autheris WebSQL Reference\n");
        unversioned.ShouldNotContain("\nVersion:");
        unversioned.ShouldNotContain("\r");

        var versioned = McpQueryGuideBuilder.BuildWebSqlReference("v2.3.0");
        versioned.ShouldStartWith("# Autheris WebSQL Reference\nVersion: v2.3.0\n");
        versioned.ShouldNotContain("\r");

        var blankVersion = McpQueryGuideBuilder.BuildWebSqlReference("   ");
        blankVersion.ShouldNotContain("\nVersion:");
    }

    [Fact]
    public void GraphQlReference_Header_StampsVersionWhenProvided_AndOmitsWhenBlank()
    {
        var unversioned = McpQueryGuideBuilder.BuildGraphQlReference();
        unversioned.ShouldStartWith("# Autheris GraphQL Reference\n");
        unversioned.ShouldNotContain("\nVersion:");
        unversioned.ShouldNotContain("\r");

        var versioned = McpQueryGuideBuilder.BuildGraphQlReference("v2.3.0");
        versioned.ShouldStartWith("# Autheris GraphQL Reference\nVersion: v2.3.0\n");
        versioned.ShouldNotContain("\r");

        var blankVersion = McpQueryGuideBuilder.BuildGraphQlReference("   ");
        blankVersion.ShouldNotContain("\nVersion:");
    }

    [Fact]
    public void WebSqlReference_ValueForms_MatchLiveWebSqlValueWriter()
    {
        var reference = McpQueryGuideBuilder.BuildWebSqlReference("v2.3.0");

        var zonedDto = WriteWebSqlValue(new DateTimeOffset(2026, 3, 1, 14, 0, 0, TimeSpan.FromHours(2))).Trim('"');
        var zonedUtc = WriteWebSqlValue(new DateTime(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc)).Trim('"');
        var zoneless = WriteWebSqlValue(new DateTime(2026, 3, 1, 12, 0, 0, DateTimeKind.Unspecified)).Trim('"');
        var dateOnly = WriteWebSqlValue(new DateOnly(2026, 3, 1)).Trim('"');
        var timeOnly = WriteWebSqlValue(new TimeOnly(14, 30, 5, 125)).Trim('"');
        var interval = WriteWebSqlValue(new TimeSpan(1, 2, 3, 4)).Trim('"');
        var guid = WriteWebSqlValue(Guid.Parse("11111111-2222-3333-4444-555555555555")).Trim('"');
        var nan = WriteWebSqlValue(double.NaN).Trim('"');
        var posInf = WriteWebSqlValue(double.PositiveInfinity).Trim('"');
        var negInf = WriteWebSqlValue(double.NegativeInfinity).Trim('"');

        zonedDto.ShouldBe("2026-03-01T12:00:00Z");
        zonedUtc.ShouldBe("2026-03-01T12:00:00Z");
        zoneless.ShouldBe("2026-03-01T12:00:00");
        dateOnly.ShouldBe("2026-03-01");
        timeOnly.ShouldBe("14:30:05.125");
        interval.ShouldBe("1.02:03:04");
        guid.ShouldBe("11111111-2222-3333-4444-555555555555");
        nan.ShouldBe("NaN");
        posInf.ShouldBe("Infinity");
        negInf.ShouldBe("-Infinity");

        foreach (var token in new[]
        {
            "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'",
            "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF",
            "yyyy-MM-dd",
            "HH:mm:ss.FFFFFFF",
            zonedDto,
            zoneless,
            dateOnly,
            nan,
            posInf,
            negInf,
            "Base64"
        })
        {
            reference.ShouldContain(token);
        }

        reference.ShouldContain("without `Z`");
        reference.ShouldNotContain("also with `Z`");
    }

    [Fact]
    public void WebSqlReference_ClauseOrder_MatchesLiveFastSqlEngine()
    {
        Should.NotThrow(() => FastSqlEngine.Default.Parse("SELECT id FROM invoices ORDER BY id OFFSET 10 LIMIT 5".AsMemory()));
        Should.NotThrow(() => FastSqlEngine.Default.Parse("SELECT id FROM invoices ORDER BY id OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY".AsMemory()));
        Should.Throw<SqlSyntaxErrorException>(() => FastSqlEngine.Default.Parse("SELECT id FROM invoices ORDER BY id LIMIT 5 OFFSET 10".AsMemory()));

        var reference = McpQueryGuideBuilder.BuildWebSqlReference("v2.3.0");
        reference.ShouldContain("OFFSET");
        reference.ShouldContain("FETCH");
        reference.ShouldContain("OFFSET 10 LIMIT 5");
        reference.ShouldContain("LIMIT 5 OFFSET 10");
        reference.ShouldContain(McpQueryGuideBuilder.LimitLiteralSentence);
        reference.ShouldContain("SQL_SYNTAX_ERROR");
    }

    [Fact]
    public void WebSqlReference_CoversPagingRules_AllPagingUnavailableReasons_AndSelectableSort()
    {
        var reference = McpQueryGuideBuilder.BuildWebSqlReference("v2.3.0");

        var spec = WebSqlEndpoints.BuildOpenApiSpec(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true } });
        var components = (Dictionary<string, object>)spec["components"];
        var schemas = (Dictionary<string, object>)components["schemas"];
        var pagingSchema = (Dictionary<string, object>)schemas["WebSqlPagingUnavailable"];
        var pagingReasons = (string[])pagingSchema["enum"];

        pagingReasons.Length.ShouldBe(6);
        foreach (var reason in pagingReasons)
        {
            reference.ShouldContain($"`{reason}`");
        }

        reference.ShouldContain(KeysetLimits.MaxKeyColumns.ToString(CultureInfo.InvariantCulture));
        reference.ShouldContain("Oracle");
        reference.ShouldContain("NULL-safe");
        reference.ShouldContain("ORDER BY CASE @sort");
        reference.ShouldContain("(@p IS NULL OR col = @p)");
        reference.ShouldContain("view.orderBy");
        reference.ShouldContain(WebSqlGuideExample.RequestJson);
    }

    [Fact]
    public void WebSqlReference_CoversTimeZoneLimits_AndAllGovernedSqlErrorCodes()
    {
        var reference = McpQueryGuideBuilder.BuildWebSqlReference("v2.3.0");

        reference.ShouldContain("convert_timezone(from_zone, to_zone, ts)");
        reference.ShouldContain("convert_timezone(to_zone, zoned_ts)");
        reference.ShouldContain(TimeZoneCallValidator.MaxCallsPerStatement.ToString(CultureInfo.InvariantCulture));
        reference.ShouldContain(TimeZoneCallValidator.MaxNestingDepth.ToString(CultureInfo.InvariantCulture));
        reference.ShouldContain("DuckDB");

        foreach (var code in PublicStringConstants(typeof(GovernedSqlErrorCodes)))
        {
            reference.ShouldContain($"`{code}`");
        }

        foreach (var extraCode in new[]
        {
            WebSqlViewException.ErrorCode,
            WebSqlViewException.ViewNotAllowedCode,
            WebSqlMaterializationExpiredException.ErrorCode,
            SourceDriftErrors.SchemaMismatchCode,
            SourceDriftErrors.PermissionDeniedCode,
            "TRANSPORT_NOT_ALLOWED",
            "READ_ONLY_TOKEN",
            "SCOPE_CONCURRENCY_EXCEEDED",
            "QUERY_TIMEOUT",
            "TOKEN_BUDGET_EXCEEDED"
        })
        {
            reference.ShouldContain($"`{extraCode}`");
        }
    }

    [Fact]
    public void GraphQlReference_CoversAggregationConstants_StoredQueryExamples_AndErrorCodes()
    {
        var reference = McpQueryGuideBuilder.BuildGraphQlReference("v2.3.0");

        reference.ShouldContain(AggregationOptions.MaxTimeBucketedLimit.ToString(CultureInfo.InvariantCulture));
        reference.ShouldContain(McpQueryGuideBuilder.ListExample);
        reference.ShouldContain(McpQueryGuideBuilder.ConnectionExample);
        reference.ShouldContain(McpQueryGuideBuilder.AggregateExample);

        foreach (var op in new[] { "eq", "neq", "gt", "gte", "lt", "lte", "in", "nin", "isNull", "contains", "startsWith", "endsWith" })
        {
            reference.ShouldContain($"`{op}`");
        }

        foreach (var code in PublicStringConstants(typeof(AggregationErrorCodes)))
        {
            reference.ShouldContain($"`{code}`");
        }

        foreach (var gqlCode in new[]
        {
            "INVALID_QUERY",
            "INVALID_QUERY_OPTION",
            "KEYSET_PAGINATION_UNAVAILABLE",
            "REQUIRED_FILTER_COLUMN_MISSING",
            "FILTER_ON_MASKED_COLUMN",
            "AGGREGATION_ON_MASKED_COLUMN",
            "RELATION_KEY_MASKED",
            "CROSS_SOURCE_KEY_MASKED",
            "MASKED",
            "ROOT_FIELD_NOT_ALLOWED",
            "GRAPHQL_VALIDATION_FAILED",
            "GRAPHQL_PARSE_FAILED",
            "GRAPHQL_VARIABLE_INVALID",
            "QUERY_TOO_COMPLEX",
            "QUERY_TOO_DEEP",
            "TRANSPORT_NOT_ALLOWED",
            "RATE_LIMIT_EXCEEDED",
            "SCOPE_CONCURRENCY_EXCEEDED"
        })
        {
            reference.ShouldContain($"`{gqlCode}`");
        }

        reference.ShouldContain("queryMetrics");
        reference.ShouldContain("Subscriptions");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WebSqlReference_IsLanguageIsolated_AndTokenIndependent()
    {
        var reference = McpQueryGuideBuilder.BuildWebSqlReference("v2.3.0");

        reference.ShouldNotContain("GraphQL", Case.Insensitive);
        reference.ShouldNotContain("query_graphql", Case.Insensitive);
        reference.ShouldNotContain("TableRootsOnlyScopes", Case.Insensitive);
        reference.ShouldNotContain("Relay", Case.Insensitive);
        reference.ShouldNotContain("Your limits", Case.Insensitive);

        foreach (var forbiddenConfigOrNumber in new[]
        {
            "AllowedDataSources",
            "DefaultDataSourceName",
            "DataSourceMappings",
            "MaxStatementCost",
            "MaxAllowedRows",
            "DefaultMaxRows",
            "64000",
            "64,000",
            "10000",
            "10,000",
            "30 s",
            "15 minutes"
        })
        {
            reference.ShouldNotContain(forbiddenConfigOrNumber);
        }

        foreach (var prefix in InternalReservedPrefixes)
        {
            reference.ShouldNotContain(prefix);
        }

        reference.ShouldContain("describe_my_access");
        reference.ShouldContain("/api/v1/me/limits");
        reference.ShouldContain("truncated");
        reference.ShouldContain("pagingUnavailable");
        reference.ShouldContain("Retry-After");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void GraphQlReference_IsLanguageIsolated_AndTokenIndependent()
    {
        var reference = McpQueryGuideBuilder.BuildGraphQlReference("v2.3.0");

        reference.ShouldNotContain("WebSQL", Case.Insensitive);
        reference.ShouldNotContain("/api/v1/sql", Case.Insensitive);
        reference.ShouldNotContain("query_sql", Case.Insensitive);
        reference.ShouldNotContain("Trino", Case.Insensitive);
        reference.ShouldNotContain("SQL_", Case.Insensitive);
        reference.ShouldNotContain("Your limits", Case.Insensitive);

        foreach (var forbiddenConfigOrNumber in new[]
        {
            "MaxResponseRows",
            "MaxAllowedComplexity",
            "MaxAllowedExecutionDepth",
            "MaxAggregateRowBudget",
            "MaxSubscriptionsPerSubject",
            "MaxSubscriptionsPerTenant",
            "5000",
            "5,000",
            "50000",
            "50,000",
            "10000",
            "10,000"
        })
        {
            reference.ShouldNotContain(forbiddenConfigOrNumber);
        }

        reference.ShouldContain("describe_my_access");
        reference.ShouldContain("/api/v1/me/limits");
        reference.ShouldContain("truncated");
        reference.ShouldContain("Retry-After");
    }

    [Fact]
    public void QueryReferenceCli_ExportsBothFilesWithLfAndVersion_AndRejectsInvalidArgs()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "autheris-qref-" + Guid.NewGuid().ToString("N"));
        try
        {
            var exit = QueryReferenceCli.Run(["export-query-reference", "--out", tempDir, "--version", "v2.3.0"]);
            exit.ShouldBe(0);

            var sqlPath = Path.Combine(tempDir, QueryReferenceCli.WebSqlFileName);
            var gqlPath = Path.Combine(tempDir, QueryReferenceCli.GraphQlFileName);
            File.Exists(sqlPath).ShouldBeTrue();
            File.Exists(gqlPath).ShouldBeTrue();

            var sqlBytes = File.ReadAllBytes(sqlPath);
            var gqlBytes = File.ReadAllBytes(gqlPath);
            AssertUtf8NoBomAndLf(sqlBytes);
            AssertUtf8NoBomAndLf(gqlBytes);

            Encoding.UTF8.GetString(sqlBytes).ShouldStartWith("# Autheris WebSQL Reference\nVersion: v2.3.0\n");
            Encoding.UTF8.GetString(gqlBytes).ShouldStartWith("# Autheris GraphQL Reference\nVersion: v2.3.0\n");

            var unversionedDir = Path.Combine(tempDir, "unversioned");
            QueryReferenceCli.Run(["--export-query-reference", "--out", unversionedDir]).ShouldBe(0);
            File.Exists(Path.Combine(unversionedDir, QueryReferenceCli.WebSqlFileName)).ShouldBeTrue();
            File.Exists(Path.Combine(unversionedDir, QueryReferenceCli.GraphQlFileName)).ShouldBeTrue();

            QueryReferenceCli.Run(["export-query-reference"]).ShouldNotBe(0);
            QueryReferenceCli.Run(["export-query-reference", "--out"]).ShouldNotBe(0);
            QueryReferenceCli.Run(["export-query-reference", "--out", tempDir, "--version"]).ShouldNotBe(0);
            QueryReferenceCli.Run(["export-query-reference", "--out", tempDir, "--bogus"]).ShouldNotBe(0);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private static void AssertUtf8NoBomAndLf(byte[] bytes)
    {
        bytes.Length.ShouldBeGreaterThan(0);
        if (bytes.Length >= 3)
        {
            (bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF).ShouldBeFalse("Output must be UTF-8 without BOM.");
        }

        bytes.ShouldNotContain((byte)'\r');
    }

    [Fact]
    public void WebSqlReference_DocumentsResultCacheMaxAgeAndStore_WhileMcpKeepsNoResultCache()
    {
        var reference = McpQueryGuideBuilder.BuildWebSqlReference("v2.5.0");

        reference.ShouldContain("maxAgeSeconds");
        reference.ShouldContain("store");
        reference.ShouldContain("deprecated `\"bypass\"`");
        reference.ShouldContain("max_age");
        reference.ShouldContain("store_disabled");
        reference.ShouldContain("(no `resultCache`)");
    }

    private static readonly string[] DeniedNames = ["pg_sleep", "dblink", "lo_import", "xp_cmdshell", "load_extension", "sys_eval", "read_csv", "timezone"];

    [Fact]
    [Trait("Category", "Security")]
    public void GeneratedText_ContainsNoInstanceNamesSourceNamesOrDeniedNames()
    {
        var reference = McpQueryGuideBuilder.BuildWebSqlReference("v1.0.0");
        var guide = McpQueryGuideBuilder.Build(ReadPathSwitches.From(new GatewayOptions()), new GraphQLOptions(), webSqlOptions: new WebSqlOptions { Enabled = true });

        foreach (var text in new[] { reference, guide })
        {
            foreach (var denied in DeniedNames)
            {
                System.Text.RegularExpressions.Regex.IsMatch(text, @"\b" + denied + @"\b").ShouldBeFalse(denied);
            }

            text.ShouldNotContain("AdditionalAllowedFunctions");
        }
    }

    [Fact]
    public void WebSqlReference_FunctionSections_AreGeneratedFromCatalogCoreSet()
    {
        var reference = McpQueryGuideBuilder.BuildWebSqlReference("v1.0.0");
        var admitted = SqlDialectMapper.AdmittedDialects
            .Select(static d => SqlDialectMapper.TryToTargetDialect(d, out var t) ? t : (TargetSqlDialect?)null)
            .Where(static t => t.HasValue).Select(static t => t!.Value).Distinct().ToArray();
        var set = SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.CoreOnly(), admitted, null, timeZoneConversionAvailable: false);
        var core = set.Functions.Where(static f => f.Scope == SqlFunctionScope.Core).ToArray();

        core.ShouldNotBeEmpty();
        foreach (var f in core)
        {
            reference.ShouldContain("| `" + f.Name + "` |");
            foreach (var s in f.Signatures)
            {
                reference.ShouldContain(f.Name + "(" + string.Join(", ", s.Args) + ") -> " + s.Returns);
            }
        }

        foreach (var c in set.Constructs)
        {
            reference.ShouldContain(c.Syntax);
        }

        reference.ShouldContain("`reason: federated`");
        reference.ShouldNotContain("Only functions on the gateway's dialect allowlist");
    }
}
