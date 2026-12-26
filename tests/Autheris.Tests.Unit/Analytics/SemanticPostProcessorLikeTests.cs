namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Nodes;
using Xunit;

public sealed class SemanticPostProcessorLikeTests
{

    [Theory]
    [InlineData("", "", true)]
    [InlineData("", "%", true)]
    [InlineData("", "%%%", true)]
    [InlineData("", "_", false)]
    [InlineData("abc", "abc", true)]
    [InlineData("ABC", "aBc", true)]
    [InlineData("abcdef", "a%f", true)]
    [InlineData("abcdef", "a%z", false)]
    [InlineData("abcdef", "%cd%", true)]
    [InlineData("abcdef", "a_c_ef", true)]
    [InlineData("abcdef", "a_ef", false)]
    [InlineData("abc", "a__c", false)]
    [InlineData("a\nb", "%", true)]
    [InlineData("a\nb", "a%b", true)]
    [InlineData("a\nb", "a_b", true)]
    [InlineData("a\r\nb", "a__b", true)]
    [InlineData("abc\n", "abc", false)]
    [InlineData("abc\n", "abc%", true)]
    [InlineData("abc\n", "abc_", true)]
    [InlineData("100%", "100\\%", true)]
    [InlineData("100x", "100\\%", false)]
    [InlineData("a_b", "a\\_b", true)]
    [InlineData("axb", "a\\_b", false)]
    [InlineData("a\\b", "a\\\\b", true)]
    [InlineData("ab", "a\\b", true)]
    [InlineData("a\\", "a\\", true)]
    [InlineData("xxa%b", "%a\\%b", true)]
    [InlineData("xxa%b", "%a\\%c", false)]
    public void MatchSqlLike_HandlesWildcardsEscapesCaseAndNewlines(string input, string pattern, bool expected)
    {
        SemanticPostProcessor.MatchSqlLike(input, pattern).ShouldBe(expected);
    }

    [Fact]
    public void MatchSqlLike_PathologicalPatternAgainstLongText_GrowsLinearlyWithTheTextLength()
    {
        const string pattern = "%a%a%a%a%a%a%a%a%b";
        const int small = 20_000;
        const int factor = 16;

        // Warm up JIT before timing.
        SemanticPostProcessor.MatchSqlLike("aaaaaaaaab", pattern).ShouldBeTrue();

        var smallTicks = BestOf(5, small, pattern);
        var largeTicks = BestOf(5, small * factor, pattern);

        // Linear growth gives a ratio near 16, quadratic growth near 256; the bound compares growth, not wall time, so it does not
        // depend on the speed of the machine. The best of several runs removes scheduling noise.
        ((double)largeTicks / Math.Max(1, smallTicks)).ShouldBeLessThan(factor * 4d);
    }

    private static long BestOf(int runs, int length, string pattern)
    {
        var nonMatching = new string('a', length);
        var matching = nonMatching + "b";
        var best = long.MaxValue;
        for (var i = 0; i < runs; i++)
        {
            var start = Stopwatch.GetTimestamp();
            SemanticPostProcessor.MatchSqlLike(nonMatching, pattern).ShouldBeFalse();
            SemanticPostProcessor.MatchSqlLike(matching, pattern).ShouldBeTrue();
            best = Math.Min(best, Stopwatch.GetTimestamp() - start);
        }

        return best;
    }

    [Fact]
    public void ApplyFilter_LikeAndNotLike_HandleNewlinesEscapesAndCustomEscape()
    {
        var rows = new List<Dictionary<string, object?>>
        {
            new(StringComparer.OrdinalIgnoreCase) { ["label"] = "alpha\nbeta" },
            new(StringComparer.OrdinalIgnoreCase) { ["label"] = "alpha\n" },
            new(StringComparer.OrdinalIgnoreCase) { ["label"] = "100% legit" },
            new(StringComparer.OrdinalIgnoreCase) { ["label"] = "100x legit" },
            new(StringComparer.OrdinalIgnoreCase) { ["label"] = null }
        };

        var col = new ColumnReference(new SqlQualifiedName([new SqlIdentifier("label", false)]));

        var multilineMatches = SemanticPostProcessor.ApplyFilter(
            rows,
            new LikeExpression(col, new LiteralExpression("%", LiteralType.String)),
            parameters: null);
        multilineMatches.Select(r => r["label"]).ShouldBe(["alpha\nbeta", "alpha\n", "100% legit", "100x legit"]);

        var notTrailingNewline = SemanticPostProcessor.ApplyFilter(
            rows,
            new LikeExpression(col, new LiteralExpression("alpha", LiteralType.String), IsNotLike: true),
            parameters: null);
        notTrailingNewline.Select(r => r["label"]).ShouldBe(["alpha\nbeta", "alpha\n", "100% legit", "100x legit"]);

        var escapedPercent = SemanticPostProcessor.ApplyFilter(
            rows,
            new LikeExpression(col, new LiteralExpression("100\\% %", LiteralType.String)),
            parameters: null);
        escapedPercent.Select(r => r["label"]).ShouldBe(["100% legit"]);

        var customEscape = SemanticPostProcessor.ApplyFilter(
            rows,
            new LikeExpression(
                col,
                new LiteralExpression("100!% %", LiteralType.String),
                Escape: new LiteralExpression("!", LiteralType.String)),
            parameters: null);
        customEscape.Select(r => r["label"]).ShouldBe(["100% legit"]);
    }

    [Fact]
    public async Task SemanticWebSql_PostFilterLikeAndNotLike_HandleNewlinesAndLongPathologicalPattern()
    {
        var opts = Options.Create(new GatewayOptions());
        var catalog = new InMemorySemanticCatalog(opts);
        var manifest = new DbtSemanticManifest(
            SemanticModels:
            [
                new DbtSemanticModel(
                    Name: "orders",
                    Description: "Order facts",
                    NodeRelation: "sqlsrv.dbo.orders",
                    Entities: [new DbtEntity("order_id", "primary")],
                    Measures: [new DbtMeasure("revenue", "sum", "amount", "Revenue", "EUR")],
                    Dimensions: [new DbtDimension("region", "categorical", "Region")])
            ],
            Metrics:
            [
                new DbtMetric("total_revenue", "simple", "Total", "Total", null, null, ["region"], ["revenue"], new Dictionary<string, string>())
            ],
            Version: "1.12");

        await catalog.RegisterManifestAsync(manifest);

        var longText = new string('a', 10_000);
        var metricService = new StubMetricQueryService(
        [
            new AggregationGroupRow(
                new Dictionary<string, object?> { ["region"] = "EU\nNorth" },
                Count: 5,
                new Dictionary<string, object?> { ["total_revenue"] = 100m }),
            new AggregationGroupRow(
                new Dictionary<string, object?> { ["region"] = "EU\n" },
                Count: 5,
                new Dictionary<string, object?> { ["total_revenue"] = 200m }),
            new AggregationGroupRow(
                new Dictionary<string, object?> { ["region"] = longText },
                Count: 5,
                new Dictionary<string, object?> { ["total_revenue"] = 300m })
        ]);

        var webSql = new SemanticWebSqlExecutionService(catalog, metricService, opts);
        var user = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("sub", "user-like"),
            new Claim("tenant_id", "default")
        ], "TestAuth"));

        // Outer WHERE with NOT LIKE against exact "EU" must keep "EU\n" (trailing newline is NOT ignored).
        var notLikeResult = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "SELECT * FROM (SELECT region, total_revenue FROM semantic.metrics GROUP BY region) q WHERE region NOT LIKE 'EU' AND region LIKE 'EU%'"),
            user);
        notLikeResult.RowCount.ShouldBe(2);
        notLikeResult.Rows.Select(r => r["region"]).ShouldBe(["EU\nNorth", "EU\n"]);

        // HAVING with pathological LIKE pattern over long text must finish cleanly without regex timeout.
        await WallClockLimit.ShouldHoldForAsync(TimeSpan.FromMilliseconds(500), async () =>
        {
            var pathologicalResult = await webSql.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest(
                    "SELECT region, total_revenue FROM semantic.metrics GROUP BY region HAVING region LIKE '%a%a%a%a%a%a%a%a%b'"),
                user);
            pathologicalResult.RowCount.ShouldBe(0);
        });
    }

    private sealed class StubMetricQueryService(IReadOnlyList<AggregationGroupRow> rows) : ISemanticMetricQueryService
    {
        public Task<MetricQueryResult> QueryMetricsAsync(ClaimsPrincipal principal, MetricQueryRequest request, CancellationToken ct = default)
        {
            var metadata = new AggregationMetadata(5, SmallGroupStrategy.Suppress, false, 0, 0, false, false, MinGroupSizeSource.Default);
            return Task.FromResult(new MetricQueryResult(
                Metrics: request.Metrics,
                ManifestVersion: "1.12",
                Groups: rows,
                Totals: null,
                Metadata: metadata,
                MetricDefinitions: new Dictionary<string, MetricDefinitionSummary>())
            {
                Backend = SemanticBackendKind.SqlEngine,
                Enforcement = SemanticEnforcementMode.AutherisGateway
            });
        }
    }
}
