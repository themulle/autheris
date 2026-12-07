namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Cost;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using FluentAssertions;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using Xunit;

public sealed class WebSqlStatementCostTests
{
    private const string Ordered = "SELECT id FROM t ORDER BY id";
    private static readonly SqlRowLimit Limit = new(1000, 10000);

    private static SqlQueryMetadata Meta(string sql) => FastSqlEngine.Default.Analyze(sql.AsMemory());

    private static GatewayOptions Options(Action<QueryCostOptions>? cost = null, WebSqlCostOptions? webSqlCost = null)
    {
        var q = new QueryCostOptions();
        cost?.Invoke(q);
        return new GatewayOptions
        {
            QueryCost = q,
            WebSql = new WebSqlOptions { Cost = webSqlCost ?? new WebSqlCostOptions() },
        };
    }

    private static ClientQuotaPolicy Policy(int capacity, int? maxRows = null) =>
        new(ClientTier.Standard, 250, 10, capacity, 1.0, true, MaxResultRows: maxRows);

    private static readonly IReadOnlyList<WebSqlIndexHint> Hints = new[] { new WebSqlIndexHint("t", "NO_USABLE_INDEX", Array.Empty<string>()) };

    [Theory]
    [InlineData(6000, 1000, 1000)]
    [InlineData(6000, 10000, 6000)]
    [InlineData(500, 10000, 500)]
    public void EffectiveCeiling_IsMinOfInstallationAndCapacity(int maxStatement, int capacity, int expected)
    {
        var cost = new WebSqlCostOptions { MaxStatementCost = maxStatement };
        WebSqlStatementCost.EffectiveCeiling(cost, Policy(capacity)).Should().Be(expected);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public void InstallationCeiling_ZeroFallsBackToDefault(int configured)
    {
        WebSqlStatementCost.InstallationCeiling(new WebSqlCostOptions { MaxStatementCost = configured })
            .Should().Be(WebSqlCostOptions.DefaultMaxStatementCost);
        WebSqlStatementCost.InstallationCeiling(null).Should().Be(WebSqlCostOptions.DefaultMaxStatementCost);
    }

    [Fact]
    public void EffectiveRowLimit_CapsByPolicyMaxResultRows()
    {
        var limit = WebSqlStatementCost.EffectiveRowLimit(new WebSqlOptions { DefaultMaxRows = 1000, MaxAllowedRows = 10000 }, null, 100);
        limit.DefaultMaxRows.Should().Be(100);
        limit.MaxAllowedRows.Should().Be(100);
    }

    [Fact]
    public void EffectiveRowLimit_NoPolicyCap_KeepsRequested()
    {
        var requested = new SqlRowLimit(50, 60);
        WebSqlStatementCost.EffectiveRowLimit(new WebSqlOptions(), requested, null).Should().Be(requested);
        WebSqlStatementCost.EffectiveRowLimit(new WebSqlOptions(), requested, 0).Should().Be(requested);
    }

    [Fact]
    public void Estimate_NoPage_EqualsEstimatorWithDefaultAnalysisOptions()
    {
        var o = Options();
        var m = Meta("SELECT a.id FROM t a JOIN t b ON a.id = b.id");
        int expected = SqlStatementCostEstimator.EstimateCost(m, Limit, o.QueryCost, new QueryAnalysisOptions(), o.WebSql.Cost, maxAffectedRows: o.WebSql.MaxAffectedRows);
        WebSqlStatementCost.Estimate(m, Limit, null, null, o).Should().Be(expected);
    }

    [Fact]
    public void Estimate_Page_PricesPageSizeWithoutUnboundedPenalty()
    {
        var o = Options();
        var m = Meta(Ordered);
        // base 1 + ceil(0.5 * 50), no unbounded-scan penalty.
        WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(50, 0), null, o).Should().Be(26);
        WebSqlStatementCost.Estimate(m, Limit, null, null, o).Should().BeGreaterThan(26);
    }

    [Fact]
    public void Estimate_PagedAggregate_AppliesAggregateWeight()
    {
        var o = Options();
        var m = Meta("SELECT region, COUNT(*) FROM t GROUP BY region ORDER BY region");
        int plain = WebSqlStatementCost.Estimate(Meta(Ordered), Limit, new SqlPagePricing(100, 0), null, o);
        int agg = WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(100, 0), null, o);
        Assert.True(agg < plain);
    }

    [Fact]
    public void Estimate_PageOffset_AddsOffsetTerm()
    {
        var o = Options();
        var m = Meta(Ordered);
        int at0 = WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(50, 0), null, o);
        int at200 = WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(50, 200), null, o);
        (at200 - at0).Should().Be(2);
    }

    [Fact]
    public void Estimate_PagedWithIndexHints_AppliesSurchargeOnPageRows()
    {
        var o = Options();
        var m = Meta(Ordered);
        int plain = WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(50, 0), null, o);
        int hinted = WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(50, 0), Hints, o);
        (hinted - plain).Should().Be(25);
    }

    [Fact]
    public void Estimate_UnpagedWithIndexHints_NoSurcharge()
    {
        var o = Options();
        var m = Meta(Ordered);
        WebSqlStatementCost.Estimate(m, Limit, null, Hints, o).Should().Be(WebSqlStatementCost.Estimate(m, Limit, null, null, o));
    }

    [Fact]
    public void Estimate_Dml_IgnoresPage()
    {
        var o = Options();
        var m = Meta("DELETE FROM t WHERE id = 1");
        WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(1, 0), Hints, o)
            .Should().Be(WebSqlStatementCost.Estimate(m, Limit, null, null, o));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Estimate_ExtremePageSizeAndOffset_SaturatesAndNeverUnderflows()
    {
        var o = Options();
        var m = Meta(Ordered);
        int cost = WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(int.MaxValue, long.MaxValue), Hints, o);
        cost.Should().Be(int.MaxValue);
        WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(int.MaxValue, 0), null, o).Should().BeGreaterThan(1_000_000);
        WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(50, long.MaxValue), null, o).Should().BeGreaterThan(1_000_000);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(-1.0)]
    public void Estimate_NaNOrNegativeWeights_DeniedNotZero(double weight)
    {
        var m = Meta(Ordered);
        var rowFactor = Options(c => c.RowCostFactor = weight);
        WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(50, 0), null, rowFactor).Should().Be(int.MaxValue);
        WebSqlStatementCost.Estimate(m, Limit, null, null, rowFactor).Should().Be(int.MaxValue);

        var aggWeight = Options(webSqlCost: new WebSqlCostOptions { AggregateRowCostWeight = weight });
        WebSqlStatementCost.Estimate(m, Limit, new SqlPagePricing(50, 0), null, aggWeight).Should().Be(int.MaxValue);
    }
}
