namespace Autheris.Tests.Unit.Sql;

using System;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Sql.Cost;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.TestDoubles;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>Client SQL on Arrow export, async jobs and OLAP pays the WebSQL statement cost from the caller's bucket (#1556 A1).</summary>
public sealed class ClientSqlCostMeterTests
{
    private static readonly ClaimsPrincipal User = new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "alice")], "Test"));

    private static GatewayOptions Options(int maxStatementCost = 2000) =>
        new() { WebSql = new WebSqlOptions { Cost = new WebSqlCostOptions { MaxStatementCost = maxStatementCost } } };

    private static Task<int> Estimate(ISqlEngine? engine, string sql) => ClientSqlCostMeter.EstimateAsync(engine, sql, Options(), CancellationToken.None);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Estimate_UnparsableSql_IsPricedAsAnUnboundedScan()
    {
        var unparsable = await Estimate(new FastSqlEngine(), "SELECT * FROM t QUALIFY ??? ((");
        var unboundedScan = await Estimate(new FastSqlEngine(), "SELECT * FROM sales.public.orders");

        unparsable.ShouldBe(unboundedScan);
        unparsable.ShouldBeGreaterThan(1);
        (await Estimate(null, "SELECT 1")).ShouldBe(unboundedScan);
    }

    [Fact]
    public async Task Estimate_UsesTheWebSqlEstimator_AtTheWebSqlRowLimit()
    {
        var bounded = await Estimate(new FastSqlEngine(), "SELECT id FROM sales.public.orders LIMIT 10");
        var crossJoin = await Estimate(new FastSqlEngine(), "SELECT a.id FROM sales.public.orders a CROSS JOIN sales.public.orders b");

        bounded.ShouldBeLessThan(crossJoin);
        crossJoin.ShouldBeLessThan(2000);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Admit_OverCost_Throws()
    {
        var quota = new FakeQueryCostQuota { Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.OverCost, max: 50) };

        var ex = await Should.ThrowAsync<SqlCostExceededException>(() => ClientSqlCostMeter.AdmitAsync(quota, User, 80, Options(50), CancellationToken.None));

        ex.EstimatedCost.ShouldBe(80);
        ex.MaxAllowedCost.ShouldBe(50);
        var request = quota.Admits.ShouldHaveSingleItem();
        request.EstimatedCost.ShouldBe(80);
        request.TransportMaxCost.ShouldBe(50);
        request.CapByTierMaxCostPerQuery.ShouldBeFalse();
        request.Principal.ShouldBeSameAs(User);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Admit_QuotaExhausted_Throws()
    {
        var quota = new FakeQueryCostQuota { Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.QuotaExhausted, retryAfter: 9) };

        var ex = await Should.ThrowAsync<SqlQuotaExhaustedException>(() => ClientSqlCostMeter.AdmitAsync(quota, User, 10, Options(), CancellationToken.None));

        ex.RetryAfterSeconds.ShouldBe(9);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Admit_QuotaBackendFailure_FailsClosed()
    {
        var quota = new FakeQueryCostQuota { Outcome = _ => throw new InvalidOperationException("redis down") };

        await Should.ThrowAsync<SqlQuotaUnavailableException>(() => ClientSqlCostMeter.AdmitAsync(quota, User, 10, Options(), CancellationToken.None));
    }

    [Fact]
    public async Task Settle_UsesActualCost_AndRefundReturnsTheReservation()
    {
        var quota = new FakeQueryCostQuota();
        var admitted = FakeQueryCostQuota.Admission(QueryCostOutcome.Admitted, reserved: 500, tag: "a");
        var refunded = FakeQueryCostQuota.Admission(QueryCostOutcome.Admitted, reserved: 600, tag: "b");

        await ClientSqlCostMeter.SettleAsync(quota, admitted, 0, TimeSpan.Zero, failed: false, Options(), null);
        await ClientSqlCostMeter.RefundAsync(quota, refunded, null);

        var settles = quota.Settles.ToList();
        settles.Count.ShouldBe(2);
        settles[0].Admission.ShouldBe(admitted);
        settles[0].ActualCost.ShouldBeInRange(1, 499);
        settles[1].ShouldBe((refunded, 0));
    }

    [Fact]
    public async Task EstimateAndAdmit_WithoutQuota_AnalyzesNothing()
    {
        (await ClientSqlCostMeter.EstimateAndAdmitAsync(null, null, User, "SELECT 1", Options(), CancellationToken.None)).ShouldBeNull();
    }
}
