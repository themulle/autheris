namespace Autheris.Tests.Unit.Sql;

using System;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Cost;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Sql.ResultCache;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>The executor prices the page it actually binds, and never delivers more rows than the principal's result-row cap.</summary>
public sealed class GovernedSqlExecutorPagePricingTests
{
    private const string Ordered = GovernedResultCachePipeline.Sql;

    private static IScopeQueryExecutionGuard Guard(int? maxResultRows) =>
        new ScopeQueryExecutionGuard(new FixedTierResolver(new ClientQuotaPolicy(ClientTier.Standard, 250, 10, 10_000, 100.0, true, MaxResultRows: maxResultRows)));

    private static GovernedResultCachePipeline Create(ScriptedCostQuota quota, int? maxResultRows = null, int rows = 10, long maxOffset = 10_000)
    {
        var pipeline = new GovernedResultCachePipeline(rows: rows, maxOffset: maxOffset, primaryKey: ["id"], costQuota: quota, scopeGuard: Guard(maxResultRows));
        pipeline.SourceFor = (_, values) => WebSqlKeysetPagingTests.SeekRows(rows, values);
        return pipeline;
    }

    private static int Priced(GovernedResultCachePipeline pipeline, string sql, SqlPagePricing? page)
    {
        var meta = FastSqlEngine.Default.Analyze(sql.AsMemory());
        return WebSqlStatementCost.Estimate(meta, SqlRowLimit.For(pipeline.Options.WebSql), page, null, pipeline.Options);
    }

    [Fact]
    public async Task OffsetPage_AdmitsPageSizeRowsPlusOffsetTerm()
    {
        var quota = new ScriptedCostQuota();
        using var pipeline = Create(quota);

        await pipeline.RunAsync(page: new SqlPageWindow(200, 50, 5), participate: false);

        // base 1 + ceil(0.5 * 50) + ceil(200 / 100)
        quota.Estimates.ShouldBe([28]);
    }

    [Fact]
    public async Task KeysetContinuation_AdmitsPageSizeRowsWithoutOffsetTerm()
    {
        var quota = new ScriptedCostQuota();
        using var pipeline = Create(quota, rows: 12, maxOffset: 4);

        var first = await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1), participate: false);
        var runs = new System.Collections.Generic.List<CachePipelineRun> { first };
        while (runs[^1].Page!.NextToken is { } next && runs.Count < 12)
        {
            runs.Add(await pipeline.RunAsync(nextToken: next, participate: false));
        }

        runs.Count.ShouldBeGreaterThan(4);
        // base 1 + ceil(0.5 * 2) = 2; an offset page past the first window adds one offset unit.
        quota.Estimates[0].ShouldBe(2);
        quota.Estimates[1].ShouldBe(3);
        quota.Estimates.Skip(3).ShouldAllBe(e => e == 2);
    }

    [Fact]
    public async Task PageOnStatementWithLimit_PricedAsToday()
    {
        var quota = new ScriptedCostQuota();
        using var pipeline = Create(quota);
        const string sql = "SELECT id, name FROM crm.customers ORDER BY id LIMIT 20";

        await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 50, 1), participate: false);

        quota.Estimates.ShouldBe([Priced(pipeline, sql, null)]);
    }

    [Fact]
    public async Task NoPage_PricedAsToday()
    {
        var quota = new ScriptedCostQuota();
        using var pipeline = Create(quota);

        await pipeline.RunAsync(participate: false);

        quota.Estimates.ShouldBe([Priced(pipeline, Ordered, null)]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PageNotBound_NeverPricedAtPageSize()
    {
        var quota = new ScriptedCostQuota();
        using var pipeline = Create(quota);

        // No ORDER BY: the page cannot be applied, so the statement keeps its full price.
        const string noOrder = "SELECT id, name FROM crm.customers";
        await pipeline.RunAsync(sql: noOrder, page: new SqlPageWindow(0, 5, 1), participate: false);
        const string withLimit = "SELECT id, name FROM crm.customers ORDER BY id LIMIT 500";
        await pipeline.RunAsync(sql: withLimit, page: new SqlPageWindow(0, 5, 1), participate: false);

        quota.Estimates.ShouldBe([Priced(pipeline, noOrder, null), Priced(pipeline, withLimit, null)]);
        quota.Estimates.ShouldAllBe(e => e > Priced(pipeline, Ordered, new SqlPagePricing(5, 0)));

        // DML never takes a page: it is refused before any admission.
        await Should.ThrowAsync<SqlPagingUnsupportedException>(() =>
            pipeline.RunAsync(sql: "DELETE FROM crm.customers WHERE id = 1", page: new SqlPageWindow(0, 5, 1), participate: false));
        quota.Estimates.Count.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PageSizeAboveLeaseMaxResultRows_IsClampedToLease()
    {
        var quota = new ScriptedCostQuota();
        using var pipeline = Create(quota, maxResultRows: 3);

        var run = await pipeline.RunAsync(page: new SqlPageWindow(0, 5000, 1), participate: false);

        run.Rows.Count.ShouldBe(3);
        run.Page!.Page!.Size.ShouldBe(3);
        quota.Estimates.ShouldBe([Priced(pipeline, Ordered, new SqlPagePricing(3, 0))]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PageSizeAboveLeaseCap_KeysetContinuationWithClampedSize_Validates()
    {
        var quota = new ScriptedCostQuota();
        using var pipeline = Create(quota, maxResultRows: 2, rows: 12, maxOffset: 2);

        var run = await pipeline.RunAsync(page: new SqlPageWindow(0, 5000, 1), participate: false);
        int pages = 1;
        while (run.Page!.NextToken is { } next && pages < 12)
        {
            run = await pipeline.RunAsync(page: new SqlPageWindow(0, 5000, 1), nextToken: next, participate: false);
            run.Rows.Count.ShouldBeLessThanOrEqualTo(2);
            pages++;
        }

        // Pages past the offset window continue by keyset; every token carries the clamped size and validates.
        run.Page!.NextToken.ShouldBeNull();
        pages.ShouldBeGreaterThan(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PricedPageEqualsEnforcedRowsMinusOne()
    {
        var quota = new ScriptedCostQuota();
        using var pipeline = Create(quota, maxResultRows: 4);

        var run = await pipeline.RunAsync(page: new SqlPageWindow(0, 100, 1), participate: false);

        run.Rows.Count.ShouldBe(4);
        // The page reads size + 1 rows (probe); the price covers the delivered size only.
        quota.Estimates.ShouldBe([1 + (int)Math.Ceiling(0.5 * run.Rows.Count)]);
    }

    private sealed class FixedTierResolver(ClientQuotaPolicy policy) : IClientTierResolver
    {
        public Task<ClientQuotaContext> ResolveAsync(ClaimsPrincipal? principal, string? apiKey, string? clientIp, CancellationToken ct = default) =>
            Task.FromResult(new ClientQuotaContext("user-1", policy.Tier, policy));
    }
}
