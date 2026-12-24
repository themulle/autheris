namespace Autheris.Tests.Unit.Sql.ResultCache;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Autheris.Application.Common.Quota;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Paging;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Services;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>The result cache for paged requests: one full execution serves every page, and every page keeps the uncached page contract.</summary>
public sealed class GovernedSqlExecutorResultCachePagingTests
{
    [Fact]
    public async Task Pages_one_to_n_run_the_source_once_with_the_uncached_page_contract()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5);
        using var uncached = new GovernedResultCachePipeline(rows: 5);

        var plain = await uncached.RunAsync(page: new SqlPageWindow(0, 2, 1), participate: false);
        var page1 = await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1));
        var page2 = await pipeline.RunAsync(nextToken: page1.Page!.NextToken);
        var page3 = await pipeline.RunAsync(nextToken: page2.Page!.NextToken);

        page1.Rows.ShouldBe(plain.Rows);
        page1.Rows.ShouldBe(["0:name0", "1:name1"]);
        page2.Rows.ShouldBe(["2:name2", "3:name3"]);
        page3.Rows.ShouldBe(["4:name4"]);
        pipeline.Executions.ShouldBe(1);

        (page1.Page!.Page!.Number, page1.Page.Page.Offset, page1.Page.Page.Size).ShouldBe((1, 0L, 2));
        (page2.Page!.Page!.Number, page2.Page.Page.Offset, page2.Page.Page.Size).ShouldBe((2, 2L, 2));
        (page3.Page!.Page!.Number, page3.Page.Page.Offset, page3.Page.Page.Size).ShouldBe((3, 4L, 2));
        plain.Page!.NextToken.ShouldNotBeNull();
        page1.Page.NextToken.ShouldNotBeNull();
        page2.Page.NextToken.ShouldNotBeNull();
        page3.Page.NextToken.ShouldBeNull();
        page3.Page.PagingUnavailable.ShouldBeNull();

        page1.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        page2.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        page3.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task First_page_ordered_by_the_key_fills_then_hits_with_and_without_a_declared_key(bool declaredKey)
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 75, maxOffset: 20, primaryKey: declaredKey ? ["id"] : null);
        const string sql = GovernedResultCachePipeline.Sql;

        var first = await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 10, 1));
        var again = await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 10, 1));

        first.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        again.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        again.Rows.Count.ShouldBe(10);
        pipeline.Executions.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Masked_aggregates_option_reaches_the_full_statement_and_no_entry_is_shared_with_a_clear_caller()
    {
        const string sql = "SELECT id, MAX(name) AS name FROM crm.customers GROUP BY id ORDER BY id";
        const TrinoSqlEngine.MaskedAggregateMode option = TrinoSqlEngine.MaskedAggregateMode.Null;
        using var pipeline = new GovernedResultCachePipeline(rows: 5);

        // the clear caller fills an entry, with the option as without it the same statement
        await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 2, 1), maskedAggregates: option);
        (await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 2, 1))).Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        pipeline.Commands.ShouldHaveSingleItem().Sql.ShouldContain("MAX(", Case.Insensitive);

        // the same person under masking: another entry, filled by the statement without the aggregate
        pipeline.Consent.Masked.Add("name");
        var masked = await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 2, 1), maskedAggregates: option);
        masked.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        pipeline.Commands.Count.ShouldBe(2);
        pipeline.Commands[1].Sql.ShouldContain("CAST(NULL AS ");
        pipeline.Commands[1].Sql.ShouldNotContain("MAX(", Case.Insensitive);
        (await pipeline.RunAsync(nextToken: masked.Page!.NextToken, sql: sql, maskedAggregates: option)).Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);

        // without the option the masked caller is refused, although an entry of the statement exists
        await Should.ThrowAsync<TrinoSqlEngine.MaskedAggregationException>(() => pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 2, 1)));
    }

    [Fact]
    public async Task Last_full_page_has_no_next_token()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 4);

        var page1 = await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1));
        var page2 = await pipeline.RunAsync(nextToken: page1.Page!.NextToken);

        page2.Rows.ShouldBe(["2:name2", "3:name3"]);
        page2.Page!.NextToken.ShouldBeNull();
        pipeline.Executions.ShouldBe(1);
    }

    [Fact]
    public async Task Too_large_result_leaves_a_tombstone_and_later_pages_run_per_page()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5, maxRowsPerEntry: 3);

        var page1 = await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1));
        var page2 = await pipeline.RunAsync(nextToken: page1.Page!.NextToken);

        page1.Rows.ShouldBe(["0:name0", "1:name1"]);
        page1.Page.NextToken.ShouldNotBeNull();
        page1.Outcomes.Last().Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        page1.Outcomes.Last().Reason.ShouldBe(WebSqlResultCacheReasons.TooLarge);
        page2.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Ineligible);
        page2.Outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.TooLarge);
        pipeline.Executions.ShouldBe(2);
        pipeline.Cache.EntryCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Paged_second_rewrite_denied_falls_back_uncached_SECRC22()
    {
        var threshold = int.MaxValue;
        var quota = new ScriptedCostQuota(request => request.EstimatedCost > threshold ? QueryCostOutcome.OverCost : QueryCostOutcome.Admitted);
        var estimates = quota.Estimates;
        using var pipeline = new GovernedResultCachePipeline(rows: 5, costQuota: quota);

        await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1), participate: false);
        threshold = estimates[0];
        pipeline.Cache.EntryCount.ShouldBe(0);
        var run = await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1));

        estimates.Count.ShouldBeGreaterThanOrEqualTo(3);
        estimates.ShouldContain(e => e > threshold);
        run.Rows.ShouldBe(["0:name0", "1:name1"]);
        run.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Ineligible);
        run.Outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.PagingUnavailable);
        run.Page!.NextToken.ShouldNotBeNull();
        pipeline.Spy.Lookups.ShouldBe(0);
        pipeline.Cache.EntryCount.ShouldBe(0);
        pipeline.Executions.ShouldBe(2);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(5, 5, 5)]
    [InlineData(5, 2, 2)]
    [InlineData(5, 0, 5)]
    [InlineData(1, 3, 1)]
    public void Paged_slice_capped_by_first_rewrite_row_limit_SECRC22(int pageSize, long firstRewriteLimit, int expected) =>
        GovernedSqlExecutor.ResultCacheWindowSize(pageSize, firstRewriteLimit).ShouldBe(expected);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Paged_pages_of_another_user_never_share_the_full_result()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5);

        var first = await pipeline.RunAsync(GovernedResultCachePipeline.User("user-1"), page: new SqlPageWindow(0, 2, 1));
        var other = await pipeline.RunAsync(GovernedResultCachePipeline.User("user-2"), page: new SqlPageWindow(0, 2, 1));

        first.Outcomes[0].Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        other.Outcomes[0].Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        pipeline.Executions.ShouldBe(2);
    }

    [Fact]
    public async Task Paged_maxAgeSeconds_applies_to_cached_full_result_and_replaces_when_too_old()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 4);
        var page1 = await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1));
        page1.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);

        pipeline.Time.Advance(TimeSpan.FromSeconds(5));
        var page2 = await pipeline.RunAsync(nextToken: page1.Page!.NextToken, maxAgeSeconds: 10);
        page2.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        page2.Rows.ShouldBe(["2:name2", "3:name3"]);
        pipeline.Executions.ShouldBe(1);

        pipeline.Source = () => ResultCacheFixtures.Rows(4, i => $"fresh{i}");
        pipeline.Time.Advance(TimeSpan.FromSeconds(10)); // age = 15s > 10s
        var refreshedPage1 = await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1), maxAgeSeconds: 10);
        refreshedPage1.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        refreshedPage1.Outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.MaxAge);
        refreshedPage1.Rows.ShouldBe(["0:fresh0", "1:fresh1"]);
        pipeline.Executions.ShouldBe(2);

        var refreshedPage2 = await pipeline.RunAsync(nextToken: refreshedPage1.Page!.NextToken, maxAgeSeconds: 10);
        refreshedPage2.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        refreshedPage2.Rows.ShouldBe(["2:fresh2", "3:fresh3"]);
        pipeline.Executions.ShouldBe(2);
    }

    [Fact]
    public async Task Paged_store_false_hits_cached_full_result_and_misses_run_single_page_uncached()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5, maxRowsPerEntry: 3);

        // Miss with store: false runs only the single page without collecting full rows or writing a TooLarge tombstone.
        var miss = await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1), store: false);
        miss.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        miss.Outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.StoreDisabled);
        miss.Rows.ShouldBe(["0:name0", "1:name1"]);
        miss.Page!.NextToken.ShouldNotBeNull();
        pipeline.Spy.Reservations.ShouldBe(0);
        pipeline.Spy.Marks.ShouldBe(0);
        pipeline.Cache.EntryCount.ShouldBe(0);
        pipeline.Commands[^1].Sql.ShouldContain("3"); // page.Size + 1 probe, not full statement
        pipeline.Commands[^1].Sql.ShouldNotContain("11001");

        // Now test hit path on a cacheable 4-row result.
        using var cacheable = new GovernedResultCachePipeline(rows: 4);
        var fill = await cacheable.RunAsync(page: new SqlPageWindow(0, 2, 1), store: true);
        var hitPage2 = await cacheable.RunAsync(nextToken: fill.Page!.NextToken, store: false);
        hitPage2.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        hitPage2.Rows.ShouldBe(["2:name2", "3:name3"]);
        cacheable.Executions.ShouldBe(1);

        // maxAgeSeconds: 0 + store: false runs single page uncached and keeps cached full result intact.
        cacheable.Source = () => ResultCacheFixtures.Rows(4, i => $"alt{i}");
        var bypassNoStore = await cacheable.RunAsync(page: new SqlPageWindow(0, 2, 1), maxAgeSeconds: 0, store: false);
        bypassNoStore.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        bypassNoStore.Outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.StoreDisabled);
        bypassNoStore.Rows.ShouldBe(["0:alt0", "1:alt1"]);
        cacheable.Executions.ShouldBe(2);

        var stillOriginalPage2 = await cacheable.RunAsync(nextToken: fill.Page!.NextToken);
        stillOriginalPage2.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        stillOriginalPage2.Rows.ShouldBe(["2:name2", "3:name3"]);
        cacheable.Executions.ShouldBe(2);
    }

    public const string LimitedSql = "SELECT id, name FROM crm.customers ORDER BY id LIMIT 3";
    public const string UnorderedSql = "SELECT id, name FROM crm.customers";

    [Theory]
    [InlineData(LimitedSql, WebSqlPageability.StatementHasLimit)]
    [InlineData(UnorderedSql, WebSqlPageability.OrderByRequired)]
    public async Task Paged_request_whose_statement_cannot_be_paged_hits_on_repeat_with_the_miss_response(string sql, string reason)
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5);

        var miss = await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 2, 1));
        var hit = await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 2, 1));

        miss.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        hit.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        pipeline.Executions.ShouldBe(1);

        hit.Rows.ShouldBe(miss.Rows);
        miss.Rows.Count.ShouldBe(sql == LimitedSql ? 3 : 5);
        miss.Page!.PagingUnavailable.ShouldBe(reason);
        hit.Page!.PagingUnavailable.ShouldBe(reason);
        miss.Page.NextToken.ShouldBeNull();
        hit.Page.NextToken.ShouldBeNull();
        (hit.Page.Page!.Number, hit.Page.Page.Offset, hit.Page.Page.Size).ShouldBe((miss.Page.Page!.Number, miss.Page.Page.Offset, miss.Page.Page.Size));
    }

    [Theory]
    [InlineData(LimitedSql)]
    [InlineData(UnorderedSql)]
    public async Task Paged_unpageable_request_shares_the_entry_of_the_unpaged_statement(string sql)
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5);

        var unpaged = await pipeline.RunAsync(sql: sql);
        var paged = await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 2, 1));
        var unpagedAgain = await pipeline.RunAsync(sql: sql);

        unpaged.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        paged.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        unpagedAgain.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        paged.Rows.ShouldBe(unpaged.Rows);
        pipeline.Executions.ShouldBe(1);
        pipeline.Spy.Hashes.Distinct().ShouldHaveSingleItem();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Paged_unpageable_request_of_another_user_never_shares_the_entry()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5);

        var first = await pipeline.RunAsync(GovernedResultCachePipeline.User("user-1"), sql: UnorderedSql, page: new SqlPageWindow(0, 2, 1));
        var other = await pipeline.RunAsync(GovernedResultCachePipeline.User("user-2"), sql: UnorderedSql, page: new SqlPageWindow(0, 2, 1));

        first.Outcomes[0].Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        other.Outcomes[0].Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        pipeline.Executions.ShouldBe(2);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(LimitedSql)]
    [InlineData(UnorderedSql)]
    public async Task Paged_unpageable_request_with_offset_above_zero_stays_refused_before_the_cache(string sql)
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5);
        await pipeline.RunAsync(sql: sql, page: new SqlPageWindow(0, 2, 1));
        var lookups = pipeline.Spy.Lookups;

        await Should.ThrowAsync<SqlPagingUnsupportedException>(() => pipeline.RunAsync(sql: sql, page: new SqlPageWindow(2, 2, 2)));

        pipeline.Spy.Lookups.ShouldBe(lookups);
        pipeline.Executions.ShouldBe(1);
    }
}
