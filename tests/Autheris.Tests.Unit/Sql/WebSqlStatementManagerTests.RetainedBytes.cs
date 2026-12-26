namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Budgets;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed partial class WebSqlStatementManagerTests
{
    private static GovernedSqlResult WideResult(string sql) => new(
        sql,
        ["val"],
        [new Dictionary<string, object?> { ["val"] = new string('x', 1000) }],
        1,
        1);

    private async Task<string> FinishAsync(string sql, Sid owner)
    {
        var request = new GovernedSqlQueryRequest(sql);
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, Arg.Any<CancellationToken>()).Returns(Task.FromResult(WideResult(sql)));
        var status = await _manager.SubmitOrWaitAsync(request, TestUser, owner, TimeSpan.FromSeconds(10));
        status.State.ShouldBe("FINISHED", status.Failure?.ToString());
        status.Data!.Count.ShouldBe(1);
        return status.StatementId;
    }

    private async Task<StatementExecutionStatus> PollAsync(string id, Sid owner) => await _manager.GetStatusOrWaitAsync(id, TestUser, owner, TimeSpan.Zero);

    /// <summary>
    /// Finished results have a budget of their own: they take nothing from the budget of running requests, and one user keeps at most three
    /// quarters of it. A result of 1000 characters counts 2008 bytes. A client that asks for a released result is told so.
    /// </summary>
    [Fact]
    public async Task Finished_results_give_way_to_newer_ones_and_never_use_the_request_budget()
    {
        var budget = new GlobalInFlightByteBudget(2 * 8200);
        _serviceProvider.GetService(typeof(GlobalInFlightByteBudget)).Returns(budget);
        var other = new Sid("S-1-5-21-OTHER");
        var ofOther = await FinishAsync("SELECT val FROM default.dbo.other", other);
        var own = new List<string>();
        for (var i = 0; i < 5; i++)
        {
            own.Add(await FinishAsync($"SELECT val FROM default.dbo.wide{i}", TestOwner));
        }

        budget.CurrentBytes.ShouldBe(0);
        foreach (var gone in own.Take(2))
        {
            var status = await PollAsync(gone, TestOwner);
            (status.State, status.Data, status.ErrorCode).ShouldBe(("FAILED", null, WebSqlStatementManager.ResultReleasedCode));
            await Should.ThrowAsync<System.Security.SecurityException>(() => PollAsync(gone, other));
        }

        foreach (var (id, owner) in new[] { (own[2], TestOwner), (own[3], TestOwner), (own[4], TestOwner), (ofOther, other) })
        {
            (await PollAsync(id, owner)).Data!.Count.ShouldBe(1);
        }

        await Should.ThrowAsync<KeyNotFoundException>(() => PollAsync("never-run", TestOwner));
    }

    /// <summary>The result a client is paging through outlives a newer one that was delivered to its end, for the byte budget and for the number of statements.</summary>
    [Theory]
    [InlineData(8200, 10)]
    [InlineData(1_000_000, 3)]
    public async Task A_result_that_is_being_fetched_is_released_after_delivered_ones(int capacity, int maxStatements)
    {
        _serviceProvider.GetService(typeof(GlobalInFlightByteBudget)).Returns(new GlobalInFlightByteBudget(2 * capacity));
        var released = new List<(string? Reason, bool Paging)>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Name == WebSqlStatementManager.ReleasedMetricName)
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            var values = tags.ToArray().ToDictionary(t => t.Key, t => t.Value);
            lock (released)
            {
                released.Add(((string?)values["reason"], (bool)values["paging"]!));
            }
        });
        listener.Start();
        using var manager = new WebSqlStatementManager(_scopeFactory, Microsoft.Extensions.Logging.Abstractions.NullLogger<WebSqlStatementManager>.Instance, maxSessionsPerUser: maxStatements);
        async Task<StatementExecutionStatus> RunAsync(string sql)
        {
            var request = new GovernedSqlQueryRequest(sql);
            _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, Arg.Any<CancellationToken>()).Returns(Task.FromResult(WideResult(sql)));
            return await manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TimeSpan.FromSeconds(10));
        }

        var paged = await RunAsync("SELECT val FROM default.dbo.paged");
        var delivered = await RunAsync("SELECT val FROM default.dbo.delivered");
        manager.ResultDelivered(delivered);
        var alsoPaged = await RunAsync("SELECT val FROM default.dbo.also_paged");
        await RunAsync("SELECT val FROM default.dbo.newest");

        async Task<string?> CodeAsync(StatementExecutionStatus s) => (await manager.GetStatusOrWaitAsync(s.StatementId, TestUser, TestOwner, TimeSpan.Zero)).ErrorCode;
        (await CodeAsync(delivered)).ShouldBe(WebSqlStatementManager.ResultReleasedCode);
        (await CodeAsync(paged)).ShouldBeNull();
        (await CodeAsync(alsoPaged)).ShouldBeNull();
        released.ShouldContain((maxStatements == 3 ? "sessions" : "memory", false));
    }

    [Fact]
    public void Results_are_released_in_the_order_delivered_unused_in_use()
    {
        var start = DateTimeOffset.UtcNow;
        var budget = new FinishedResultBudget(capacityBytes: 100, userShareBytes: 75);
        foreach (var id in new[] { "paged", "delivered", "left" })
        {
            budget.Add(id, "a", 20, start).ShouldBeEmpty();
            budget.Fetched(id, start);
        }

        budget.Delivered("delivered");
        budget.Fetched("paged", start + FinishedResultBudget.UseWindow);
        var now = start + FinishedResultBudget.UseWindow + TimeSpan.FromSeconds(10);
        budget.Add("fresh", "b", 20, now).ShouldBeEmpty();

        (budget.IsPaging("paged", now), budget.IsPaging("left", now), budget.IsPaging("fresh", now)).ShouldBe((true, false, false));
        budget.ReleaseOrder(["paged", "fresh", "left", "failed", "delivered"], now).ShouldBe(["failed", "delivered", "left", "paged", "fresh"]);
    }

    /// <summary>
    /// An account that fetches many results all the time keeps its share only while nobody else needs the memory; then it gives way down to an
    /// equal part. A result that nobody uses is released before that.
    /// </summary>
    [Fact]
    public void One_account_gives_way_down_to_an_equal_part_when_others_need_the_memory()
    {
        var now = DateTimeOffset.UtcNow;
        var budget = new FinishedResultBudget(capacityBytes: 240, userShareBytes: 180);
        foreach (var i in Enumerable.Range(0, 3))
        {
            budget.Add($"bi{i}", "bi", 60, now).ShouldBeEmpty();
            budget.Fetched($"bi{i}", now.AddSeconds(i));
        }

        budget.Add("b", "b", 60, now).ShouldBeEmpty();
        now += FinishedResultBudget.UseWindow + TimeSpan.FromMinutes(1); // nobody fetched b, the client of the account goes on
        foreach (var i in Enumerable.Range(0, 3))
        {
            budget.Fetched($"bi{i}", now.AddSeconds(i));
        }

        budget.Add("c", "c", 60, now).ShouldBe([("b", false)], "nobody uses it any longer");
        budget.Add("d", "d", 60, now).ShouldBe([("bi0", true)]);
        budget.Add("e", "e", 60, now).ShouldBe([("bi1", true)]);
        budget.HeldBytes.ShouldBe(240);
    }

    [Fact]
    public void One_account_with_parallel_results_replaces_its_own_result_first()
    {
        var now = DateTimeOffset.UtcNow;
        var budget = new FinishedResultBudget(capacityBytes: 100, userShareBytes: 75);
        budget.Add("other", "other", 20, now);
        foreach (var i in Enumerable.Range(0, 3))
        {
            budget.Add($"bi{i}", "bi", 25, now).ShouldBeEmpty();
            budget.Fetched($"bi{i}", now.AddSeconds(i));
        }

        budget.Add("bi3", "bi", 25, now.AddSeconds(5)).ShouldBe([("bi0", true)]);
        budget.HeldBytes.ShouldBe(95);
    }

    [Fact]
    public async Task A_result_larger_than_the_budget_of_finished_results_is_still_served()
    {
        _serviceProvider.GetService(typeof(GlobalInFlightByteBudget)).Returns(new GlobalInFlightByteBudget(512));

        var id = await FinishAsync("SELECT val FROM default.dbo.wide", TestOwner);

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.Zero)).State.ShouldBe("FINISHED");
    }

    [Fact]
    public void A_removed_session_leaves_room_for_the_next_result()
    {
        var now = DateTimeOffset.UtcNow;
        var budget = new FinishedResultBudget(capacityBytes: 100, userShareBytes: 60);
        budget.Add("a", "u1", 50, now).ShouldBeEmpty();
        budget.Add("b", "u2", 50, now).ShouldBeEmpty();
        budget.Remove("a");
        budget.Add("c", "u1", 50, now).ShouldBeEmpty();
        budget.Add("d", "u1", 20, now).ShouldBe([("c", false)]);
        budget.Add("e", "u3", 40, now).ShouldBe([("b", false)]);
        budget.HeldBytes.ShouldBe(60);
    }
}
