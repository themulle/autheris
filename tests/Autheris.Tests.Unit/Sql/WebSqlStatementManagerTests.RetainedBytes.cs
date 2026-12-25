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

    /// <summary>
    /// Finished results have a budget of their own: they take nothing from the budget of running requests, a user keeps only a share, and the
    /// oldest results give way. A result of 1000 characters counts 2008 bytes; the share of a user is an eighth of the request budget.
    /// </summary>
    [Fact]
    public async Task Finished_results_give_way_to_newer_ones_and_never_use_the_request_budget()
    {
        var budget = new GlobalInFlightByteBudget(8 * 5000);
        _serviceProvider.GetService(typeof(GlobalInFlightByteBudget)).Returns(budget);
        var other = new Sid("S-1-5-21-OTHER");
        var ofOther = await FinishAsync("SELECT val FROM default.dbo.other", other);
        var own = new List<string>();
        for (var i = 0; i < 4; i++)
        {
            own.Add(await FinishAsync($"SELECT val FROM default.dbo.wide{i}", TestOwner));
        }

        budget.CurrentBytes.ShouldBe(0);
        foreach (var gone in own.Take(2))
        {
            await Should.ThrowAsync<KeyNotFoundException>(() => _manager.GetStatusOrWaitAsync(gone, TestUser, TestOwner, TimeSpan.Zero));
        }

        foreach (var (id, owner) in new[] { (own[2], TestOwner), (own[3], TestOwner), (ofOther, other) })
        {
            (await _manager.GetStatusOrWaitAsync(id, TestUser, owner, TimeSpan.Zero)).Data!.Count.ShouldBe(1);
        }

        // Many users together: the oldest result of all gives way.
        for (var i = 0; i < 9; i++)
        {
            await FinishAsync($"SELECT val FROM default.dbo.many{i}", new Sid($"S-1-5-21-MANY-{i}"));
        }

        await Should.ThrowAsync<KeyNotFoundException>(() => _manager.GetStatusOrWaitAsync(ofOther, TestUser, other, TimeSpan.Zero));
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
        var budget = new FinishedResultBudget(capacityBytes: 100, userShareBytes: 60);
        budget.Add("a", "u1", 50).ShouldBeEmpty();
        budget.Add("b", "u2", 50).ShouldBeEmpty();
        budget.Remove("a");
        budget.Add("c", "u1", 50).ShouldBeEmpty();
        budget.Add("d", "u1", 20).ShouldBe(["c"]);
        budget.Add("e", "u3", 40).ShouldBe(["b"]);
        budget.HeldBytes.ShouldBe(60);
    }
}
