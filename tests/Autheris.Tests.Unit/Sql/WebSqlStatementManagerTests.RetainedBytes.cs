namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Budgets;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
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

    [Fact]
    public async Task FinishedStatement_HoldsItsResultBytesInTheInFlightBudget_UntilTheManagerIsDisposed()
    {
        var budget = new GlobalInFlightByteBudget(10 * 1024 * 1024);
        _serviceProvider.GetService(typeof(GlobalInFlightByteBudget)).Returns(budget);
        var request = new GovernedSqlQueryRequest("SELECT val FROM default.dbo.wide");
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, Arg.Any<CancellationToken>()).Returns(Task.FromResult(WideResult(request.Sql)));

        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FINISHED");
        budget.CurrentBytes.ShouldBeGreaterThan(0);

        _manager.Dispose();

        budget.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public async Task FinishedStatement_ThatDoesNotFitTheBudget_Fails()
    {
        var budget = new GlobalInFlightByteBudget(512);
        _serviceProvider.GetService(typeof(GlobalInFlightByteBudget)).Returns(budget);
        var request = new GovernedSqlQueryRequest("SELECT val FROM default.dbo.wide");
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, Arg.Any<CancellationToken>()).Returns(Task.FromResult(WideResult(request.Sql)));

        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FAILED");
        budget.CurrentBytes.ShouldBe(0);
    }
}
