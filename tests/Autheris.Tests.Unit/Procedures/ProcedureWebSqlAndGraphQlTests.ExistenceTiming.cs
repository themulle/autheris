using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Services;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Procedures;

/// <summary>#1705: WebSQL <c>CALL</c> of a missing and of an ungranted procedure answer and work alike (no existence timing oracle).</summary>
public sealed partial class ProcedureWebSqlAndGraphQlTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlCall_MissingAndUngrantedProcedure_AnswerIdentically_AndDoTheSameVisibilityWork()
    {
        async Task<(int Status, string Body, ProcedureExistenceTimingOracleTests.Env Env)> CallAsync(string name)
        {
            var env = new ProcedureExistenceTimingOracleTests.Env();
            var body = JsonSerializer.Serialize(new
            {
                sql = $"CALL {name}(@cid)",
                parameters = new Dictionary<string, object?> { ["cid"] = 7 }
            });
            var (status, responseBody, _) = await InvokeWebSqlAsync(body, new FakeSqlExecutionService(), env.Service, new ProcedureCatalog(env.Registry, env.Service));
            return (status, responseBody, env);
        }

        var ungranted = await CallAsync("get_orders");
        var missing = await CallAsync("nope");

        ungranted.Status.ShouldBe(StatusCodes.Status404NotFound);
        missing.Status.ShouldBe(ungranted.Status);
        missing.Body.ShouldBe(ungranted.Body);
        missing.Env.Decisions.Decided.ShouldContain(GovernedProcedureExecutionService.PlaceholderTable);
        missing.Env.Decisions.Decided.Count.ShouldBe(ungranted.Env.Decisions.Decided.Count);
        missing.Env.Tables.Reads.Count.ShouldBe(ungranted.Env.Tables.Reads.Count);
        missing.Env.Invoker.Calls.ShouldBe(0);
        ungranted.Env.Invoker.Calls.ShouldBe(0);
    }
}
