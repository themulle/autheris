namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Application.Sql.Errors;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// A cost rejection answers with the statement estimate and the ceiling on every HTTP surface, as MCP <c>query_sql</c> does (#1647);
/// both members admit numbers only.
/// </summary>
public sealed class SqlErrorResponseCostTests
{
    [Fact]
    public async Task WebSql_CostRejection_SerializedBody_CarriesEstimatedAndMaxAllowedCost()
    {
        var ctx = NewContext();

        await WebSqlEndpoints.WriteWebSqlErrorAsync(ctx, new SqlCostExceededException(3051, 2000), NullLogger.Instance, CancellationToken.None);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        ctx.Response.ContentType.ShouldStartWith("application/problem+json");
        using var doc = JsonDocument.Parse(Body(ctx));
        doc.RootElement.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.QueryCostExceeded);
        doc.RootElement.GetProperty("estimatedCost").GetInt32().ShouldBe(3051);
        doc.RootElement.GetProperty("maxAllowedCost").GetInt32().ShouldBe(2000);
        doc.RootElement.GetProperty("detail").GetString().ShouldBe(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.QueryCostExceeded));
    }

    [Fact]
    public async Task WebSql_WrappedCostRejection_CarriesFigures()
    {
        // #1650: the mapper matches the inner chain, so the figures must come from the inner chain as well.
        var ctx = NewContext();

        await WebSqlEndpoints.WriteWebSqlErrorAsync(
            ctx, new InvalidOperationException("wrapper", new SqlCostExceededException(3051, 2000)), NullLogger.Instance, CancellationToken.None);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        using var doc = JsonDocument.Parse(Body(ctx));
        doc.RootElement.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.QueryCostExceeded);
        doc.RootElement.GetProperty("estimatedCost").GetInt32().ShouldBe(3051);
        doc.RootElement.GetProperty("maxAllowedCost").GetInt32().ShouldBe(2000);
    }

    [Fact]
    public async Task WebSql_WrappedQuotaExhaustion_SetsRetryAfter()
    {
        var ctx = NewContext();

        await WebSqlEndpoints.WriteWebSqlErrorAsync(
            ctx, new InvalidOperationException("wrapper", new SqlQuotaExhaustedException(9)), NullLogger.Instance, CancellationToken.None);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        ctx.Response.Headers.RetryAfter.ToString().ShouldBe("9");
        using var doc = JsonDocument.Parse(Body(ctx));
        doc.RootElement.GetProperty("retryAfterSeconds").GetInt32().ShouldBe(9);
    }

    [Fact]
    public void AddCostExtensions_ThroughProblemResult_CarriesFigures()
    {
        // The Arrow export builds its body with ApiProblems.Problem; the same helper must give it the same members as WebSQL.
        var ex = new SqlCostExceededException(120, 100);
        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        Dictionary<string, object?>? ext = null;
        SqlErrorResponse.AddMappedExtensions(ref ext, mapped);
        SqlErrorResponse.AddCostExtensions(ref ext, ex, mapped);

        var body = ApiProblems.Problem(mapped.Status, mapped.Code, mapped.Title, extraExtensions: ext).ShouldBeOfType<ProblemHttpResult>().ProblemDetails;

        body.Extensions["estimatedCost"].ShouldBe(120);
        body.Extensions["maxAllowedCost"].ShouldBe(100);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("3051")]
    [InlineData("leak: finance.payroll")]
    [InlineData(true)]
    [InlineData(null)]
    public void CostKeys_NonNumericValues_AreDropped(object? value)
    {
        var ext = new Dictionary<string, object?> { ["estimatedCost"] = value, ["maxAllowedCost"] = value };

        var problem = ApiProblems.CreateProblemDetails(400, GovernedSqlErrorCodes.QueryCostExceeded, "Fixed.", ext: ext);

        problem.Extensions.ContainsKey("estimatedCost").ShouldBeFalse();
        problem.Extensions.ContainsKey("maxAllowedCost").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CostKeys_DateAndObjectValues_AreDropped()
    {
        var ext = new Dictionary<string, object?> { ["estimatedCost"] = DateTimeOffset.UnixEpoch, ["maxAllowedCost"] = new { a = 1 } };

        var problem = ApiProblems.CreateProblemDetails(400, GovernedSqlErrorCodes.QueryCostExceeded, "Fixed.", ext: ext);

        problem.Extensions.ContainsKey("estimatedCost").ShouldBeFalse();
        problem.Extensions.ContainsKey("maxAllowedCost").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NonCostError_Body_HasNoCostMembers()
    {
        var ctx = NewContext();

        await WebSqlEndpoints.WriteWebSqlErrorAsync(ctx, new SqlQuotaExhaustedException(7), NullLogger.Instance, CancellationToken.None);

        using var doc = JsonDocument.Parse(Body(ctx));
        doc.RootElement.TryGetProperty("estimatedCost", out _).ShouldBeFalse();
        doc.RootElement.TryGetProperty("maxAllowedCost", out _).ShouldBeFalse();
        doc.RootElement.GetProperty("retryAfterSeconds").GetInt32().ShouldBe(7);
    }

    private static DefaultHttpContext NewContext()
    {
        var ctx = new DefaultHttpContext { TraceIdentifier = "t" };
        ctx.Response.Body = new MemoryStream();
        ctx.Request.Path = "/api/v1/sql";
        return ctx;
    }

    private static string Body(DefaultHttpContext ctx)
    {
        ctx.Response.Body.Position = 0;
        return new StreamReader(ctx.Response.Body, Encoding.UTF8).ReadToEnd();
    }
}
