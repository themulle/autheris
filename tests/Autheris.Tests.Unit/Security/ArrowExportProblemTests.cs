namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Serialization;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#305 (GAP-014), SEC-PG-15: every Arrow export problem carries a stable catalogue code and a fixed message.</summary>
[Trait("Category", "Security")]
public sealed class ArrowExportProblemTests
{
    private static ArrowExportService Service() => new(
        Options.Create(new GatewayOptions { Arrow = new ArrowExportOptions { MaxExportRows = 1000, BatchSize = 1000 } }),
        NullLogger<ArrowExportService>.Instance);

    private static DefaultHttpContext Ctx(string query, bool authenticated = true)
    {
        var ctx = new DefaultHttpContext { RequestServices = Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAllRequestServices() };
        if (authenticated)
        {
            ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "user:alice"), new Claim("tenant_id", "t1")], "T"));
        }

        ctx.Request.QueryString = new QueryString(query);
        return ctx;
    }

    private static async Task<ProblemHttpResult> RunAsync(DefaultHttpContext ctx, IGovernedSqlExecutionService? sql)
    {
        var result = await ArrowExportEndpoints.HandleArrowExportAsync(
            ctx, Service(), sql, new Autheris.Application.DataSources.Services.GovernedTableReadPlanner(), CancellationToken.None);
        return result.ShouldBeOfType<ProblemHttpResult>();
    }

    private static IGovernedSqlExecutionService Throwing(Exception ex)
    {
        var sql = Substitute.For<IGovernedSqlExecutionService>();
        sql.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<TenantId>(), Arg.Any<CancellationToken>())
            .Returns<Task<GovernedSqlResult>>(_ => throw ex);
        return sql;
    }

    private static string? Code(ProblemHttpResult p) => p.ProblemDetails.Extensions.TryGetValue("code", out var c) ? c?.ToString() : null;

    [Fact]
    public async Task RequiredFilterMissing_HasCode_SEC_PG_15()
    {
        var p = await RunAsync(Ctx("?table=default.finance.invoices"), Throwing(new TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException()));

        p.StatusCode.ShouldBe(400);
        Code(p).ShouldBe("REQUIRED_FILTER_COLUMN_MISSING");
    }

    [Fact]
    public async Task Unauthenticated_HasUnauthorizedCode_SEC_PG_15()
    {
        var p = await RunAsync(Ctx("?table=default.a.b", authenticated: false), null);

        p.StatusCode.ShouldBe(401);
        Code(p).ShouldBe("UNAUTHORIZED");
    }

    [Fact]
    public async Task MissingTableAndSql_HasBadRequestCode_SEC_PG_15()
    {
        var p = await RunAsync(Ctx(""), null);

        p.StatusCode.ShouldBe(400);
        Code(p).ShouldBe("BAD_REQUEST");
    }

    [Fact]
    public async Task InvalidTableIdentifier_DoesNotEchoTheSubmittedToken_SEC_PG_15()
    {
        var p = await RunAsync(Ctx("?table=%27%3Bsecret_token%3B%27"), null);

        p.StatusCode.ShouldBe(400);
        Code(p).ShouldBe("BAD_REQUEST");
        (p.ProblemDetails.Detail ?? string.Empty).ShouldNotContain("secret_token");
    }

    [Theory]
    [InlineData(typeof(InvalidOperationException), 500, "INTERNAL_ERROR")]
    [InlineData(typeof(System.Security.SecurityException), 403, "SQL_POLICY_VIOLATION")]
    [InlineData(typeof(ArgumentException), 400, "BAD_REQUEST")]
    public async Task CatchAllBranches_HaveCodes_SEC_PG_15(Type type, int status, string code)
    {
        var p = await RunAsync(Ctx("?table=default.finance.invoices"), Throwing((Exception)Activator.CreateInstance(type, "leak-me")!));

        p.StatusCode.ShouldBe(status);
        Code(p).ShouldBe(code);
        (p.ProblemDetails.Detail ?? string.Empty).ShouldNotContain("leak-me");
    }

    [Fact]
    public async Task WrappedQuotaExhaustion_SetsRetryAfter()
    {
        // #1650: a wrapped quota exhaustion carries the retry delay like a top-level one, and nothing of the wrapper.
        var ctx = Ctx("?table=default.finance.invoices");
        var p = await RunAsync(ctx, Throwing(new InvalidOperationException("leak-me", new TrinoSqlEngine.Ast.Emit.SqlQuotaExhaustedException(23))));

        p.StatusCode.ShouldBe(429);
        Code(p).ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.RateLimitExceeded);
        ctx.Response.Headers.RetryAfter.ToString().ShouldBe("23");
        p.ProblemDetails.Extensions["retryAfterSeconds"].ShouldBe(23);
        (p.ProblemDetails.Detail ?? string.Empty).ShouldNotContain("leak-me");
    }

    [Fact]
    public async Task WrappedCostRejection_CarriesFigures()
    {
        var p = await RunAsync(Ctx("?table=default.finance.invoices"), Throwing(new InvalidOperationException("leak-me", new TrinoSqlEngine.Ast.Emit.SqlCostExceededException(120, 100))));

        p.StatusCode.ShouldBe(400);
        p.ProblemDetails.Extensions["estimatedCost"].ShouldBe(120);
        p.ProblemDetails.Extensions["maxAllowedCost"].ShouldBe(100);
    }

    [Fact]
    public async Task NoSqlService_HasServiceUnavailableCode_SEC_PG_15()
    {
        var p = await RunAsync(Ctx("?table=default.finance.invoices"), null);

        p.StatusCode.ShouldBe(503);
        Code(p).ShouldBe("SERVICE_UNAVAILABLE");
    }

    /// <summary>#1782 (CH-3): the table parameter is the strict dataset id of every channel; a shorter name is never completed.</summary>
    [Theory]
    [InlineData("?table=finance.invoices")]
    [InlineData("?table=invoices")]
    [InlineData("?table=semantic.orders.extra.part")]
    [InlineData("?table=%20default.finance.invoices")]
    public async Task ShortOrMalformedTableName_IsRejected_NeverCompleted(string query)
    {
        var sql = new Autheris.Tests.Common.Fakes.StubGovernedSqlExecutionService();

        var p = await RunAsync(Ctx(query), sql);

        p.StatusCode.ShouldBe(400);
        Code(p).ShouldBe("BAD_REQUEST");
        p.ProblemDetails.Detail.ShouldBe("Invalid table identifier.");
        sql.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task ShortProductName_ReadsTheRequestTenantsProduct_AndNamesTheFileWithoutHash()
    {
        var sql = new Autheris.Tests.Common.Fakes.StubGovernedSqlExecutionService();
        var ctx = Ctx("?table=products.sales.orders");

        var result = await ArrowExportEndpoints.HandleArrowExportAsync(
            ctx, Service(), sql, new Autheris.Application.DataSources.Services.GovernedTableReadPlanner(), CancellationToken.None);

        var expanded = Autheris.Application.Products.ProductSource.ObjectOf(new TenantId("t1"), "sales", "orders");
        sql.Requests.ShouldHaveSingleItem().Sql.ShouldContain($"{expanded.Schema}.{expanded.TableName}");
        var file = result.ShouldBeOfType<FileContentHttpResult>();
        file.FileDownloadName.ShouldBe("sales_orders.arrow");
    }
}
