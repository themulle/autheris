namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Quota;
using Autheris.Application.Common.Serialization;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Application.Sql;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>Arrow export with client <c>sql</c> pays the WebSQL statement cost; the table-only export stays outside the bucket (#1556 A1/A6).</summary>
[Trait("Category", "Security")]
public sealed class ArrowExportCostMeteringTests
{
    private readonly FakeQueryCostQuota _quota = new();

    private IServiceProvider Services()
    {
        var services = new ServiceCollection();
        services.AddSingleton(PdpTestDoubles.AllowAll());
        services.AddSingleton(PdpTestDoubles.AnyTable());
        services.AddSingleton<ISqlEngine>(new FastSqlEngine());
        services.AddSingleton<IQueryCostQuota>(_quota);
        services.AddLogging();
        services.AddSingleton(Options.Create(new GatewayOptions { Arrow = new ArrowExportOptions { MaxExportRows = 1000, BatchSize = 1000 } }));
        return services.BuildServiceProvider();
    }

    private static DefaultHttpContext Context(IServiceProvider services, string body)
    {
        var context = new DefaultHttpContext { RequestServices = services };
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "alice"), new Claim("tenant_id", "tenant-1")], "TestAuth"));
        context.Request.Method = "POST";
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        return context;
    }

    private static StubGovernedSqlExecutionService Sql(int rows = 1)
    {
        var data = new List<IReadOnlyDictionary<string, object?>>();
        for (int i = 0; i < rows; i++)
        {
            data.Add(new Dictionary<string, object?> { ["id"] = i });
        }

        return new StubGovernedSqlExecutionService { OnBuffered = (_, _, _) => Task.FromResult(new GovernedSqlResult("q", ["id"], data, rows, 1)) };
    }

    private static Task<IResult> RunAsync(HttpContext context, IServiceProvider services, IGovernedSqlExecutionService sql) =>
        ArrowExportEndpoints.HandleArrowExportAsync(
            context,
            new ArrowExportService(services.GetRequiredService<IOptions<GatewayOptions>>(), NullLogger<ArrowExportService>.Instance),
            sql,
            new Autheris.Application.DataSources.Services.GovernedTableReadPlanner(),
            CancellationToken.None);

    [Theory]
    [InlineData(true, "true")]
    [InlineData(false, null)]
    public async Task ArrowExport_ClientSql_ReportsTruncationHeader(bool truncated, string? expected)
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.Admitted, reserved: 900);
        var services = Services();
        var context = Context(services, "{\"sql\":\"SELECT id FROM sales.public.orders\"}");
        var sql = new StubGovernedSqlExecutionService
        {
            OnBuffered = (_, _, _) => Task.FromResult(new GovernedSqlResult("q", ["id"], [new Dictionary<string, object?> { ["id"] = 1 }], 1, 1, Truncated: truncated))
        };

        (await RunAsync(context, services, sql)).ShouldNotBeOfType<ProblemHttpResult>();

        context.Response.Headers["X-Autheris-Truncated"].ToString().ShouldBe(expected ?? string.Empty);
    }

    [Fact]
    public async Task ArrowExport_ClientSql_OverBudget_Returns429()
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.QuotaExhausted, retryAfter: 11);
        var services = Services();
        var context = Context(services, "{\"sql\":\"SELECT a.id FROM sales.public.orders a CROSS JOIN sales.public.orders b\"}");
        var sql = Sql();

        var problem = (await RunAsync(context, services, sql)).ShouldBeOfType<ProblemHttpResult>();

        problem.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        problem.ProblemDetails.Extensions["code"]?.ToString().ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.RateLimitExceeded);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("11");
        sql.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task ArrowExport_ClientSql_OverCost_Returns400_WithoutExecuting()
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.OverCost, max: 5);
        var services = Services();
        var context = Context(services, "{\"sql\":\"SELECT id FROM sales.public.orders\"}");
        var sql = Sql();

        var problem = (await RunAsync(context, services, sql)).ShouldBeOfType<ProblemHttpResult>();

        problem.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        problem.ProblemDetails.Extensions["code"]?.ToString().ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.QueryCostExceeded);
        sql.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task ArrowExport_ClientSql_Admitted_SettlesWithDeliveredRows()
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.Admitted, reserved: 900);
        var services = Services();
        var context = Context(services, "{\"sql\":\"SELECT id FROM sales.public.orders\"}");

        var result = await RunAsync(context, services, Sql(rows: 3));

        result.ShouldNotBeOfType<ProblemHttpResult>();
        var admit = _quota.Admits.ShouldHaveSingleItem();
        admit.EstimatedCost.ShouldBeGreaterThan(0);
        admit.TransportMaxCost.ShouldBe(WebSqlCostOptions.DefaultMaxStatementCost);
        var settle = _quota.Settles.ShouldHaveSingleItem();
        settle.Admission.ReservedCost.ShouldBe(900);
        settle.ActualCost.ShouldBeInRange(1, 899);
    }

    [Fact]
    public async Task ArrowExport_TableOnly_IsNotMetered()
    {
        var services = Services();
        var context = Context(services, "{\"table\":\"sales.public.orders\"}");

        var result = await RunAsync(context, services, Sql());

        result.ShouldNotBeOfType<ProblemHttpResult>();
        _quota.Touched.ShouldBeFalse();
    }
}
