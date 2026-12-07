namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary><c>POST /api/v1/sql</c> with <c>dryRun: true</c>: the analysis verdict of <c>analyze_query</c>, nothing executed.</summary>
public sealed class WebSqlDryRunTests
{
    private readonly CountingSqlService _sql = new();
    private readonly FixedAnalysisService _analysis = new();

    private static QueryAnalysisResult Result(bool valid, bool authorized, params QueryValidationDiagnostic[] diagnostics) =>
        new(
            new QueryValidationReport(valid, diagnostics, [], false, false, new QueryCostEstimate(12, 100, true, RowsPerRequest: 50, Requests: 1), []),
            new QueryAccessRequirementsReport(
                authorized ? [] : [new RequestableConsentItem("sales.dbo.orders", null, "Read", "analysis")],
                IsBlockedByMandatoryFilter: false));

    private async Task<(int Status, JsonElement Body)> RunAsync(string body, IQueryAnalysisService? analysis = null)
    {
        var services = new ServiceCollection().AddLogging();
        if (analysis is not null)
        {
            services.AddSingleton(analysis);
        }

        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Response.Body = new MemoryStream();
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("tenant", "default")], "Bearer"));

        var options = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultMaxRows = 100, MaxAllowedRows = 1000 } };
        await WebSqlEndpoints.HandleWebSqlRequest(context, _sql, Options.Create(options), NullLoggerFactory.Instance);

        context.Response.Body.Position = 0;
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync();
        return (context.Response.StatusCode, JsonDocument.Parse(raw).RootElement.Clone());
    }

    private void Analyze(QueryAnalysisResult result) => _analysis.Result = result;

    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_ExecutesNothing()
    {
        Analyze(Result(valid: true, authorized: true));

        var (status, body) = await RunAsync("{\"sql\":\"SELECT id FROM sales.dbo.orders\",\"dataSource\":\"sales\",\"dryRun\":true}", _analysis);

        status.ShouldBe(200);
        body.GetProperty("dryRun").GetBoolean().ShouldBeTrue();
        body.GetProperty("verdict").GetString().ShouldBe("ALLOWED");
        body.GetProperty("costEstimate").GetProperty("estimatedCost").GetInt32().ShouldBe(12);
        body.TryGetProperty("rows", out _).ShouldBeFalse();
        _sql.Calls.ShouldBe(0);
        var call = _analysis.Calls.ShouldHaveSingleItem();
        call.Target.ShouldBeNull();
        var item = call.Items.ShouldHaveSingleItem();
        item.SqlQuery.ShouldBe("SELECT id FROM sales.dbo.orders");
        item.DataSource.ShouldBe("sales");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_DeniedVerdictMatchesAnalysis()
    {
        var denied = Result(valid: false, authorized: false,
            new QueryValidationDiagnostic("SQL_FUNCTION_NOT_ALLOWED", "The function is not allowed.", BlocksExecution: true));
        Analyze(denied);

        var (status, body) = await RunAsync("{\"sql\":\"SELECT pg_sleep(1)\",\"dryRun\":true}", _analysis);

        var expected = QueryAnalysisVerdict.From(denied);
        status.ShouldBe(200);
        body.GetProperty("verdict").GetString().ShouldBe(expected.Label);
        body.GetProperty("verdict").GetString().ShouldBe("DENIED");
        body.GetProperty("errorCode").GetString().ShouldBe(expected.ErrorCode);
        body.GetProperty("diagnostics")[0].GetProperty("code").GetString().ShouldBe("SQL_FUNCTION_NOT_ALLOWED");
        _sql.Calls.ShouldBe(0);
    }

    [Theory]
    [InlineData("{\"sql\":\"CALL sales.dbo.recalc()\",\"dryRun\":true}")]
    [InlineData("{\"sql\":\"SELECT 1\",\"dryRun\":true,\"materialize\":true}")]
    [InlineData("{\"sql\":\"SELECT 1\",\"dryRun\":true,\"next\":\"abc\"}")]
    public async Task DryRun_UnsupportedCombination_Is400(string body)
    {
        var (status, json) = await RunAsync(body, _analysis);

        status.ShouldBe(400);
        json.GetProperty("code").GetString().ShouldBe("INVALID_QUERY");
        _sql.Calls.ShouldBe(0);
        _analysis.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task DryRun_WithoutAnalysisService_Is501_AndExecutesNothing()
    {
        var (status, json) = await RunAsync("{\"sql\":\"SELECT 1\",\"dryRun\":true}");

        status.ShouldBe(501);
        json.GetProperty("code").GetString().ShouldBe("NOT_IMPLEMENTED");
        _sql.Calls.ShouldBe(0);
    }

    [Fact]
    public void Verdict_AllowedOnlyWhenValidAndAuthorized()
    {
        QueryAnalysisVerdict.From(Result(true, true)).Allowed.ShouldBeTrue();
        var unauthorized = QueryAnalysisVerdict.From(Result(true, false));
        unauthorized.Allowed.ShouldBeFalse();
        unauthorized.ErrorCode.ShouldBe("SQL_POLICY_DENIED");
    }

    /// <summary>Counts every execution or validation attempt; a dry run must cause none.</summary>
    private sealed class CountingSqlService : IGovernedSqlExecutionService
    {
        public int Calls { get; private set; }

        public Task ExecuteGovernedQueryAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, Autheris.Domain.Common.TenantId tenantId, Func<System.Data.Common.DbDataReader, CancellationToken, Task> rowWriter, CancellationToken ct = default)
        {
            Calls++;
            return Task.CompletedTask;
        }

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, Autheris.Domain.Common.TenantId tenantId, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(new GovernedSqlResult("q", [], [], 0, 1));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, Autheris.Domain.Common.TenantId tenantId, CancellationToken ct = default)
        {
            Calls++;
            return Task.CompletedTask;
        }
    }

    private sealed class FixedAnalysisService : IQueryAnalysisService
    {
        public QueryAnalysisResult? Result { get; set; }

        public List<(IReadOnlyList<QueryAnalysisItem> Items, ClaimsPrincipal? Target)> Calls { get; } = [];

        public Task<QueryAnalysisResult> AnalyzeQueriesAsync(IReadOnlyList<QueryAnalysisItem> queries, ClaimsPrincipal callerPrincipal, ClaimsPrincipal? targetPrincipal = null, CancellationToken ct = default)
        {
            Calls.Add((queries, targetPrincipal));
            return Task.FromResult(Result!);
        }

        public Task<IReadOnlyList<DatasetGrantGapSummary>> EvaluateGroupAccessRequirementsAsync(IReadOnlyList<QueryAnalysisItem> queries, IReadOnlyList<ClaimsPrincipal> groupMembers, ClaimsPrincipal callerPrincipal, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
