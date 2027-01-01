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
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using Autheris.Tests.Unit.TestSupport;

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

    private async Task<(int Status, JsonElement Body)> RunAsync(string body, IQueryAnalysisService? analysis = null, ISemanticWebSqlExecutionService? semantic = null)
    {
        var (status, raw) = await RunRawAsync(body, analysis, semantic);
        return (status, JsonDocument.Parse(raw).RootElement.Clone());
    }

    private async Task<(int Status, string Raw)> RunRawAsync(string body, IQueryAnalysisService? analysis = null, ISemanticWebSqlExecutionService? semantic = null, ClaimsPrincipal? user = null)
    {
        var services = new ServiceCollection().AddLogging();
        if (analysis is not null)
        {
            services.AddSingleton(analysis);
        }

        if (semantic is not null)
        {
            services.AddSingleton(semantic);
        }

        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Response.Body = new MemoryStream();
        context.User = user ?? new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("tenant", "default")], "Bearer"));

        var options = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultMaxRows = 100, MaxAllowedRows = 1000 } };
        await WebSqlEndpoints.HandleWebSqlRequest(context, _sql, Options.Create(options), NullLoggerFactory.Instance);

        context.Response.Body.Position = 0;
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync();
        return (context.Response.StatusCode, raw);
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

    /// <summary>#1772: a dataset hidden from the caller and a name that does not exist give the same dry-run body, byte for byte.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_HiddenAndMissingDataset_AnswerByteIdentical()
    {
        var orders = Autheris.Tests.Unit.Catalog.Wp0.Table("sales", "orders", "Orders", ["id"]);
        var payroll = Autheris.Tests.Unit.Catalog.Wp0.Table("hr", "payroll", "Secret", ["id", "salary"]);
        payroll = payroll with { Table = payroll.Table with { DiscoveryHidden = true } };
        var user = Autheris.Tests.Unit.Catalog.Wp0.User("S-NOBODY");
        const string body = "{\"sql\":\"SELECT id, salary FROM hr.dbo.payroll WHERE id = 1\",\"dryRun\":true}";

        var hidden = await RunRawAsync(body, new QueryAnalysisService(Autheris.Tests.Unit.Catalog.Wp0.Tables(orders, payroll), Autheris.Tests.Unit.Catalog.Wp0.Consents(), AnalysisDecisions.Over(Autheris.Tests.Unit.Catalog.Wp0.Consents())), user: user);
        var missing = await RunRawAsync(body, new QueryAnalysisService(Autheris.Tests.Unit.Catalog.Wp0.Tables(orders), Autheris.Tests.Unit.Catalog.Wp0.Consents(), AnalysisDecisions.Over(Autheris.Tests.Unit.Catalog.Wp0.Consents())), user: user);

        hidden.Status.ShouldBe(200);
        hidden.Raw.ShouldBe(missing.Raw);
        hidden.Raw.ShouldContain("UNKNOWN_TABLE");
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

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(",\"maskedAggregates\":\"null\"", "null")]
    [InlineData(",\"maskedAggregates\":null", null)]
    [InlineData("", null)]
    public async Task DryRun_PassesTheMaskedAggregatesOption_ToTheAnalysisAndToTheSemanticSurface(string option, string? expected)
    {
        Analyze(Result(valid: true, authorized: true));

        (await RunAsync("{\"sql\":\"SELECT MAX(id) AS m FROM sales.dbo.orders\",\"dryRun\":true" + option + "}", _analysis)).Status.ShouldBe(200);

        _analysis.Calls.ShouldHaveSingleItem().Items.ShouldHaveSingleItem().MaskedAggregates.ShouldBe(expected);

        var semantic = new FakeSemanticWebSql { Failure = new Autheris.Application.Sql.WebSqlTableDeniedException("Access denied.") };
        await RunAsync(SemanticBody.Replace(",\"dryRun\":true", ",\"dryRun\":true" + option, StringComparison.Ordinal), _analysis, semantic);
        semantic.DryRuns.ShouldHaveSingleItem().MaskedAggregates.ShouldBe(expected is null ? TrinoSqlEngine.MaskedAggregateMode.Refuse : TrinoSqlEngine.MaskedAggregateMode.Null);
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

    private const string SemanticSql = "SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis WHERE region = @r GROUP BY region";
    private const string SemanticBody = "{\"sql\":\"" + SemanticSql + "\",\"parameters\":{\"r\":\"North\"},\"dryRun\":true}";

    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_SemanticStatement_IsPlannedOnTheSemanticPath_AndExecutesNothing()
    {
        var semantic = new FakeSemanticWebSql
        {
            Result = new SemanticWebSqlDryRunResult(45, new SemanticExecutionMetadata(true, "sql_engine", "autheris_gateway", [], false, 0, 1, "1.0"))
        };

        var (status, body) = await RunAsync(SemanticBody, _analysis, semantic);

        status.ShouldBe(200);
        body.GetProperty("dryRun").GetBoolean().ShouldBeTrue();
        body.GetProperty("verdict").GetString().ShouldBe("ALLOWED");
        body.GetProperty("errorCode").ValueKind.ShouldBe(JsonValueKind.Null);
        body.GetProperty("costEstimate").GetProperty("estimatedCost").GetInt32().ShouldBe(45);
        body.GetProperty("costEstimate").GetProperty("isWithinCostLimit").GetBoolean().ShouldBeTrue();
        body.GetProperty("semantic").GetProperty("backend").GetString().ShouldBe("sql_engine");
        body.TryGetProperty("rows", out _).ShouldBeFalse();
        var request = semantic.DryRuns.ShouldHaveSingleItem();
        request.Sql.ShouldBe(SemanticSql);
        request.Parameters.ShouldNotBeNull().Keys.ShouldBe(["r"]);
        _analysis.Calls.ShouldBeEmpty();
        _sql.Calls.ShouldBe(0);
    }

    public static TheoryData<Exception> SemanticRefusals() => new()
    {
        new Autheris.Application.Sql.WebSqlTableDeniedException("Access denied."),
        new Autheris.Application.Sql.WebSqlPolicyException("masked") { Code = Autheris.Application.Analytics.MaskedAggregationException.ErrorCodeConst },
        new TrinoSqlEngine.Ast.Emit.GovernedSqlException(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.ParameterMissing, default(TrinoSqlEngine.TargetSqlDialect)),
        new TrinoSqlEngine.Ast.Emit.ClientListException(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.ListParamPosition),
        new Autheris.Domain.Exceptions.GatewayForbiddenException("Access denied."),
    };

    [Theory]
    [Trait("Category", "Security")]
    [MemberData(nameof(SemanticRefusals))]
    public async Task DryRun_DeniedSemanticStatement_NamesTheCodeOfTheExecutionDenial(Exception refusal)
    {
        _sql.Failure = refusal;
        var (execStatus, execBody) = await RunAsync(SemanticBody.Replace(",\"dryRun\":true", string.Empty, StringComparison.Ordinal), _analysis);
        execStatus.ShouldBeInRange(400, 499);

        var semantic = new FakeSemanticWebSql { Failure = refusal };
        var (status, body) = await RunAsync(SemanticBody, _analysis, semantic);

        status.ShouldBe(200);
        body.GetProperty("verdict").GetString().ShouldBe("DENIED");
        body.GetProperty("errorCode").GetString().ShouldBe(execBody.GetProperty("code").GetString());
        body.GetProperty("diagnostics")[0].GetProperty("code").GetString().ShouldBe(execBody.GetProperty("code").GetString());
        body.GetProperty("message").GetString().ShouldNotBeNull().ShouldNotContain("masked");
        _analysis.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task DryRun_SemanticFailureThatIsNoRefusal_IsAnsweredLikeTheExecution()
    {
        var semantic = new FakeSemanticWebSql { Failure = new InvalidOperationException("defect with secret detail") };

        var (status, body) = await RunAsync(SemanticBody, _analysis, semantic);

        status.ShouldBe(500);
        body.GetProperty("code").GetString().ShouldBe("INTERNAL_ERROR");
        body.ToString().ShouldNotContain("secret");
    }

    [Fact]
    public async Task DryRun_TableStatement_StillUsesTheAnalysis_WhenTheSemanticServiceIsRegistered()
    {
        Analyze(Result(valid: true, authorized: true));
        var semantic = new FakeSemanticWebSql();

        var (status, _) = await RunAsync("{\"sql\":\"SELECT id FROM sales.dbo.orders\",\"dryRun\":true}", _analysis, semantic);

        status.ShouldBe(200);
        _analysis.Calls.ShouldHaveSingleItem();
        semantic.DryRuns.ShouldBeEmpty();
    }

    /// <summary>The semantic surface of the endpoint: records dry runs; execution is never expected.</summary>
    private sealed class FakeSemanticWebSql : ISemanticWebSqlExecutionService
    {
        public SemanticWebSqlDryRunResult? Result { get; init; }

        public Exception? Failure { get; init; }

        public List<GovernedSqlQueryRequest> DryRuns { get; } = [];

        public bool CanHandle(string? sql) => SemanticWebSqlParser.IsSemanticQuery(sql);

        public Task<SemanticWebSqlDryRunResult> DryRunAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default)
        {
            DryRuns.Add(request);
            return Failure is not null ? Task.FromException<SemanticWebSqlDryRunResult>(Failure) : Task.FromResult(Result!);
        }

        public Task ExecuteGovernedQueryAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, Func<System.Data.Common.DbDataReader, Autheris.Application.Sql.GovernedResultInfo, CancellationToken, Task> rowWriter, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    /// <summary>Counts every execution or validation attempt; a dry run must cause none. <see cref="Failure"/> makes an execution fail.</summary>
    private sealed class CountingSqlService : IGovernedSqlExecutionService
    {
        public int Calls { get; private set; }

        public Exception? Failure { get; set; }

        public Task ExecuteGovernedQueryAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, Func<System.Data.Common.DbDataReader, CancellationToken, Task> rowWriter, CancellationToken ct = default)
        {
            Calls++;
            return Failure is not null ? Task.FromException(Failure) : Task.CompletedTask;
        }

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default)
        {
            Calls++;
            return Failure is not null ? Task.FromException<GovernedSqlResult>(Failure) : Task.FromResult(new GovernedSqlResult("q", [], [], 0, 1));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default)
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
