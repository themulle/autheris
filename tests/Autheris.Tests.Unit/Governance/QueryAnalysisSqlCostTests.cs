using Autheris.Tests.Unit.TestSupport;
namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Cost;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>Analyze prices and admits each SQL statement exactly as execution does: one cost path, the principal's own ceiling and row cap.</summary>
public sealed class QueryAnalysisSqlCostTests
{
    private const string Orders = "SELECT id FROM sales.public.orders";
    private static readonly ClientQuotaPolicy Roomy = Policy(capacity: 10_000);

    private static ClientQuotaPolicy Policy(int capacity, int maxCostPerQuery = 250, int? maxRows = null) =>
        new(ClientTier.Standard, maxCostPerQuery, 10, capacity, 1.0, true, MaxResultRows: maxRows);

    private static ClaimsPrincipal Caller(string sid = "user-1", params string[] roles)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, sid),
            new(ClaimTypes.Name, sid),
            new("sid", sid),
        };
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
            claims.Add(new Claim("role", role));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims.Append(DefaultTenantCaller.Claim), "TestAuth"));
    }

    private sealed class PolicyResolver(Func<ClaimsPrincipal?, ClientQuotaContext?> resolve) : IClientTierResolver
    {
        public int Calls { get; private set; }

        public Task<ClientQuotaContext> ResolveAsync(ClaimsPrincipal? principal, string? apiKey, string? clientIp, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(resolve(principal)!);
        }

        public static PolicyResolver For(ClientQuotaPolicy policy) => new(_ => new ClientQuotaContext("user-1", policy.Tier, policy));
    }

    private static GatewayOptions Gateway(int maxStatementCost = 6000) => new()
    {
        WebSql = new WebSqlOptions
        {
            Enabled = true,
            DefaultMaxRows = 1000,
            MaxAllowedRows = 10_000,
            Cost = new WebSqlCostOptions { MaxStatementCost = maxStatementCost },
        },
    };

    private static QueryAnalysisService Service(
        GatewayOptions gateway,
        IClientTierResolver? resolver,
        QueryAnalysisOptions? analysisOptions = null,
        string[]? allowedTargetScopes = null)
    {
        var table = new TableIdentifier("sales", "public", "orders");
        var metadata = new TableMetadata
        {
            Identifier = table,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "public", TableName = "orders", DisplayName = "orders" },
            Columns = [new TableColumn { ColumnName = "id", DataType = "uuid" }, new TableColumn { ColumnName = "region", DataType = "varchar" }],
            PrimaryKeyColumns = ["id"],
            EstimatedRowCount = 5000,
        };
        var repo = new InMemoryTableMetadataRepository([metadata]);
        var consents = new InMemoryConsentRepository(new Consent
        {
            TenantId = Autheris.Tests.Common.TestTenants.Default,
            TableIdentifier = table,
            Effect = ConsentEffect.Allow,
            GranteeSid = new Sid("user-1"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(10),
        });

        return new QueryAnalysisService(
            repo,
            consents,
            gatewayOptions: Options.Create(gateway),
            analysisOptions: analysisOptions,
            clientTierResolver: resolver,
            queryAnalysisSettings: Options.Create(new QueryAnalysisSettings { AllowedTargetScopes = [.. allowedTargetScopes ?? []] }));
    }

    private static async Task<QueryCostEstimate> Cost(QueryAnalysisService service, params QueryAnalysisItem[] items) =>
        (await service.AnalyzeQueriesAsync(items, Caller())).ValidationReport.CostEstimate;

    private static int Price(string sql, GatewayOptions gateway, SqlPagePricing? page = null, int? rowCap = null) =>
        WebSqlStatementCost.Estimate(
            FastSqlEngine.Default.Analyze(sql.AsMemory()),
            WebSqlStatementCost.EffectiveRowLimit(gateway.WebSql, null, rowCap),
            page,
            null,
            gateway);

    [Fact]
    public async Task SqlCeiling_IsMinOfMaxStatementCostAndCapacity_NotMaxCostPerQuery()
    {
        var gateway = Gateway();
        var service = Service(gateway, PolicyResolver.For(Policy(capacity: 1000, maxCostPerQuery: 50)));

        var cost = await Cost(service, QueryAnalysisItem.FromSql($"{Orders} LIMIT 100", name: "q"));

        cost.MaxAllowedCost.ShouldBe(1000);
        cost.EstimatedCost.ShouldBe(Price($"{Orders} LIMIT 100", gateway));
        cost.IsWithinCostLimit.ShouldBeTrue();
    }

    [Fact]
    public async Task TwoStatementsEachUnderCeiling_WithinLimitEvenWhenSumExceeds()
    {
        var service = Service(Gateway(), PolicyResolver.For(Policy(capacity: 1000)));

        var cost = await Cost(
            service,
            QueryAnalysisItem.FromSql($"{Orders} LIMIT 1500", name: "a"),
            QueryAnalysisItem.FromSql($"{Orders} LIMIT 1500", name: "b"));

        cost.EstimatedCost.ShouldBeGreaterThan(cost.MaxAllowedCost);
        cost.Statements.ShouldNotBeNull().Count.ShouldBe(2);
        cost.Statements.ShouldAllBe(s => s.IsWithinCostLimit);
        cost.IsWithinCostLimit.ShouldBeTrue();
    }

    [Fact]
    public async Task StatementOverCeiling_QueryTooComplexCarriesItsQueryName()
    {
        var service = Service(Gateway(), PolicyResolver.For(Policy(capacity: 500)));

        var result = await service.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql($"{Orders} LIMIT 100", name: "small"), QueryAnalysisItem.FromSql($"{Orders} LIMIT 2000", name: "big")],
            Caller());

        var report = result.ValidationReport;
        report.CostEstimate.IsWithinCostLimit.ShouldBeFalse();
        report.Diagnostics.Where(d => d.Code == QueryDiagnosticCodes.QueryTooComplex).Select(d => d.QueryName).ShouldBe(["big"]);
        report.CostEstimate.Statements!.Single(s => s.QueryName == "small").IsWithinCostLimit.ShouldBeTrue();
        report.CostEstimate.Statements!.Single(s => s.QueryName == "big").IsWithinCostLimit.ShouldBeFalse();
    }

    [Fact]
    public async Task RowLimit_ClampedByCallerMaxResultRows()
    {
        var gateway = Gateway();
        var capped = await Cost(Service(gateway, PolicyResolver.For(Policy(10_000, maxRows: 100))), QueryAnalysisItem.FromSql(Orders, name: "q"));
        var open = await Cost(Service(gateway, PolicyResolver.For(Roomy)), QueryAnalysisItem.FromSql(Orders, name: "q"));

        capped.EstimatedCost.ShouldBe(Price(Orders, gateway, rowCap: 100));
        capped.EstimatedCost.ShouldBeLessThan(open.EstimatedCost);
    }

    [Fact]
    public async Task SqlCost_IgnoresInjectedAnalysisWeights()
    {
        var gateway = Gateway();
        const string sql = "SELECT a.id FROM sales.public.orders a JOIN sales.public.orders b ON a.id = b.id LIMIT 10";
        var injected = new QueryAnalysisOptions { CostPerJoin = 4000, UnboundedScanPenalty = 4000 };

        var cost = await Cost(Service(gateway, PolicyResolver.For(Roomy), injected), QueryAnalysisItem.FromSql(sql, name: "q"));

        cost.EstimatedCost.ShouldBe(Price(sql, gateway));
    }

    [Fact]
    public async Task PageSize_PageableStatement_PricesPageRows()
    {
        var gateway = Gateway();
        const string sql = $"{Orders} ORDER BY id";
        var cost = await Cost(Service(gateway, PolicyResolver.For(Roomy)), new QueryAnalysisItem(SqlQuery: sql, Name: "p", PageSize: 50, PageOffset: 200));

        var statement = cost.Statements!.Single();
        statement.Paged.ShouldBeTrue();
        statement.PagingUnavailable.ShouldBeNull();
        statement.EstimatedCost.ShouldBe(Price(sql, gateway, new SqlPagePricing(50, 200)));
        cost.EstimatedCost.ShouldBe(statement.EstimatedCost);
    }

    [Fact]
    public async Task PageSize_StatementWithLimit_ReportsPagingUnavailable()
    {
        var gateway = Gateway();
        const string sql = $"{Orders} ORDER BY id LIMIT 500";
        var cost = await Cost(Service(gateway, PolicyResolver.For(Roomy)), new QueryAnalysisItem(SqlQuery: sql, Name: "p", PageSize: 5));

        var statement = cost.Statements!.Single();
        statement.Paged.ShouldBeFalse();
        statement.PagingUnavailable.ShouldBe("statement_has_limit");
        statement.EstimatedCost.ShouldBe(Price(sql, gateway));
    }

    [Fact]
    public async Task MixedBatch_GraphQlKeepsTierMaxCostPerQuery()
    {
        var service = Service(Gateway(), PolicyResolver.For(Policy(capacity: 10_000, maxCostPerQuery: 1)));

        var result = await service.AnalyzeQueriesAsync(
            [
                QueryAnalysisItem.FromGraphQl("query { orders { id } }", name: "gql"),
                QueryAnalysisItem.FromSql($"{Orders} LIMIT 10", name: "sql"),
            ],
            Caller());

        var report = result.ValidationReport;
        report.CostEstimate.MaxAllowedCost.ShouldBe(6000);
        report.CostEstimate.Statements!.Single().IsWithinCostLimit.ShouldBeTrue();
        report.CostEstimate.IsWithinCostLimit.ShouldBeFalse();
        report.Diagnostics.Where(d => d.Code == QueryDiagnosticCodes.QueryTooComplex).Select(d => d.QueryName).ShouldBe(["gql"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SaturatedItemCosts_TotalDoesNotWrap_NotWithinLimit()
    {
        var gateway = new GatewayOptions
        {
            QueryCost = new QueryCostOptions { RowCostFactor = double.NaN },
            WebSql = Gateway().WebSql,
        };
        var service = Service(gateway, PolicyResolver.For(Roomy));

        var cost = await Cost(
            service,
            QueryAnalysisItem.FromSqlEndpoint(new SqlEndpointDefinition("ep1", "ep1", Orders, ReferencedTables: ["sales.public.orders"])),
            QueryAnalysisItem.FromSqlEndpoint(new SqlEndpointDefinition("ep2", "ep2", Orders, ReferencedTables: ["sales.public.orders"])));

        cost.EstimatedCost.ShouldBe(int.MaxValue);
        cost.IsWithinCostLimit.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RejectedSqlItem_InBatchWithValidOne_NotWithinLimit_NoEntryForRejected()
    {
        var service = Service(Gateway(), PolicyResolver.For(Roomy));

        var cost = await Cost(
            service,
            QueryAnalysisItem.FromSql($"{Orders} LIMIT 5", name: "ok"),
            QueryAnalysisItem.FromSql("SELECT id FROM (", name: "broken"));

        cost.IsWithinCostLimit.ShouldBeFalse();
        cost.Statements!.Select(s => s.QueryName).ShouldBe(["ok"]);
    }

    [Fact]
    public async Task SqlEndpointItem_NoStatementEntry()
    {
        var endpoint = new SqlEndpointDefinition("ep", "ep", Orders, ReferencedTables: ["sales.public.orders"]);
        var cost = await Cost(Service(Gateway(), PolicyResolver.For(Roomy)), QueryAnalysisItem.FromSqlEndpoint(endpoint));

        cost.Statements.ShouldBeNull();
        cost.EstimatedCost.ShouldBeGreaterThan(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StatementCost_ContainsNoTableNamesOrPredicates()
    {
        var service = Service(Gateway(), PolicyResolver.For(Roomy));

        var cost = await Cost(service, QueryAnalysisItem.FromSql($"{Orders} WHERE region = 'secret-eu' ORDER BY id", name: "q"));

        var json = JsonSerializer.Serialize(cost.Statements);
        json.ShouldNotContain("orders", Case.Insensitive);
        json.ShouldNotContain("sales", Case.Insensitive);
        json.ShouldNotContain("secret-eu");
        json.ShouldNotContain("region", Case.Insensitive);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SimulatedTarget_PolicyResolvedOnlyAfterPrivilegeCheck()
    {
        var resolver = PolicyResolver.For(Roomy);
        var service = Service(Gateway(), resolver);
        var target = QueryAnalysisService.CreateSimulatedTargetPrincipal("someone-else", null, DefaultTenantCaller.Claim.Value);

        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            service.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql($"{Orders} LIMIT 5", name: "q")], Caller(), target));

        resolver.Calls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TierResolverThrows_Propagates_NoAdmittedResponse()
    {
        var resolver = new PolicyResolver(_ => throw new InvalidOperationException("resolver down"));
        var service = Service(Gateway(), resolver);

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql($"{Orders} LIMIT 5", name: "q")], Caller()));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TierResolverReturnsNull_WithResolverConfigured_NotWithinLimit()
    {
        var service = Service(Gateway(), new PolicyResolver(_ => null));

        var result = await service.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql($"{Orders} LIMIT 5", name: "q")], Caller());

        var cost = result.ValidationReport.CostEstimate;
        cost.IsWithinCostLimit.ShouldBeFalse();
        cost.Statements!.Single().IsWithinCostLimit.ShouldBeFalse();
        result.ValidationReport.Diagnostics.ShouldContain(d => d.Code == QueryDiagnosticCodes.QueryTooComplex && d.QueryName == "q");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NoResolverRegistered_UsesInstallationCeiling()
    {
        var cost = await Cost(Service(Gateway(maxStatementCost: 777), resolver: null), QueryAnalysisItem.FromSql($"{Orders} LIMIT 5", name: "q"));

        cost.MaxAllowedCost.ShouldBe(777);
        cost.IsWithinCostLimit.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TargetScope_ResponseDoesNotExposeTargetCapacityOrRowCap()
    {
        // The capacity is above the installation ceiling, so only the ceiling (6000) may surface; the capacity and the row cap never do.
        var resolver = PolicyResolver.For(Policy(capacity: 90_001, maxCostPerQuery: 90_002, maxRows: 4321));
        var service = Service(Gateway(), resolver, allowedTargetScopes: ["User.Read"]);

        var result = await service.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql($"{Orders} LIMIT 5", name: "q")], Caller(), targetPrincipal: null, targetScope: "User.Read");

        var json = JsonSerializer.Serialize(result);
        result.ValidationReport.CostEstimate.MaxAllowedCost.ShouldBe(6000);
        json.ShouldNotContain("90001");
        json.ShouldNotContain("90002");
        json.ShouldNotContain("4321");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OutOfRangePageInService_PricedUnpaged()
    {
        var gateway = Gateway();
        var service = Service(gateway, PolicyResolver.For(Roomy));
        const string sql = $"{Orders} ORDER BY id";

        var cost = await Cost(
            service,
            new QueryAnalysisItem(SqlQuery: sql, Name: "huge", PageSize: long.MaxValue),
            new QueryAnalysisItem(SqlQuery: sql, Name: "offset", PageSize: 10, PageOffset: long.MaxValue));

        cost.Statements!.ShouldAllBe(s => !s.Paged && s.PagingUnavailable == "unsupported" && s.EstimatedCost == Price(sql, gateway));
    }

    // Endpoint validation of the page fields.

    private static async Task<(int Status, bool ServiceCalled)> Post(params QueryAnalysisItem[] items)
    {
        var service = new NeverCalledAnalysisService();
        var http = new DefaultHttpContext { User = Caller() };
        http.RequestServices = new ServiceCollection().AddSingleton(Options.Create(Gateway())).BuildServiceProvider();
        var result = await QueryAnalysisAndProfilingEndpoints.HandleAnalyzeQueriesAsync(
            new AnalyzeQueriesHttpRequest(items), http, service, CancellationToken.None);
        return (((IStatusCodeHttpResult)result).StatusCode ?? 200, service.Calls > 0);
    }

    [Fact]
    public async Task PageFieldsOnGraphQlItem_400()
    {
        var (status, called) = await Post(new QueryAnalysisItem(GraphQlQuery: "query { orders { id } }", PageSize: 10));
        status.ShouldBe(400);
        called.ShouldBeFalse();
    }

    [Fact]
    public async Task PageOffsetWithoutSize_400()
    {
        var (status, _) = await Post(new QueryAnalysisItem(SqlQuery: Orders, PageOffset: 10));
        status.ShouldBe(400);
    }

    [Fact]
    public async Task PageSizeOutOfRange_400()
    {
        (await Post(new QueryAnalysisItem(SqlQuery: Orders, PageSize: 10_001))).Status.ShouldBe(400);
        (await Post(new QueryAnalysisItem(SqlQuery: Orders, PageSize: 10_000))).Status.ShouldBe(200);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PageSizeZeroOrNegative_400()
    {
        (await Post(new QueryAnalysisItem(SqlQuery: Orders, PageSize: 0))).Status.ShouldBe(400);
        (await Post(new QueryAnalysisItem(SqlQuery: Orders, PageSize: -5))).Status.ShouldBe(400);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PageOffsetAboveMax_400()
    {
        (await Post(new QueryAnalysisItem(SqlQuery: Orders, PageSize: 10, PageOffset: 10_001))).Status.ShouldBe(400);
        (await Post(new QueryAnalysisItem(SqlQuery: Orders, PageSize: 10, PageOffset: -1))).Status.ShouldBe(400);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PageSizeOverflowNumber_400_NoExceptionText()
    {
        var service = new NeverCalledAnalysisService();
        var http = new DefaultHttpContext { User = Caller() };
        http.RequestServices = new ServiceCollection().AddSingleton(Options.Create(Gateway())).BuildServiceProvider();
        var result = await QueryAnalysisAndProfilingEndpoints.HandleAnalyzeQueriesAsync(
            new AnalyzeQueriesHttpRequest([new QueryAnalysisItem(SqlQuery: Orders, PageSize: long.MaxValue)]), http, service, CancellationToken.None);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(400);
        var detail = (result as Microsoft.AspNetCore.Http.HttpResults.ProblemHttpResult)?.ProblemDetails.Detail;
        detail.ShouldBe("Page size must be between 1 and 10000.");
        service.Calls.ShouldBe(0);
    }

    /// <summary>Records calls and answers with an empty result: the endpoint validation must refuse before the service is reached.</summary>
    private sealed class NeverCalledAnalysisService : IQueryAnalysisService
    {
        public int Calls { get; private set; }

        public Task<QueryAnalysisResult> AnalyzeQueriesAsync(IReadOnlyList<QueryAnalysisItem> queries, ClaimsPrincipal callerPrincipal, ClaimsPrincipal? targetPrincipal = null, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult<QueryAnalysisResult>(null!);
        }

        public Task<IReadOnlyList<DatasetGrantGapSummary>> EvaluateGroupAccessRequirementsAsync(IReadOnlyList<QueryAnalysisItem> queries, IReadOnlyList<ClaimsPrincipal> groupMembers, ClaimsPrincipal callerPrincipal, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult<IReadOnlyList<DatasetGrantGapSummary>>([]);
        }
    }
}
