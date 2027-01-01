namespace Autheris.Tests.Unit.Governance;

using System;
using System.Linq;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using NSubstitute;
using Shouldly;
using Xunit;
using Autheris.Tests.Unit.TestSupport;

/// <summary>GOV-10 residuals: exact simulation-privilege matching and the simulated target.</summary>
[Trait("Category", "Security")]
public sealed class QueryAnalysisSimulationTests
{
    private static ClaimsPrincipal Principal(string sid, params string[] roles)
    {
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, sid), new(ClaimTypes.Name, sid), new("sid", sid) };
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
            claims.Add(new Claim("role", role));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    private static readonly QueryAnalysisItem[] Queries = [QueryAnalysisItem.FromSql("SELECT id FROM sales.public.orders", name: "q")];

    private static (QueryAnalysisService Service, IConsentRepository Consents) CreateService()
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "public", "orders"),
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "sales",
                SchemaName = "public",
                TableName = "orders",
                DisplayName = "orders",
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "uuid" }],
            PrimaryKeyColumns = ["id"]
        };
        var metadataRepo = global::Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(Substitute.For<ITableMetadataRepository>());
        metadataRepo.StubAllTables(new[] { table });
        var consentRepo = Substitute.For<IConsentRepository>();
        consentRepo.GetAllActiveConsentsForSubjectsAsync(
                Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<Consent>());
        return (new QueryAnalysisService(metadataRepo, consentRepo, AnalysisDecisions.Over(consentRepo)), consentRepo);
    }

    [Fact]
    public async Task TooManyQueryItems_AreRefusedBeforeAnyEvaluation()
    {
        var service = new CountingAnalysisService();
        var items = Enumerable.Range(0, QueryAnalysisService.MaxItemsPerRequest + 1).Select(_ => Queries[0]).ToList();
        var http = new DefaultHttpContext { User = Principal("consumer-1", "Consumer") };

        var result = await QueryAnalysisAndProfilingEndpoints.HandleAnalyzeQueriesAsync(new AnalyzeQueriesHttpRequest(items), http, service, CancellationToken.None);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        service.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task OwnSid_WithTargetRoles_WithoutPrivilege_Throws()
    {
        var service = new CountingAnalysisService();
        var request = new AnalyzeQueriesHttpRequest(Queries, TargetSubjectId: "consumer-1", TargetRoles: ["Reader"]);
        var http = new DefaultHttpContext { User = Principal("consumer-1", "Consumer") };

        var result = await QueryAnalysisAndProfilingEndpoints.HandleAnalyzeQueriesAsync(request, http, service, CancellationToken.None);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        service.Calls.ShouldBe(0);
    }

    [Theory]
    [InlineData("GovernanceAdmin")]
    [InlineData("governance:admin")]
    [InlineData("GatewayAdmin")]
    public void Target_WithGovernanceAdminRole_GetsNoAdminView(string role)
    {
        var target = QueryAnalysisService.CreateSimulatedTargetPrincipal("someone", [role]);

        QueryAnalysisService.IsAdminPrincipal(target).ShouldBeFalse();
        QueryAnalysisService.HasSimulatePrivilege(target).ShouldBeFalse();
    }

    [Theory]
    [InlineData("domain-a:governance:admin")]
    [InlineData("domain-a:governance:simulate")]
    [InlineData("xgovernance:simulatex")]
    public void PrefixedAdminRole_IsNotSimulatePrivilege(string role)
    {
        QueryAnalysisService.HasSimulatePrivilege(Principal("user-1", role)).ShouldBeFalse();
    }

    [Fact]
    public void GenericAdminRole_IsNotSimulatePrivilege()
    {
        QueryAnalysisService.HasSimulatePrivilege(Principal("user-1", "admin")).ShouldBeFalse();
        QueryAnalysisService.HasSimulatePrivilege(Principal("user-1", "SuperAdmin")).ShouldBeFalse();
    }

    [Fact]
    public void SimulateRoleAndScopeValues_AreNotPrivileged_OnlyTheFunctionalRightIs()
    {
        QueryAnalysisService.HasSimulatePrivilege(Principal("user-1", "Governance:Simulate")).ShouldBeFalse();
        QueryAnalysisService.HasSimulatePrivilege(Autheris.Tests.Unit.TestSupport.SimulatePrivilege.Grant(Principal("user-1"))).ShouldBeTrue();

        var scoped = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "user-2"), new Claim("scope", "openid governance:simulate")], "TestAuth"));
        QueryAnalysisService.HasSimulatePrivilege(scoped).ShouldBeFalse();

        var lookalike = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "user-3"), new Claim("scope", "openid governance:simulate-not")], "TestAuth"));
        QueryAnalysisService.HasSimulatePrivilege(lookalike).ShouldBeFalse();
    }

    [Fact]
    public async Task SimulatedTarget_LoadsActiveConsents()
    {
        var (service, consents) = CreateService();
        var simulator = Autheris.Tests.Unit.TestSupport.SimulatePrivilege.Grant(Principal("auditor-1"));
        var target = QueryAnalysisService.CreateSimulatedTargetPrincipal("someone", ["Reader"]);

        await service.AnalyzeQueriesAsync(Queries, simulator, target);

        await consents.Received().GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>());
    }

    /// <summary>Counts the evaluations a request reaches; the refused requests of these tests must reach none.</summary>
    private sealed class CountingAnalysisService : IQueryAnalysisService
    {
        public int Calls { get; private set; }

        public Task<QueryAnalysisResult> AnalyzeQueriesAsync(
            IReadOnlyList<QueryAnalysisItem> queries, ClaimsPrincipal callerPrincipal, ClaimsPrincipal? targetPrincipal = null, CancellationToken ct = default) =>
            Refuse<QueryAnalysisResult>();

        public Task<QueryAnalysisResult> AnalyzeQueriesAsync(
            IReadOnlyList<QueryAnalysisItem> queries, ClaimsPrincipal callerPrincipal, ClaimsPrincipal? targetPrincipal, string? targetScope, CancellationToken ct = default) =>
            Refuse<QueryAnalysisResult>();

        public Task<IReadOnlyList<DatasetGrantGapSummary>> EvaluateGroupAccessRequirementsAsync(
            IReadOnlyList<QueryAnalysisItem> queries, IReadOnlyList<ClaimsPrincipal> groupMembers, ClaimsPrincipal callerPrincipal, CancellationToken ct = default) =>
            Refuse<IReadOnlyList<DatasetGrantGapSummary>>();

        private Task<T> Refuse<T>()
        {
            Calls++;
            throw new InvalidOperationException("The request must be refused before any evaluation.");
        }
    }
}
