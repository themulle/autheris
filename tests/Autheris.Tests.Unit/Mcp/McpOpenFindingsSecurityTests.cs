namespace Autheris.Tests.Unit.Mcp;

using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Mcp;
using Autheris.Api.Middleware;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Mcp.Tools;
using Autheris.Application.Security.Totp.Interfaces;
using Autheris.Application.Security.Totp.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Mcp;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// Open findings of the MCP security review: get_table_schema batch targets, guarded resource reads, app-only group SIDs,
/// confirmed and audited admin mutations, structured tool errors and the catalog search limit.
/// </summary>
[Trait("Category", "Security")]
public sealed class McpOpenFindingsSecurityTests
{
    private const string AdminSid = "S-1-5-21-99999999-500";
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");
    private static readonly TableIdentifier Payroll = new("hr", "public", "payroll");

    private sealed class NoDemo : IDemoDataSwitch
    {
        public bool Enabled => false;
    }

    private static McpSessionContext UserSession(IReadOnlyList<string>? groups = null, IReadOnlyList<string>? roles = null) =>
        new("s1", "agent", "tenant-a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "S-1-USER", Roles: roles, GroupSids: groups);

    private static McpSessionContext AppOnlySession(IReadOnlyList<string>? groups = null) =>
        new("s1", "app-client", "tenant-a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: null, GroupSids: groups);

    private static Autheris.Application.Policy.Pdp.IAccessDecisionPoint PolicyDenying(params TableIdentifier[] denied) =>
        Autheris.Tests.Unit.TestSupport.PdpTestDoubles.From(r =>
        {
            var target = r.Object.Identifier;
            return denied.Contains(target)
                ? TableAccessDecision.Denied(target, "no policy")
                : TableAccessDecision.Allowed(target, new Dictionary<string, ColumnAccessLevel>());
        });

    private static IMcpQueryExecutor Executor(string json = """{"totalTables":0,"tables":[]}""")
        => new global::Autheris.Tests.Common.Fakes.StubMcpQueryExecutor(json);

    private static AiDataGuardrailService Guardrail(
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint? policy = null,
        IMcpQueryExecutor? executor = null,
        IAuditLogRepository? audit = null,
        IAccessPlanningService? planning = null,
        Autheris.Application.Governance.Interfaces.IDatasetCatalogAdminService? catalog = null) =>
        new(
            new McpToolRegistry(Options.Create(new GatewayOptions()), new NoDemo()),
            Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true } }),
            NullLogger<AiDataGuardrailService>.Instance,
            audit ?? global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            queryExecutor: executor ?? Executor(),
            decisionPoint: policy ?? Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(),
            tableMetadataRepository: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AnyTable(),
            accessPlanningService: planning,
            datasetCatalogAdmin: catalog);

    private static Autheris.Application.Governance.Interfaces.IDatasetCatalogAdminService NewCatalogService() =>
        Substitute.For<Autheris.Application.Governance.Interfaces.IDatasetCatalogAdminService>();

    private static McpToolDefinition Tool(string name) =>
        new McpToolRegistry(Options.Create(new GatewayOptions()), new NoDemo()).FindTool(name)
        ?? throw new InvalidOperationException($"Tool '{name}' is not registered.");

    // ---- 1. describe_dataset (compact): every requested dataset is an ABAC target -------------------------------------------------------

    [Fact]
    public void CompactDescribe_ResolvesTheSingleDatasetAndEveryBatchEntry()
    {
        var tables = AiDataGuardrailService.ParseTablesFromTool(
            Tool(McpDatasetTools.DescribeDataset), """{"format":"compact","dataset":"sales.public.orders","datasets":["hr.public.payroll","SALES.public.orders"]}""");

        tables.ShouldNotBeNull();
        tables.Count.ShouldBe(2);
        tables.ShouldContain(Orders);
        tables.ShouldContain(Payroll);
    }

    [Fact]
    public void CompactDescribe_WithoutADataset_IsCheckedAsACatalogCall()
    {
        AiDataGuardrailService.ParseTablesFromTool(Tool(McpDatasetTools.DescribeDataset), """{"format":"compact"}""")!
            .ShouldHaveSingleItem().ShouldBe(McpDatasetTools.CatalogTable);
    }

    [Theory]
    [InlineData("""{"format":"compact","datasets":["sales.public.orders","payroll"]}""")]
    [InlineData("""{"format":"compact","datasets":["sales.public.orders",42]}""")]
    [InlineData("""{"format":"compact","datasets":"hr.public.payroll"}""")]
    [InlineData("""{"format":"compact","dataset":7}""")]
    [InlineData("""{"format":"compact","dataset":"sales.public.orders","Dataset":"hr.public.payroll"}""")]
    [InlineData("""{"format":"compact","datasets":["sales.public.orders"],"DATASETS":["hr.public.payroll"]}""")]
    [InlineData("not json")]
    public void CompactDescribe_MalformedOrUnresolvableTargets_FailClosed(string args)
    {
        AiDataGuardrailService.ParseTablesFromTool(Tool(McpDatasetTools.DescribeDataset), args).ShouldBeNull();
        McpDatasetTools.TryGetTableSchemaDatasets(args, out _).ShouldBeFalse();
    }

    [Fact]
    public void CompactDescribe_TooManyDatasets_FailClosed()
    {
        var names = Enumerable.Range(0, McpDatasetTools.MaxTableSchemaDatasets + 1).Select(i => $"sales.public.t{i}");
        var args = JsonSerializer.Serialize(new { datasets = names });

        McpDatasetTools.TableSchemaTargets(args).ShouldBeNull();
    }

    [Fact]
    public async Task CompactDescribe_ADeniedBatchEntry_DeniesTheWholeCall_AndNothingIsRead()
    {
        var policy = PolicyDenying(Payroll);
        var executor = Executor();

        var result = await Guardrail(policy, executor).ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.DescribeDataset, """{"format":"compact","dataset":"sales.public.orders","datasets":["hr.public.payroll"]}"""),
            UserSession());

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("DATASET_NOT_FOUND");
        ((global::Autheris.Tests.Common.Fakes.StubMcpQueryExecutor)executor).Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task CompactDescribe_UnresolvableBatchEntry_IsDenied_BeforeAnyPolicyOrRead()
    {
        var policy = PolicyDenying();
        var executor = Executor();

        var result = await Guardrail(policy, executor).ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.DescribeDataset, """{"format":"compact","dataset":"sales.public.orders","datasets":["payroll"]}"""),
            UserSession());

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("DATASET_NOT_FOUND");
        ((global::Autheris.Tests.Common.Fakes.StubMcpQueryExecutor)executor).Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task CompactDescribe_AllowedBatch_ChecksEveryTable()
    {
        var policy = PolicyDenying();

        var result = await Guardrail(policy).ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.DescribeDataset, """{"format":"compact","dataset":"sales.public.orders","datasets":["hr.public.payroll"]}"""),
            UserSession());

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        await policy.Received(1).DecideAsync(Arg.Is<Autheris.Application.Policy.Pdp.AccessRequest>(c => c.Object.Identifier == Orders), Arg.Any<CancellationToken>());
        await policy.Received(1).DecideAsync(Arg.Is<Autheris.Application.Policy.Pdp.AccessRequest>(c => c.Object.Identifier == Payroll), Arg.Any<CancellationToken>());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CompactDescribe_BatchWithoutDataset_ChecksEveryTable()
    {
        var policy = PolicyDenying();

        var result = await Guardrail(policy).ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.DescribeDataset, """{"format":"compact","datasets":["sales.public.orders","hr.public.payroll"]}"""),
            UserSession());

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        await policy.Received(1).DecideAsync(Arg.Is<Autheris.Application.Policy.Pdp.AccessRequest>(c => c.Object.Identifier == Orders), Arg.Any<CancellationToken>());
        await policy.Received(1).DecideAsync(Arg.Is<Autheris.Application.Policy.Pdp.AccessRequest>(c => c.Object.Identifier == Payroll), Arg.Any<CancellationToken>());
    }

    private static (McpToolExecutionHandler Handler, ICatalogDiscoveryService Discovery) Handler()
    {
        var discovery = Substitute.For<ICatalogDiscoveryService>();
        discovery.SearchCatalogDetailedAsync(Arg.Any<CatalogSearchQuery>(), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<CatalogSearchHit>>([]));
        var handler = new McpToolExecutionHandler(
            new global::Autheris.Tests.Common.Fakes.StubGovernedSqlExecutionService(),
            Substitute.For<IGovernedDataQueryService>(),
            discovery,
            Substitute.For<IApiDispatcherService>(),
            new global::Autheris.Tests.Common.Fakes.InMemoryLineageGraphStore(),
            new InMemoryTableMetadataRepository());
        return (handler, discovery);
    }

    [Fact]
    public async Task Executor_CompactDescribe_ReadsExactlyTheParsedTables()
    {
        var (handler, discovery) = Handler();

        await handler.ExecuteToolAsync(Tool(McpDatasetTools.DescribeDataset),
            """{"format":"compact","dataset":"sales.public.orders","datasets":["hr.public.payroll","sales.public.orders"]}""", UserSession());

        await discovery.Received(1).GetDatasetDetailAsync(Orders, Arg.Any<RequestContext>(), Arg.Any<CancellationToken>());
        await discovery.Received(1).GetDatasetDetailAsync(Payroll, Arg.Any<RequestContext>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Executor_CompactDescribe_MalformedBatch_IsAStructuredErrorAndReadsNothing()
    {
        var (handler, discovery) = Handler();

        var json = await handler.ExecuteToolAsync(Tool(McpDatasetTools.DescribeDataset), """{"format":"compact","datasets":["sales.public.orders","payroll"]}""", UserSession());

        AiDataGuardrailService.TryGetExecutorError(json, out var code).ShouldBeTrue();
        code.ShouldBe("INVALID_PARAMS");
        await discovery.DidNotReceiveWithAnyArgs().GetDatasetDetailAsync(default, default!, default);
    }

    // ---- 2. Resource reads run through the guardrail ---------------------------------------------------------------------------

    [Theory]
    [InlineData("autheris://catalog/summary", "governance.catalog.datasets")]
    [InlineData("autheris://catalog/datasets/hr.public.payroll/schema", "hr.public.payroll")]
    [InlineData("autheris://catalog/datasources", "governance.catalog.datasources")]
    [InlineData("autheris://governance/my-access", "mcp.tool.describe_my_access")]
    [InlineData("autheris://api/openapi.json", "governance.api.describe")]
    public void NativeResources_MapToTheAbacObjectOfTheirTool(string uri, string table)
    {
        McpResourceProvider.GuardTargets(uri)!.ShouldHaveSingleItem().ToString().ShouldBe(table);
    }

    [Theory]
    [InlineData("autheris://catalog/datasets/payroll/schema")]
    [InlineData("autheris://catalog/datasets//schema")]
    [InlineData("autheris://catalog/unknown")]
    [InlineData("autheris://api/unknown.json")]
    public void UnknownOrInvalidNativeResources_HaveNoTarget(string uri)
    {
        McpResourceProvider.GuardTargets(uri).ShouldBeNull();
    }

    [Fact]
    public async Task ResourceRead_DeniedByCasbin_NeverReadsAndIsAuditedAsDeny()
    {
        var audit = new InMemoryAuditLogRepository();
        var reads = 0;

        var result = await Guardrail(PolicyDenying(Payroll), audit: audit).ReadResourceWithGuardrailAsync(
            "autheris://catalog/datasets/hr.public.payroll/schema",
            [Payroll],
            _ => { reads++; return Task.FromResult("secret schema"); },
            UserSession());

        result.IsSuccess.ShouldBeFalse();
        reads.ShouldBe(0);
        audit.Entries.Count(e => e.EventType == "MCP_TOOL_EXECUTION" && e.Decision == "DENY").ShouldBe(1);
    }

    [Fact]
    public async Task ResourceRead_Allowed_IsScrubbedAndAuditedAsAllow()
    {
        var audit = new InMemoryAuditLogRepository();

        var result = await Guardrail(PolicyDenying(), audit: audit).ReadResourceWithGuardrailAsync(
            "autheris://catalog/summary",
            [McpDatasetTools.CatalogTable],
            _ => Task.FromResult("| owner | jane.doe@example.com |"),
            UserSession());

        result.IsSuccess.ShouldBeTrue();
        result.IsMasked.ShouldBeTrue();
        result.ContentJson.ShouldNotContain("jane.doe@example.com");
        audit.Entries.Count(e => e.EventType == "MCP_TOOL_EXECUTION" && e.Decision == "ALLOW").ShouldBe(1);
    }

    [Fact]
    public async Task ResourceRead_WithoutTargets_FailsClosed()
    {
        var reads = 0;

        var result = await Guardrail().ReadResourceWithGuardrailAsync(
            "autheris://catalog/summary", [], _ => { reads++; return Task.FromResult("x"); }, UserSession());

        result.IsSuccess.ShouldBeFalse();
        reads.ShouldBe(0);
    }

    [Fact]
    public async Task ResourceRead_OverTheTokenBudget_IsTruncated()
    {
        var result = await Guardrail().ReadResourceWithGuardrailAsync(
            "autheris://catalog/summary", [McpDatasetTools.CatalogTable], _ => Task.FromResult(new string('x', 100_000)), UserSession());

        result.IsSuccess.ShouldBeTrue();
        result.TruncatedDueToBudget.ShouldBeTrue();
        result.ContentJson.Length.ShouldBeLessThanOrEqualTo(4096 * 4);
    }

    private static IServiceProvider ResourceServices(IAiDataGuardrailService guardrail)
    {
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-USER"), new Claim("tenant_id", "tenant-a")], "Bearer"))
        };
        http.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId("tenant-a");
        IHttpContextAccessor accessor = new HttpContextAccessor { HttpContext = http };

        var services = new ServiceCollection();
        services.AddSingleton(accessor);
        services.AddSingleton(Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true } }));
        services.AddSingleton(guardrail);
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task SdkResourceRead_OfADeniedSchema_IsNotFound_AndTheProviderIsNeverCalled()
    {
        var provider = Substitute.For<IMcpResourceProvider>();
        provider.IsResourceEnabled(Arg.Any<string>()).Returns(true);
        var services = ResourceServices(Guardrail(PolicyDenying(Payroll)));

        var ex = await Should.ThrowAsync<McpProtocolException>(async () =>
            await GatewayMcpServer.ReadGuardedNativeResourceAsync(services, "autheris://catalog/datasets/hr.public.payroll/schema", provider, CancellationToken.None));

        ex.ErrorCode.ShouldBe(McpErrorCode.ResourceNotFound);
        await provider.DidNotReceiveWithAnyArgs().ReadAsync(default!, default!, default);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1209_Guide_is_static_doc_with_api_describe_target_and_closed_gate_never_reads()
    {
        // The guide is a static API document like openapi.json: its guard target stays the API description object and the guardrail
        // treats it exactly like the other static documents. The target is neither widened nor removed, and a closed gate never reaches the guardrail.
        var guide = McpResourceProvider.QueryGuideDocUri;
        McpResourceProvider.GuardTargets(guide)!.ShouldHaveSingleItem().ToString().ShouldBe("governance.api.describe");
        McpResourceProvider.GuardTargets(guide)!.ShouldBe(McpResourceProvider.GuardTargets("autheris://api/docs/endpoints")!);
        McpResourceProvider.IsStaticDocumentation(guide).ShouldBeTrue();

        var closed = new GuideProvider(enabled: false);
        await Should.ThrowAsync<McpProtocolException>(async () =>
            await GatewayMcpServer.ReadGuardedNativeResourceAsync(ResourceServices(Guardrail(PolicyDenying())), guide, closed, CancellationToken.None));
        closed.Reads.ShouldBe(0);

        var open = new GuideProvider(enabled: true);
        var result = await GatewayMcpServer.ReadGuardedNativeResourceAsync(ResourceServices(Guardrail(PolicyDenying())), guide, open, CancellationToken.None);
        ((ModelContextProtocol.Protocol.TextResourceContents)result.Contents[0]).Text.ShouldContain("guide");
        open.Reads.ShouldBe(1);
    }

    [Fact]
    public async Task SdkResourceRead_Allowed_ReturnsTheScrubbedProviderContent()
    {
        var provider = Substitute.For<IMcpResourceProvider>();
        provider.IsResourceEnabled(Arg.Any<string>()).Returns(true);
        provider.ReadAsync("autheris://catalog/summary", Arg.Any<McpSessionContext>(), Arg.Any<CancellationToken>())
            .Returns(new McpResourceContent("autheris://catalog/summary", "text/markdown", "owner: jane.doe@example.com"));
        var services = ResourceServices(Guardrail(PolicyDenying()));

        var result = await GatewayMcpServer.ReadGuardedNativeResourceAsync(services, "autheris://catalog/summary", provider, CancellationToken.None);

        var text = ((ModelContextProtocol.Protocol.TextResourceContents)result.Contents[0]).Text;
        text.ShouldNotContain("jane.doe@example.com");
        text.ShouldContain("example.com");
    }

    [Fact]
    public async Task SdkResourceRead_OfAClosedResource_IsNotFound_WithoutTheGuardrail()
    {
        var provider = Substitute.For<IMcpResourceProvider>();
        provider.IsResourceEnabled(Arg.Any<string>()).Returns(false);
        var guardrail = Substitute.For<IAiDataGuardrailService>();
        var services = ResourceServices(guardrail);

        await Should.ThrowAsync<McpProtocolException>(async () =>
            await GatewayMcpServer.ReadGuardedNativeResourceAsync(services, "autheris://catalog/summary", provider, CancellationToken.None));

        guardrail.ReceivedCalls().ShouldBeEmpty();
    }

    // ---- 3. App-only identities carry no group SIDs on any path ----------------------------------------------------------------

    [Fact]
    public void ResolveCaller_AppOnlyToken_DropsTheGroupClaims()
    {
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("client_id", "shared-app"), new Claim("appid", "shared-app"), new Claim("idtyp", "app"), new Claim("oid", "app-oid"), Autheris.Domain.Common.IdentityClaimIssuers.CreateGroupSidClaim("S-1-5-21-1-2-3-4001"), new Claim("tenant_id", "tenant-a")],
                "Bearer"))
        };
        http.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId("tenant-a");

        var caller = McpEndpoints.ResolveCaller(http, allowOpenMcp: false);

        caller.UserSid.ShouldBeNull();
        caller.GroupSids.ShouldBeEmpty();
    }

    [Fact]
    public void ResolveCaller_UserToken_KeepsTheGroupClaims()
    {
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-CAROL"), new Claim("client_id", "shared-spa"), Autheris.Domain.Common.IdentityClaimIssuers.CreateGroupSidClaim("S-1-5-21-1-2-3-4001"), new Claim("tenant_id", "tenant-a"), Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker(), Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete)],
                "Bearer"))
        };
        http.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId("tenant-a");

        var caller = McpEndpoints.ResolveCaller(http, allowOpenMcp: false);

        caller.UserSid.ShouldBe("S-1-5-21-CAROL");
        caller.GroupSids.ShouldContain("S-1-5-21-1-2-3-4001");
    }

    [Fact]
    public void QueryExecutorPrincipal_AppOnlySession_IsMarkedAndHasNoGroups()
    {
        var principal = GatewayMcpQueryExecutor.BuildPrincipal(AppOnlySession(["S-1-5-21-1-2-3-4001"]));

        principal.FindAll(ClaimTypes.GroupSid).ShouldBeEmpty();
        principal.FindFirst(McpProtocolHandler.IdentityKindClaimType)?.Value.ShouldBe(McpProtocolHandler.ApplicationIdentityKind);
        principal.FindFirst("sub")?.Value.ShouldBe("app-client");
        principal.Identity!.AuthenticationType.ShouldBe("McpAuth");
    }

    [Fact]
    public void QueryExecutorPrincipal_UserSession_KeepsGroupsAndSeparatesTheClient()
    {
        var principal = GatewayMcpQueryExecutor.BuildPrincipal(UserSession(["S-1-5-21-1-2-3-4001"]) with
        {
            AdditionalClaims = new Dictionary<string, string> { ["sub"] = "token-sub", [McpProtocolHandler.IdentityKindClaimType] = "user" }
        });

        principal.FindAll(ClaimTypes.GroupSid).Select(c => c.Value).ShouldBe(["S-1-5-21-1-2-3-4001"]);
        principal.FindFirst(McpProtocolHandler.IdentityKindClaimType).ShouldBeNull();
        principal.FindAll("sub").Select(c => c.Value).ShouldBe(["S-1-USER"]);
        principal.FindFirst("client_id")?.Value.ShouldBe("agent");
    }

    [Fact]
    public async Task GuardrailAbac_AppOnlySession_IsEvaluatedWithoutGroups()
    {
        var captured = new List<Autheris.Application.Policy.Pdp.AccessRequest>();
        var policy = Autheris.Tests.Unit.TestSupport.PdpTestDoubles.From(r =>
        {
            captured.Add(r);
            return TableAccessDecision.Allowed(r.Object.Identifier, new Dictionary<string, ColumnAccessLevel>());
        });
        var guardrail = Guardrail(policy, Executor("""{"rows":[]}"""));
        var args = """{"dataset":"sales.public.orders"}""";

        await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.SampleRows, args), AppOnlySession(["S-1-5-21-1-2-3-4001"]));
        await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.SampleRows, args), UserSession(["S-1-5-21-1-2-3-4001"]));

        captured.Count.ShouldBe(2);
        captured[0].Subject.UserSid.Value.ShouldBe("app-client");
        captured[0].Subject.GroupSids.ShouldBeEmpty();
        captured[1].Subject.GroupSids.Select(g => g.Value).ShouldBe(["S-1-5-21-1-2-3-4001"]);
    }

    // ---- 4. Mutating admin tools: two-phase confirmation, audit row, fixed errors ----------------------------------------------

    private static McpSessionContext AdminSession => new(
        "s1", "sp1", "tenant-a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: AdminSid, Roles: ["ClusterAdmin"]);

    [Theory]
    [InlineData(McpAdminTools.SetDatasetCatalog, """{"dataset":"sales.public.orders","state":"quarantined"}""")]
    [InlineData(McpAdminTools.RegisterDatasource, """{"name":"crm","domain":"sales","baseUrl":"https://crm.example"}""")]
    public async Task MutatingAdminTool_WithoutConfirmation_OnlyPlans(string tool, string args)
    {
        var planning = Substitute.For<IAccessPlanningService>();
        planning.PlanAdminOperationAsync(default!, default!, default!, default!, default, default)
            .ReturnsForAnyArgs(new AdminPlanAccessResult("plan_1", "t", [], [], DateTimeOffset.UtcNow.AddMinutes(10)));

        var catalog = NewCatalogService();

        var result = await McpAdminTools.ExecuteAdminToolAsync(tool, args, AdminSession, planning, catalog);

        result.IsSuccess.ShouldBeTrue();
        result.ContentJson.ShouldContain("CONFIRMATION_REQUIRED");
        catalog.ReceivedCalls().ShouldBeEmpty();
        await planning.DidNotReceiveWithAnyArgs().RegisterDatasourceAsync(default!, default!, default, default);
        await planning.Received(1).PlanAdminOperationAsync(tool, Arg.Any<string>(), Arg.Any<string>(), AdminSid, "tenant-a", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task MutatingAdminTool_OnlyOneConfirmationProperty_IsRejected()
    {
        var planning = Substitute.For<IAccessPlanningService>();

        var catalog = NewCatalogService();

        var result = await McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog,
            """{"dataset":"sales.public.orders","state":"quarantined","planId":"plan_1"}""", AdminSession, planning, catalog);

        result.IsSuccess.ShouldBeFalse();
        catalog.ReceivedCalls().ShouldBeEmpty();
        await planning.DidNotReceiveWithAnyArgs().PlanAdminOperationAsync(default!, default!, default!, default!, default, default);
    }

    [Fact]
    public async Task MutatingAdminTool_UnexpectedFailure_ReturnsAFixedMessage()
    {
        var planning = Substitute.For<IAccessPlanningService>();
        var catalog = NewCatalogService();
        catalog.ApplyAsync(default, default!, default!, default!, default, default)
            .ReturnsForAnyArgs<Task<Autheris.Application.Governance.Interfaces.DatasetCatalogResult>>(_ => throw new InvalidOperationException("Server=db-prod-01;Password=hunter2"));

        var result = await McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog,
            """{"dataset":"sales.public.orders","state":"quarantined","planId":"plan_1","confirmationToken":"tok"}""", AdminSession, planning, catalog);

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage.ShouldBe("Admin tool 'admin_set_dataset_catalog' failed.");
    }

    [Fact]
    public async Task MutatingAdminTool_InvalidArguments_ReturnAFixedMessage()
    {
        var result = await McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog,
            """{"dataset":"sales.public.orders","state":{"x":"secret-value"}}""", AdminSession, Substitute.For<IAccessPlanningService>(),
            NewCatalogService());

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage!.ShouldNotContain("secret-value");
        result.ErrorMessage.ShouldBe("Invalid arguments for admin tool 'admin_set_dataset_catalog'.");
    }

    [Fact]
    public async Task MutatingAdminTool_EndToEnd_RunsOnlyWithTheTotpConfirmedTokenForTheSameArguments()
    {
        ITotpSecretStore secrets = new InMemoryTotpSecretStore();
        ITotpVerificationService totp = new TotpVerificationService();
        var service = new AccessPlanningService(global::Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(new InMemoryAuditLogRepository()), new InMemoryTableMetadataRepository(), new InMemoryConsentRepository(), totp, secrets);
        var applyCount = 0;
        var catalog = NewCatalogService();
        catalog.ApplyAsync(default, default!, default!, default!, default, default)
            .ReturnsForAnyArgs(_ =>
            {
                applyCount++;
                return Task.FromResult(new Autheris.Application.Governance.Interfaces.DatasetCatalogResult(
                    Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.Applied, Orders, new DatasetCatalogSettings([])));
            });
        const string args = """{"dataset":"sales.public.orders","state":"quarantined","stateReason":"drift"}""";

        // Phase 1: plan only.
        var planned = await McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog, args, AdminSession, service, catalog);
        planned.IsSuccess.ShouldBeTrue();
        using var plannedDoc = JsonDocument.Parse(planned.ContentJson);
        var planId = plannedDoc.RootElement.GetProperty("planId").GetString()!;
        applyCount.ShouldBe(0);

        // Confirmation with TOTP (the REST confirm endpoint calls the same method).
        var enrollment = totp.GenerateEnrollment(AdminSid, "admin@autheris.local");
        await secrets.SetSecretAsync(AdminSid, enrollment.SecretBase32);
        var token = (await service.ConfirmPlanAsync(planId, totp.GenerateTotpCode(enrollment.SecretBase32), AdminSid)).ConfirmationToken;

        // The token never applies other arguments (and a rejected attempt does not burn it).
        var tampered = await McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog,
            JsonSerializer.Serialize(new { dataset = "sales.public.orders", state = "active", stateReason = "drift", planId, confirmationToken = token }), AdminSession, service, catalog);
        tampered.IsSuccess.ShouldBeFalse();
        applyCount.ShouldBe(0);

        // Nor another operation.
        await Should.ThrowAsync<SecurityException>(() => service.ApplyAccessAsync(new AdminApplyAccessRequest(planId, token), AdminSid, "tenant-a"));

        // Phase 2: the same arguments with the confirmed token run once.
        var confirmed = JsonSerializer.Serialize(new { dataset = "sales.public.orders", state = "quarantined", stateReason = "drift", planId, confirmationToken = token });
        var applied = await McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog, confirmed, AdminSession, service, catalog);
        applied.IsSuccess.ShouldBeTrue(applied.ErrorMessage);
        applyCount.ShouldBe(1);

        var replay = await McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog, confirmed, AdminSession, service, catalog);
        replay.IsSuccess.ShouldBeFalse();
        applyCount.ShouldBe(1);
    }

    [Fact]
    public async Task AdminToolCall_WritesAnAllowAuditRow()
    {
        var audit = new InMemoryAuditLogRepository();
        var planning = Substitute.For<IAccessPlanningService>();
        planning.PlanAdminOperationAsync(default!, default!, default!, default!, default, default)
            .ReturnsForAnyArgs(new AdminPlanAccessResult("plan_1", "t", [], [], DateTimeOffset.UtcNow.AddMinutes(10)));

        var result = await Guardrail(audit: audit, planning: planning, catalog: NewCatalogService()).ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpAdminTools.SetDatasetCatalog, """{"dataset":"sales.public.orders","state":"quarantined"}"""), AdminSession);

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        audit.Entries.Count(e => e.EventType == "MCP_TOOL_EXECUTION" && e.Decision == "ALLOW" && e.TargetTable == McpAdminTools.SetDatasetCatalog).ShouldBe(1);
    }

    [Theory]
    [InlineData(McpAdminTools.PlanAccess)]
    [InlineData(McpAdminTools.ApplyAccess)]
    [InlineData(McpAdminTools.RegisterDatasource)]
    [InlineData(McpAdminTools.SetDatasetCatalog)]
    [InlineData(McpAdminTools.ResolvePrincipal)]
    public async Task AdminTool_WithoutPlanningService_ReturnsToolNotAvailable_WithoutFallingThrough(string toolName)
    {
        McpAdminTools.Definitions().Select(d => d.Name).ShouldBe(
            [
                McpAdminTools.PlanAccess,
                McpAdminTools.ApplyAccess,
                McpAdminTools.RegisterDatasource,
                McpAdminTools.SetDatasetCatalog,
                McpAdminTools.ResolvePrincipal
            ],
            ignoreOrder: true);

        var audit = new InMemoryAuditLogRepository();
        var executor = Substitute.For<IMcpQueryExecutor>();
        var decisionPoint = Substitute.For<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>();
        var guardrail = Guardrail(policy: decisionPoint, executor: executor, audit: audit, planning: null);

        var result = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(toolName, "{}"), AdminSession);

        result.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(result).ShouldBe(McpErrorCodes.ToolNotAvailable);
        executor.ReceivedCalls().ShouldBeEmpty();
        decisionPoint.ReceivedCalls().ShouldBeEmpty();
        audit.Entries.Count(e => e.EventType == "MCP_TOOL_EXECUTION" && e.Decision == "DENY" && e.TargetTable == toolName).ShouldBe(1);
    }

    // ---- 5. Structured tool errors and the catalog search limit ----------------------------------------------------------------

    [Theory]
    [InlineData("""{"isError":true,"error":{"code":"FORBIDDEN","message":"x"}}""", "FORBIDDEN")]
    public void TryGetExecutorError_RecognisesTheExecutorShape(string json, string code)
    {
        AiDataGuardrailService.TryGetExecutorError(json, out var errorCode).ShouldBeTrue();
        errorCode.ShouldBe(code);
    }

    [Theory]
    [InlineData("""{"error":"x","rows":[]}""")]
    [InlineData("""{"dataset":"a.b.c","allowed":false,"message":"Access denied or dataset not found."}""")]
    [InlineData("""{"error":null,"message":"m"}""")]
    public void TryGetExecutorError_IgnoresDataResults(string json)
    {
        AiDataGuardrailService.TryGetExecutorError(json, out _).ShouldBeFalse();
    }

    [Fact]
    public async Task InvalidParams_AreAuditedAsDeny_AndReturnedAsToolErrors()
    {
        var audit = new InMemoryAuditLogRepository();
        var executor = new global::Autheris.Tests.Common.Fakes.StubMcpQueryExecutor("""{"tenantId":"tenant-a","tool":"query_dataset","isError":true,"error":{"code":"INVALID_PARAMS","message":"Missing or invalid required argument 'dataset'."}}""");

        var result = await Guardrail(audit: audit, executor: executor).ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.DescribeDataset, """{"format":"compact"}"""), UserSession());

        result.IsSuccess.ShouldBeFalse();
        audit.Entries.Count(e => e.Decision == "DENY").ShouldBe(1);
    }

    [Theory]
    [InlineData(100000, 20)]
    [InlineData(0, 1)]
    [InlineData(-5, 1)]
    [InlineData(7, 7)]
    public async Task SearchCatalog_Limit_IsClamped(int requested, int expected)
    {
        var (handler, discovery) = Handler();

        await handler.ExecuteToolAsync(Tool(McpDatasetTools.SearchCatalog), JsonSerializer.Serialize(new { query = "orders", limit = requested }), UserSession());

        await discovery.Received(1).SearchCatalogDetailedAsync(Arg.Is<CatalogSearchQuery>(q => q.Limit == expected), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>());
    }

    [Theory]
    [InlineData(McpDatasetTools.SearchCatalog, "query")]
    public async Task CatalogSearch_TooLongQuery_IsAnInvalidParamsToolError_WithoutEcho(string tool, string argument)
    {
        var (handler, discovery) = Handler();
        discovery.SearchCatalogDetailedAsync(Arg.Any<CatalogSearchQuery>(), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns<Task<IReadOnlyList<CatalogSearchHit>>>(_ => throw new Autheris.Domain.Exceptions.GatewayInvalidQueryException("query too long", "CATALOG_SEARCH_QUERY_TOO_LONG"));
        var marker = "needle-" + new string('q', 64);

        var json = await handler.ExecuteToolAsync(Tool(tool), JsonSerializer.Serialize(new Dictionary<string, string> { [argument] = marker }), UserSession());

        AiDataGuardrailService.TryGetExecutorError(json, out var code).ShouldBeTrue();
        code.ShouldBe("INVALID_PARAMS");
        json.ShouldNotContain("needle-");
    }

    private sealed class GuideProvider(bool enabled) : IMcpResourceProvider
    {
        public int Reads { get; private set; }

        public bool IsNativeResource(string uri) => true;

        public bool IsResourceEnabled(string uri) => enabled;

        public Task<McpResourceContent> ReadAsync(string uri, McpSessionContext session, CancellationToken ct = default)
        {
            Reads++;
            return Task.FromResult(new McpResourceContent(uri, "text/markdown", "# guide"));
        }
    }
}
