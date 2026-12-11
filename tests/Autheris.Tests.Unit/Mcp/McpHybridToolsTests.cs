namespace Autheris.Tests.Unit.Mcp;

using System;
using Autheris.Tests.Common.Fakes;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Mcp;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class McpHybridToolsTests
{
    private readonly IGovernedSqlExecutionService _sqlExecutionService = Substitute.For<IGovernedSqlExecutionService>();
    private readonly IGovernedDataQueryService _dataQueryService = Substitute.For<IGovernedDataQueryService>();
    private readonly ICatalogDiscoveryService _catalogDiscoveryService = Substitute.For<ICatalogDiscoveryService>();
    private readonly IApiDispatcherService _apiDispatcherService = Substitute.For<IApiDispatcherService>();
    private readonly ILineageGraphStore _lineageGraphStore = Substitute.For<ILineageGraphStore>();
    private readonly ITableMetadataRepository _metadataRepo = new InMemoryTableMetadataRepository();

    private McpSessionContext CreateSessionContext(string userSid = "user-1", string tenant = "tenant-a") =>
        new(
            SessionId: "session-123",
            ServicePrincipalId: userSid,
            TenantId: tenant,
            CreatedAt: DateTimeOffset.UtcNow,
            LastActiveAt: DateTimeOffset.UtcNow,
            UserSid: userSid,
            Roles: ["DataAnalyst"],
            GroupSids: ["S-1-5-21-1-2-3-5001"],
            ClientIp: "10.0.0.1",
            IsReadOnly: false,
            AdditionalClaims: new Dictionary<string, string>());

    [Fact]
    public async Task ToolExecution_QuerySql_ExecutesUnderCallerContextWithMasking()
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService,
            _dataQueryService,
            _catalogDiscoveryService,
            _apiDispatcherService,
            _lineageGraphStore,
            _metadataRepo);

        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.QuerySql);
        var session = CreateSessionContext("user:alice", "tenant-1");
        var query = "SELECT id, email FROM sales.public.customers";

        _sqlExecutionService.ExecuteQueryBufferedAsync(
            Arg.Is<GovernedSqlQueryRequest>(r => r.Sql == query),
            Arg.Is<ClaimsPrincipal>(p => p.Claims.Any(c => c.Value == "user:alice")),
            Arg.Is<TenantId>(t => t.Value == "tenant-1"),
            Arg.Any<CancellationToken>())
            .Returns(new GovernedSqlResult(
                OriginalSql: query,
                Columns: ["id", "email"],
                Rows: [new Dictionary<string, object?> { ["id"] = 1, ["email"] = "a***@example.com" }],
                RowCount: 1,
                ElapsedMilliseconds: 15));

        var resultJson = await handler.ExecuteToolAsync(tool, JsonSerializer.Serialize(new { sql = query }), session);

        resultJson.ShouldNotBeNullOrWhiteSpace();
        resultJson.ShouldContain("a***@example.com");
        resultJson.ShouldContain("\"rowCount\":1");
    }

    private async Task<ClaimsPrincipal> CaptureQuerySqlPrincipalAsync(McpSessionContext session)
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService, _dataQueryService, _catalogDiscoveryService, _apiDispatcherService, _lineageGraphStore, _metadataRepo);
        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.QuerySql);
        ClaimsPrincipal? captured = null;
        _sqlExecutionService.ExecuteQueryBufferedAsync(
            Arg.Any<GovernedSqlQueryRequest>(),
            Arg.Do<ClaimsPrincipal>(p => captured = p),
            Arg.Any<TenantId>(),
            Arg.Any<CancellationToken>())
            .Returns(new GovernedSqlResult("q", [], [], 0, 1));

        await handler.ExecuteToolAsync(tool, JsonSerializer.Serialize(new { sql = "SELECT 1" }), session);

        captured.ShouldNotBeNull();
        return captured!;
    }

    [Fact]
    public async Task SR_M_08_QuerySql_PrincipalIsTheUser_NotTheOAuthClient()
    {
        var session = new McpSessionContext(
            "s1", "client-app-id", "tenant-1", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
            UserSid: "S-1-5-21-ALICE",
            Roles: ["DataAnalyst"],
            GroupSids: ["S-1-5-21-1-2-3-5001"],
            AdditionalClaims: new Dictionary<string, string> { ["department"] = "sales" });

        var principal = await CaptureQuerySqlPrincipalAsync(session);

        principal.GetUserSid()!.Value.Value.ShouldBe("S-1-5-21-ALICE");
        principal.GetGroupSids().Select(g => g.Value).ShouldContain("S-1-5-21-1-2-3-5001");
        principal.IsInRole("DataAnalyst").ShouldBeTrue();
        principal.FindFirst("department")?.Value.ShouldBe("sales");
        principal.HasClaim(McpProtocolHandler.IdentityKindClaimType, McpProtocolHandler.ApplicationIdentityKind).ShouldBeFalse();
    }

    [Fact]
    public async Task SR_M_08_QuerySql_ReadOnlyMarkerIsPropagated()
    {
        var session = CreateSessionContext() with { IsReadOnly = true };

        var principal = await CaptureQuerySqlPrincipalAsync(session);

        principal.IsReadOnly().ShouldBeTrue();
    }

    [Fact]
    public async Task SR_M_08_QuerySql_AppOnlySession_IsMarkedAsApplication_WithoutGroups()
    {
        var session = new McpSessionContext(
            "s1", "client-app-id", "tenant-1", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
            UserSid: null,
            Roles: ["Reader"],
            GroupSids: ["S-1-5-21-1-2-3-5001"]);

        var principal = await CaptureQuerySqlPrincipalAsync(session);

        principal.GetUserSid()!.Value.Value.ShouldBe("client-app-id");
        principal.HasClaim(McpProtocolHandler.IdentityKindClaimType, McpProtocolHandler.ApplicationIdentityKind).ShouldBeTrue();
        principal.GetGroupSids().ShouldBeEmpty();
    }

    [Fact]
    public async Task SR_M_08_RawRoleAndGroupClaims_InAdditionalClaims_DoNotReachThePrincipal()
    {
        var session = new McpSessionContext(
            "s1", "client-app-id", "tenant-1", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
            UserSid: null,
            Roles: ["Reader"],
            GroupSids: [],
            AdditionalClaims: new Dictionary<string, string>
            {
                ["groups"] = "group-admins",
                ["groupsid"] = "S-1-5-21-ADMINS",
                ["Roles"] = "ClusterAdmin",
                ["role"] = "GovernanceAdmin",
                ["wids"] = "62e90394-69f5-4237-9190-012177145e10",
                ["department"] = "sales"
            });

        var principal = await CaptureQuerySqlPrincipalAsync(session);

        principal.GetGroupSids().ShouldBeEmpty();
        principal.GetUserRoles().ShouldHaveSingleItem().ShouldBe("Reader");
        principal.FindFirst("wids").ShouldBeNull();
        principal.FindFirst("department")?.Value.ShouldBe("sales");
    }

    [Theory]
    [InlineData("groups", false)]
    [InlineData("GROUPS", false)]
    [InlineData("groupsid", false)]
    [InlineData("roles", false)]
    [InlineData("role", false)]
    [InlineData("wids", false)]
    [InlineData("http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", false)]
    [InlineData(ClaimTypes.Role, false)]
    [InlineData(ClaimTypes.GroupSid, false)]
    [InlineData(McpProtocolHandler.IdentityKindClaimType, false)]
    [InlineData("department", true)]
    [InlineData("oid", true)]
    public void SR_M_08_AdditionalClaimTypeFilter(string claimType, bool allowed)
    {
        McpProtocolHandler.IsAllowedAdditionalClaimType(claimType).ShouldBe(allowed);
    }

    [Fact]
    public async Task ToolExecution_QueryDataset_DelegatesToGovernedDataQueryService()
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService,
            _dataQueryService,
            _catalogDiscoveryService,
            _apiDispatcherService,
            _lineageGraphStore,
            _metadataRepo);

        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.QueryDataset);
        var session = CreateSessionContext("user:bob", "tenant-1");

        var envelope = new DatasetQueryEnvelope(
            Dataset: "sales.public.orders",
            Count: 1,
            Offset: 0,
            Limit: 10,
            HasMore: false,
            Columns: [new DatasetColumnInfo("id", "int", false), new DatasetColumnInfo("amount", "decimal", false)],
            Data: [new Dictionary<string, object?> { ["id"] = 100, ["amount"] = 99.5m }]);

        _dataQueryService.ExecuteQueryAsync(
            Arg.Is<DatasetQueryRequest>(r => r.Table.ToString() == "sales.public.orders" && r.Limit == 10),
            Arg.Any<RequestContext>(),
            Arg.Any<CancellationToken>())
            .Returns(envelope);

        var args = JsonSerializer.Serialize(new
        {
            dataset = "sales.public.orders",
            select = new[] { "id", "amount" },
            limit = 10
        });

        var resultJson = await handler.ExecuteToolAsync(tool, args, session);

        resultJson.ShouldContain("sales.public.orders");
        resultJson.ShouldContain("99.5");
        await _dataQueryService.Received(1).ExecuteQueryAsync(
            Arg.Is<DatasetQueryRequest>(r => r.Table.Domain == "sales" && r.Table.TableName == "orders"),
            Arg.Any<RequestContext>(),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ToolExecution_SearchCatalog_DelegatesToCatalogDiscoveryService()
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService,
            _dataQueryService,
            _catalogDiscoveryService,
            _apiDispatcherService,
            _lineageGraphStore,
            _metadataRepo);

        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.SearchCatalog);
        var session = CreateSessionContext("user:carol", "tenant-1");

        var ordersTableId = new TableIdentifier("sales", "public", "orders");
        var customersTableId = new TableIdentifier("sales", "public", "customers");
        var hit = new CatalogSearchHit(
            TableIdentifier: ordersTableId,
            DisplayName: "sales.orders",
            Description: "Orders table",
            Domain: "sales",
            Sensitivity: "Internal",
            CombinedScore: 0.95,
            Bm25Score: 0.95,
            VectorScore: 0.95,
            MatchedTerms: ["orders"],
            RelevantColumns: ["id", "customer_id"],
            RelatedJoinPaths: [
                new TableRelationship(
                    FromTable: ordersTableId,
                    FromColumn: "customer_id",
                    ToTable: customersTableId,
                    ToColumn: "id",
                    Type: TableRelationshipType.ForeignKey)
            ],
            SuggestedGraphQlField: "sales_orders");

        _catalogDiscoveryService.SearchCatalogDetailedAsync(
            Arg.Is<CatalogSearchQuery>(q => q.QueryText == "orders" && q.DomainFilter == "sales"),
            Arg.Any<RequestContext>(),
            Arg.Any<CancellationToken>())
            .Returns([hit]);

        var args = JsonSerializer.Serialize(new { query = "orders", domain = "sales", limit = 5, mode = "hybrid", includeJoins = true });
        var resultJson = await handler.ExecuteToolAsync(tool, args, session);

        resultJson.ShouldContain("\"table\":\"sales.public.orders\"");
        resultJson.ShouldContain("relevance_score");
        resultJson.ShouldContain("0.95");
        resultJson.ShouldContain("join_relations");
        resultJson.ShouldContain("\"target_table\":\"sales.public.customers\"");
        resultJson.ShouldContain("orders.customer_id = customers.id");

        await _catalogDiscoveryService.Received(1).SearchCatalogDetailedAsync(
            Arg.Is<CatalogSearchQuery>(q => q.QueryText == "orders" && q.DomainFilter == "sales"),
            Arg.Any<RequestContext>(),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ToolExecution_ListDatasources_ListsDataSources()
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService,
            _dataQueryService,
            _catalogDiscoveryService,
            _apiDispatcherService,
            _lineageGraphStore,
            _metadataRepo);

        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.ListDatasources);
        // Data sources are administrator-only (endpoint URLs, authentication state).
        var session = CreateSessionContext("user:eve", "tenant-1") with { Roles = ["ClusterAdmin"] };

        _catalogDiscoveryService.ListDatasourcesAsync(Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns([new CatalogDatasourceSummary("ds-1", "Warehouse", "sales", "PostgreSql", null, true, "active", DateTimeOffset.UtcNow)]);

        var args = JsonSerializer.Serialize(new { status = "active" });
        var resultJson = await handler.ExecuteToolAsync(tool, args, session);

        resultJson.ShouldContain("Warehouse");
        resultJson.ShouldContain("PostgreSql");
        resultJson.ShouldNotContain("secret");
    }

    [Fact]
    public async Task ToolExecution_ListDatasources_NonAdmin_IsForbidden_AndNeverCallsTheService()
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService,
            _dataQueryService,
            _catalogDiscoveryService,
            _apiDispatcherService,
            _lineageGraphStore,
            _metadataRepo);

        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.ListDatasources);

        var resultJson = await handler.ExecuteToolAsync(tool, "{}", CreateSessionContext("user:eve", "tenant-1"));

        resultJson.ShouldContain("Forbidden");
        await _catalogDiscoveryService.DidNotReceive().ListDatasourcesAsync(Arg.Any<RequestContext>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ToolExecution_GetDataLineage_ReturnsLineageInformation()
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService,
            _dataQueryService,
            _catalogDiscoveryService,
            _apiDispatcherService,
            _lineageGraphStore,
            _metadataRepo);

        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.GetDataLineage);
        var session = CreateSessionContext("user:frank", "tenant-1");

        _lineageGraphStore.GetNode("sales.public.orders", Arg.Any<string?>())
            .Returns(new LineageNode("sales.public.orders", "Orders Dataset", LineageNodeType.Table, ["analytics.sales_mrr"], "OrderTeam", "team@orders.com"));
        StubVisibleDataset(new TableIdentifier("sales", "public", "orders"));
        StubVisibleDataset(new TableIdentifier("default", "analytics", "sales_mrr"));

        var args = JsonSerializer.Serialize(new { dataset = "sales.public.orders" });
        var resultJson = await handler.ExecuteToolAsync(tool, args, session);

        resultJson.ShouldContain("sales.public.orders");
        resultJson.ShouldContain("analytics.sales_mrr");
    }

    private void StubVisibleDataset(TableIdentifier table) =>
        _catalogDiscoveryService.GetDatasetDetailAsync(table, Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns(new CatalogDatasetDetail(
                DatasetId: table.ToString(),
                Domain: table.Domain,
                Schema: table.Schema,
                Table: table.TableName,
                Columns: [],
                PrimaryKeys: [],
                Sensitivity: "Internal",
                IsActive: true));

    [Theory]
    [InlineData(null)]
    [InlineData("tenant-1")]
    public async Task ToolExecution_GetDataLineage_DatasetHiddenFromTheCaller_IsNotFound(string? nodeTenant)
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService, _dataQueryService, _catalogDiscoveryService, _apiDispatcherService, _lineageGraphStore, _metadataRepo);
        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.GetDataLineage);

        // Tenant-less or same-tenant node, but the catalog does not show the dataset to the caller (GetDatasetDetailAsync is null).
        _lineageGraphStore.GetNode("hr.public.salaries", Arg.Any<string?>())
            .Returns(new LineageNode("hr.public.salaries", "PayrollNodeName", LineageNodeType.Table, ["hr.public.bonus"], "HR", TenantId: nodeTenant));

        var resultJson = await handler.ExecuteToolAsync(tool, JsonSerializer.Serialize(new { dataset = "hr.public.salaries" }), CreateSessionContext("user:frank", "tenant-1"));

        resultJson.ShouldContain("\"hasLineage\":false");
        resultJson.ShouldContain("No lineage graph found");
        resultJson.ShouldNotContain("PayrollNodeName");
        resultJson.ShouldNotContain("hr.public.bonus");
    }

    [Fact]
    public async Task ToolExecution_GetDataLineage_DropsDownstreamNodesTheCallerCannotSee()
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService, _dataQueryService, _catalogDiscoveryService, _apiDispatcherService, _lineageGraphStore, _metadataRepo);
        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.GetDataLineage);

        _lineageGraphStore.GetNode("sales.public.orders", Arg.Any<string?>())
            .Returns(new LineageNode("sales.public.orders", "Orders", LineageNodeType.Table, ["sales.public.revenue", "hr.public.commissions", "dashboard-42"]));
        StubVisibleDataset(new TableIdentifier("sales", "public", "orders"));
        StubVisibleDataset(new TableIdentifier("sales", "public", "revenue"));

        var resultJson = await handler.ExecuteToolAsync(tool, JsonSerializer.Serialize(new { dataset = "sales.public.orders" }), CreateSessionContext("user:frank", "tenant-1"));

        resultJson.ShouldContain("\"hasLineage\":true");
        resultJson.ShouldContain("sales.public.revenue");
        resultJson.ShouldNotContain("hr.public.commissions");
        resultJson.ShouldNotContain("dashboard-42");
    }

    [Fact]
    public async Task ToolExecution_GetDataLineage_ReturnsUpstreamAndHonoursDepth()
    {
        var graph = new Autheris.Infrastructure.Lineage.LineageGraphStore();
        graph.UpdateGraph([
            new LineageNode("sales.raw.orders", "raw", LineageNodeType.Table, ["sales.stg.orders"], TenantId: "tenant-1"),
            new LineageNode("sales.stg.orders", "stg", LineageNodeType.Table, ["sales.mart.revenue"], TenantId: "tenant-1"),
            new LineageNode("sales.mart.revenue", "Revenue", LineageNodeType.Table, [], TenantId: "tenant-1")]);
        StubVisibleDataset(new TableIdentifier("sales", "raw", "orders"));
        StubVisibleDataset(new TableIdentifier("sales", "stg", "orders"));
        StubVisibleDataset(new TableIdentifier("sales", "mart", "revenue"));
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService, _dataQueryService, _catalogDiscoveryService, _apiDispatcherService, graph, _metadataRepo);
        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.GetDataLineage);
        var session = CreateSessionContext("user:frank", "tenant-1");

        using var direct = JsonDocument.Parse(await handler.ExecuteToolAsync(tool, JsonSerializer.Serialize(new { dataset = "sales.mart.revenue" }), session));
        using var deep = JsonDocument.Parse(await handler.ExecuteToolAsync(tool, JsonSerializer.Serialize(new { dataset = "sales.mart.revenue", depth = 3 }), session));

        direct.RootElement.GetProperty("upstreamNodes").EnumerateArray().Select(e => e.GetString()).ShouldBe(["sales.stg.orders"]);
        direct.RootElement.GetProperty("depth").GetInt32().ShouldBe(1);
        direct.RootElement.GetProperty("truncated").GetBoolean().ShouldBeFalse();
        deep.RootElement.GetProperty("upstreamNodes").EnumerateArray().Select(e => e.GetString()).ShouldBe(["sales.stg.orders", "sales.raw.orders"]);
        deep.RootElement.GetProperty("downstreamNodes").GetArrayLength().ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ToolExecution_GetDataLineage_HiddenUpstreamIsNotNamed()
    {
        var graph = new Autheris.Infrastructure.Lineage.LineageGraphStore();
        graph.UpdateGraph([
            new LineageNode("hr.raw.salaries", "SalaryFeed", LineageNodeType.Table, ["sales.mart.revenue"], TenantId: "tenant-1"),
            new LineageNode("sales.raw.orders", "raw", LineageNodeType.Table, ["sales.mart.revenue"], TenantId: "tenant-1"),
            new LineageNode("sales.mart.revenue", "Revenue", LineageNodeType.Table, [], TenantId: "tenant-1")]);
        StubVisibleDataset(new TableIdentifier("sales", "raw", "orders"));
        StubVisibleDataset(new TableIdentifier("sales", "mart", "revenue"));
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService, _dataQueryService, _catalogDiscoveryService, _apiDispatcherService, graph, _metadataRepo);
        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.GetDataLineage);

        var resultJson = await handler.ExecuteToolAsync(tool, JsonSerializer.Serialize(new { dataset = "sales.mart.revenue", depth = 5 }), CreateSessionContext("user:frank", "tenant-1"));

        resultJson.ShouldContain("sales.raw.orders");
        resultJson.ShouldNotContain("hr.raw.salaries");
        resultJson.ShouldNotContain("SalaryFeed");
        resultJson.ShouldContain("\"truncated\":false");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ToolExecution_GetDataLineage_OtherTenantNeverSeesTheLineage()
    {
        var graph = new Autheris.Infrastructure.Lineage.LineageGraphStore();
        graph.UpdateGraph([
            new LineageNode("sales.raw.orders", "raw", LineageNodeType.Table, ["sales.mart.revenue"], TenantId: "tenant-a"),
            new LineageNode("sales.mart.revenue", "RevenueOfA", LineageNodeType.Table, [], TenantId: "tenant-a")]);
        StubVisibleDataset(new TableIdentifier("sales", "raw", "orders"));
        StubVisibleDataset(new TableIdentifier("sales", "mart", "revenue"));
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService, _dataQueryService, _catalogDiscoveryService, _apiDispatcherService, graph, _metadataRepo);
        var tool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.GetDataLineage);

        var resultJson = await handler.ExecuteToolAsync(tool, JsonSerializer.Serialize(new { dataset = "sales.mart.revenue", depth = 3 }), CreateSessionContext("user:frank", "tenant-b"));

        resultJson.ShouldContain("\"hasLineage\":false");
        resultJson.ShouldNotContain("RevenueOfA");
        resultJson.ShouldNotContain("sales.raw.orders");
    }

    [Fact]
    public async Task ToolExecution_DescribeApiAndInvokeApi_InspectsAndDispatches()
    {
        var handler = new McpToolExecutionHandler(
            _sqlExecutionService,
            _dataQueryService,
            _catalogDiscoveryService,
            _apiDispatcherService,
            _lineageGraphStore,
            _metadataRepo);

        var descTool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.DescribeApi);
        var invokeTool = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.InvokeApi);
        var session = CreateSessionContext("user:grace", "tenant-1");

        _apiDispatcherService.DescribeApiAsync("/api/v1/data/{domain}/{table}", "GET", Arg.Any<CancellationToken>())
            .Returns("{\"endpoint\": \"/api/v1/data/{domain}/{table}\", \"method\": \"GET\"}");

        _apiDispatcherService.InvokeApiAsync("/api/v1/catalog/datasets", "GET", Arg.Any<IReadOnlyDictionary<string, object?>>(), Arg.Any<object?>(), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns("{\"datasets\": [\"sales.public.orders\"]}");

        var descArgs = JsonSerializer.Serialize(new { endpoint = "/api/v1/data/{domain}/{table}", method = "GET" });
        var descResult = await handler.ExecuteToolAsync(descTool, descArgs, session);
        descResult.ShouldContain("/api/v1/data/{domain}/{table}");

        var invokeArgs = JsonSerializer.Serialize(new { endpoint = "/api/v1/catalog/datasets", method = "GET" });
        var invokeResult = await handler.ExecuteToolAsync(invokeTool, invokeArgs, session);
        invokeResult.ShouldContain("sales.public.orders");
    }

    [Fact]
    public async Task McpResources_CatalogSummaryAndDatasources_ReturnsExpectedContent()
    {
        var services = new ServiceCollection();
        var options = new GatewayOptions { Mcp = new McpOptions { Enabled = true } };
        services.AddSingleton(Options.Create(options));

        _catalogDiscoveryService.ListDatasetsAsync(Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns([new CatalogDatasetSummary("sales.public.orders", "sales", "public", "orders", "Sql", "Internal", "Orders dataset", true)]);

        _catalogDiscoveryService.ListDatasourcesAsync(Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns([new CatalogDatasourceSummary("ds-1", "SalesDW", "sales", "SqlServer", null, true, "healthy", DateTimeOffset.UtcNow)]);

        _apiDispatcherService.GetOpenApiJsonAsync(Arg.Any<CancellationToken>())
            .Returns("{\"openapi\": \"3.1.0\"}");
        _apiDispatcherService.GetEndpointsDocumentationAsync(Arg.Any<CancellationToken>())
            .Returns("# API Endpoints\n- GET /api/v1/data/{domain}/{table}");
        _apiDispatcherService.GetMcpToolsDocumentationAsync(Arg.Any<CancellationToken>())
            .Returns("# MCP Tools\n- query_sql\n- query_dataset");

        services.AddSingleton(_catalogDiscoveryService);
        services.AddSingleton(_apiDispatcherService);

        var httpContext = new DefaultHttpContext();
        httpContext.User = new ClaimsPrincipal(new ClaimsIdentity([
            new Claim("sub", "user-mcp"),
            new Claim("tid", "tenant-test")
        ], "TestAuth"));
        var httpContextAccessor = Substitute.For<IHttpContextAccessor>();
        httpContextAccessor.HttpContext.Returns(httpContext);
        services.AddSingleton(httpContextAccessor);

        var provider = new McpResourceProvider(_catalogDiscoveryService, _apiDispatcherService);
        var session = new McpSessionContext("s-1", "user-mcp", "tenant-test", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "user-mcp");

        // 1. autheris://catalog/summary
        var summaryResult = await GatewayMcpServer.ReadNativeResourceAsync("autheris://catalog/summary", provider, session, CancellationToken.None);
        summaryResult.Contents.ShouldNotBeEmpty();
        var summaryText = ((TextResourceContents)summaryResult.Contents[0]).Text;
        summaryText.ShouldContain("sales.public.orders");

        // 2. autheris://catalog/datasources
        var dsResult = await GatewayMcpServer.ReadNativeResourceAsync("autheris://catalog/datasources", provider, session, CancellationToken.None);
        dsResult.Contents.ShouldNotBeEmpty();
        var dsText = ((TextResourceContents)dsResult.Contents[0]).Text;
        dsText.ShouldContain("SalesDW");

        // 3. autheris://governance/my-access
        var accessResult = await GatewayMcpServer.ReadNativeResourceAsync("autheris://governance/my-access", provider, session, CancellationToken.None);
        accessResult.Contents.ShouldNotBeEmpty();
        var accessText = ((TextResourceContents)accessResult.Contents[0]).Text;
        accessText.ShouldContain("user-mcp");

        // 4. autheris://api/openapi.json
        var openApiResult = await GatewayMcpServer.ReadNativeResourceAsync("autheris://api/openapi.json", provider, session, CancellationToken.None);
        ((TextResourceContents)openApiResult.Contents[0]).Text.ShouldContain("3.1.0");

        // 5. autheris://api/docs/endpoints
        var epDocResult = await GatewayMcpServer.ReadNativeResourceAsync("autheris://api/docs/endpoints", provider, session, CancellationToken.None);
        ((TextResourceContents)epDocResult.Contents[0]).Text.ShouldContain("/api/v1/data");

        // 6. autheris://api/docs/mcp-tools
        var toolsDocResult = await GatewayMcpServer.ReadNativeResourceAsync("autheris://api/docs/mcp-tools", provider, session, CancellationToken.None);
        ((TextResourceContents)toolsDocResult.Contents[0]).Text.ShouldContain("query_sql");
    }

    [Fact]
    public void McpPrompts_ExploreDatasetAndAuditAccess_ReturnPromptsAndMessages()
    {
        var prompts = GatewayMcpServer.GetAvailablePrompts();
        prompts.ShouldContain(p => p.Name == "explore_dataset");
        prompts.ShouldContain(p => p.Name == "audit_access_compliance");

        var explorePrompt = GatewayMcpServer.BuildPrompt("explore_dataset", new Dictionary<string, string?> { ["dataset"] = "sales.public.orders" });
        explorePrompt.ShouldNotBeNull();
        explorePrompt.Messages.ShouldNotBeEmpty();
        var exploreMsg = explorePrompt.Messages[0].Content as TextContentBlock;
        exploreMsg!.Text.ShouldContain("sales.public.orders");

        var auditPrompt = GatewayMcpServer.BuildPrompt("audit_access_compliance", new Dictionary<string, string?> { ["dataset"] = "sales.public.orders" });
        auditPrompt.ShouldNotBeNull();
        auditPrompt.Messages.ShouldNotBeEmpty();
        var auditMsg = auditPrompt.Messages[0].Content as TextContentBlock;
        auditMsg!.Text.ShouldContain("sales.public.orders");
        auditMsg.Text.ShouldNotContain("user:bob");
    }
}
