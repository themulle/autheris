#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GoldenQuerySecurityTests
{
    private readonly IMcpToolRegistry _toolRegistry = Substitute.For<IMcpToolRegistry>();
    private readonly IGoldenQueryService _goldenService;
    private readonly ITableMetadataRepository _metadataRepo =
        global::Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(Substitute.For<ITableMetadataRepository>());
    private readonly IConsentRepository _consentRepo = Substitute.For<IConsentRepository>();

    private readonly TableMetadata _customersTable;
    private readonly TableMetadata _ordersTable;

    public GoldenQuerySecurityTests()
    {
        _toolRegistry.FindTool("get_golden_queries").Returns(new McpToolDefinition(
            Name: "get_golden_queries",
            Description: "Get golden queries",
            InputJsonSchema: "{}",
            TargetGraphQLOperation: string.Empty,
            TargetTable: null));

        _customersTable = new TableMetadata
        {
            Identifier = new TableIdentifier("finance", "dbo", "customers"),
            Table = new Table { SchemaName = "dbo", TableName = "customers" },
            Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
        };

        _ordersTable = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "orders"),
            Table = new Table { SchemaName = "dbo", TableName = "orders" },
            Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
        };

        _metadataRepo.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>([_customersTable, _ordersTable]));

        _goldenService = new GoldenQueryService(Options.Create(new GatewayOptions()), NullLogger<GoldenQueryService>.Instance);
        _goldenService.RegisterGoldenQuery(new GoldenQuery(
            Id: "golden-customers",
            Domain: "finance",
            TableName: "customers",
            Title: "Get Active Customers",
            Description: "Returns active customers",
            QueryText: "query { finance { customers { id } } }"));

        _goldenService.RegisterGoldenQuery(new GoldenQuery(
            Id: "golden-orders",
            Domain: "sales",
            TableName: "orders",
            Title: "Get Recent Orders",
            Description: "Returns recent orders",
            QueryText: "query { sales { orders { id } } }"));
    }

    private AiDataGuardrailService CreateGuardrail(GatewayOptions? options = null)
    {
        return new AiDataGuardrailService(
            _toolRegistry,
            Options.Create(options ?? new GatewayOptions()),
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance, tableMetadataRepository: _metadataRepo,
            goldenQueryService: _goldenService,
            consentRepository: _consentRepo, decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll());
    }

    private static List<string> ExtractQueryIds(string contentJson)
    {
        using var doc = JsonDocument.Parse(contentJson);
        var ids = new List<string>();
        if (doc.RootElement.TryGetProperty("queries", out var qArr) && qArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var q in qArr.EnumerateArray())
            {
                if ((q.TryGetProperty("Id", out var idProp) || q.TryGetProperty("id", out idProp)) && idProp.ValueKind == JsonValueKind.String)
                {
                    ids.Add(idProp.GetString()!);
                }
            }
        }
        return ids;
    }

    [Fact]
    public async Task GetGoldenQueries_CallerWithoutConsent_ReturnsEmptyQueries()
    {
        // MCP-5: Non-admin caller without consent must not receive golden queries
        var guardrail = CreateGuardrail();
        var session = new McpSessionContext(
            SessionId: "sess-1",
            ServicePrincipalId: "sp-1",
            CreatedAt: DateTimeOffset.UtcNow,
            LastActiveAt: DateTimeOffset.UtcNow,
            UserSid: "S-1-5-21-AGENT1",
            Roles: ["AiAgent"],
            GroupSids: []);

        _consentRepo.GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(),
            Arg.Any<IEnumerable<string>?>(),
            Arg.Any<DateTimeOffset?>(),
            Arg.Any<CancellationToken>())
            .Returns(Array.Empty<Consent>());

        var request = new McpToolCallRequest(
            ToolName: "get_golden_queries",
            ArgumentsJson: """{ "domain": "finance", "tableName": "customers" }""",
            SessionId: session.SessionId);

        var result = await guardrail.ExecuteToolWithGuardrailAsync(request, session);

        result.IsSuccess.ShouldBeTrue();
        var queryIds = ExtractQueryIds(result.ContentJson);
        queryIds.ShouldBeEmpty();
    }

    [Fact]
    public async Task GetGoldenQueries_CallerWithConsentForTableA_CannotSeeTableB()
    {
        // MCP-5: Caller with consent for sales.orders must not see golden queries for finance.customers
        var guardrail = CreateGuardrail();
        var session = new McpSessionContext(
            SessionId: "sess-2",
            ServicePrincipalId: "sp-2",
            CreatedAt: DateTimeOffset.UtcNow,
            LastActiveAt: DateTimeOffset.UtcNow,
            UserSid: "S-1-5-21-AGENT2",
            Roles: ["AiAgent"],
            GroupSids: []);

        var allowSales = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = _ordersTable.Identifier,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-1-5-21-AGENT2"),
            RowFilters = [],
            ColumnRules = []
        };

        _consentRepo.GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(),
            Arg.Any<IEnumerable<string>?>(),
            Arg.Any<DateTimeOffset?>(),
            Arg.Any<CancellationToken>())
            .Returns(new[] { allowSales });

        var request = new McpToolCallRequest(
            ToolName: "get_golden_queries",
            ArgumentsJson: "{}",
            SessionId: session.SessionId);

        var result = await guardrail.ExecuteToolWithGuardrailAsync(request, session);

        result.IsSuccess.ShouldBeTrue();
        var queryIds = ExtractQueryIds(result.ContentJson);
        queryIds.ShouldContain("golden-orders");
        queryIds.ShouldNotContain("golden-customers");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GetGoldenQueries_EntryNamingAColumnTheConsentWithholds_IsLeftOut()
    {
        var table = _ordersTable with { Columns = [.. _ordersTable.Columns, new TableColumn { ColumnName = "margin", DataType = "decimal" }] };
        _metadataRepo.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>([table]));
        _goldenService.RegisterGoldenQuery(new GoldenQuery("golden-margin", "sales", "orders", "Margins", "d", "SELECT id, margin FROM sales.dbo.orders"));
        _consentRepo.GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns(
            [
                new Consent
                {
                    Id = Guid.NewGuid(),
                    TableIdentifier = table.Identifier,
                    Effect = ConsentEffect.Allow,
                    GranteeSid = new Sid("S-1-5-21-AGENT4"),
                    ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
                }
            ]);
        var session = new McpSessionContext("sess-4", "sp-4", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "S-1-5-21-AGENT4", Roles: ["AiAgent"], GroupSids: []);

        var result = await CreateGuardrail().ExecuteToolWithGuardrailAsync(new McpToolCallRequest("get_golden_queries", "{}", session.SessionId), session);

        ExtractQueryIds(result.ContentJson).ShouldBe(["golden-orders"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GetGoldenQueries_SqlExample_IsCheckedAgainstEveryTableItReads()
    {
        var orders = Autheris.Tests.Unit.Catalog.Discovery.DiscoveryTestBuilder.MakeTable("sales", "orders");
        var payroll = Autheris.Tests.Unit.Catalog.Discovery.DiscoveryTestBuilder.MakeTable("hr", "payroll", columns: [("id", false, false), ("salary_band", false, false)]);
        var secrets = Autheris.Tests.Unit.Catalog.Discovery.DiscoveryTestBuilder.MakeTable("hr", "secrets");
        _metadataRepo.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>([orders, payroll, secrets]));
        foreach (var q in ExampleHiddenColumnsTests.JoinExamples)
        {
            _goldenService.RegisterGoldenQuery(new GoldenQuery(q.Id, q.Domain, q.TableName, q.Title, q.Description, q.QueryText));
        }

        _consentRepo.GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns([Allow(orders), Allow(payroll)]);
        var session = new McpSessionContext("sess-5", "sp-5", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "S-1-5-21-AGENT5", Roles: ["AiAgent"], GroupSids: []);

        var result = await CreateGuardrail().ExecuteToolWithGuardrailAsync(new McpToolCallRequest("get_golden_queries", "{}", session.SessionId), session);

        ExtractQueryIds(result.ContentJson).ShouldBe(["golden-orders", "join-clear"], ignoreOrder: true);

        static Consent Allow(TableMetadata table) => new()
        {
            Id = Guid.NewGuid(),
            TableIdentifier = table.Identifier,
            Effect = ConsentEffect.Allow,
            GranteeSid = new Sid("S-1-5-21-AGENT5"),
            ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
        };
    }

    [Fact]
    public async Task GetGoldenQueries_CallerWithConsent_ReturnsGoldenQueries()
    {
        // MCP-5: Caller with active consent for finance.customers receives golden queries
        var guardrail = CreateGuardrail();
        var session = new McpSessionContext(
            SessionId: "sess-3",
            ServicePrincipalId: "sp-3",
            CreatedAt: DateTimeOffset.UtcNow,
            LastActiveAt: DateTimeOffset.UtcNow,
            UserSid: "S-1-5-21-AGENT3",
            Roles: ["AiAgent"],
            GroupSids: []);

        var allowFinance = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = _customersTable.Identifier,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-1-5-21-AGENT3"),
            RowFilters = [],
            ColumnRules = []
        };

        _consentRepo.GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(),
            Arg.Any<IEnumerable<string>?>(),
            Arg.Any<DateTimeOffset?>(),
            Arg.Any<CancellationToken>())
            .Returns(new[] { allowFinance });

        var request = new McpToolCallRequest(
            ToolName: "get_golden_queries",
            ArgumentsJson: """{ "domain": "finance", "tableName": "customers" }""",
            SessionId: session.SessionId);

        var result = await guardrail.ExecuteToolWithGuardrailAsync(request, session);

        result.IsSuccess.ShouldBeTrue();
        var queryIds = ExtractQueryIds(result.ContentJson);
        queryIds.ShouldContain("golden-customers");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MCP_15_GetGoldenQueries_WithoutConsentRepository_FailsClosed()
    {
        var guardrail = new AiDataGuardrailService(
            _toolRegistry,
            Options.Create(new GatewayOptions()),
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance, tableMetadataRepository: _metadataRepo,
            goldenQueryService: _goldenService, decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll());
        var session = new McpSessionContext(
            SessionId: "sess-norepo",
            ServicePrincipalId: "sp-1",
            CreatedAt: DateTimeOffset.UtcNow,
            LastActiveAt: DateTimeOffset.UtcNow,
            UserSid: "S-1-5-21-AGENT1",
            Roles: ["AiAgent"],
            GroupSids: []);

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(ToolName: "get_golden_queries", ArgumentsJson: "{}", SessionId: session.SessionId), session);

        result.IsSuccess.ShouldBeTrue();
        ExtractQueryIds(result.ContentJson).ShouldBeEmpty();
    }

    [Fact]
    public async Task GetGoldenQueries_AdminCaller_BypassesConsentCheck()
    {
        // MCP-5: ClusterAdmin or GovernanceAdmin receives all queries without explicit consent
        var guardrail = CreateGuardrail();
        var session = new McpSessionContext(
            SessionId: "sess-admin",
            ServicePrincipalId: "sp-admin",
            CreatedAt: DateTimeOffset.UtcNow,
            LastActiveAt: DateTimeOffset.UtcNow,
            UserSid: "S-1-5-21-ADMIN",
            Roles: ["ClusterAdmin"],
            GroupSids: []);

        var request = new McpToolCallRequest(
            ToolName: "get_golden_queries",
            ArgumentsJson: "{}",
            SessionId: session.SessionId);

        var result = await guardrail.ExecuteToolWithGuardrailAsync(request, session);

        result.IsSuccess.ShouldBeTrue();
        var queryIds = ExtractQueryIds(result.ContentJson);
        queryIds.ShouldContain("golden-customers");
        queryIds.ShouldContain("golden-orders");
    }

    [Fact]
    public async Task GetGoldenQueries_AnonymousCaller_ReturnsEmptyQueries()
    {
        // MCP-5: Anonymous MCP client receives empty queries
        var guardrail = CreateGuardrail();
        var session = new McpSessionContext(
            SessionId: "sess-anon",
            ServicePrincipalId: "sp-anon",
            CreatedAt: DateTimeOffset.UtcNow,
            LastActiveAt: DateTimeOffset.UtcNow,
            UserSid: "ANONYMOUS_MCP_CLIENT",
            Roles: [],
            GroupSids: []);

        var request = new McpToolCallRequest(
            ToolName: "get_golden_queries",
            ArgumentsJson: "{}",
            SessionId: session.SessionId);

        var result = await guardrail.ExecuteToolWithGuardrailAsync(request, session);

        result.IsSuccess.ShouldBeTrue();
        var queryIds = ExtractQueryIds(result.ContentJson);
        queryIds.ShouldBeEmpty();
    }

    // ---- MCP-15: the per-request cap applies after the visibility filter ----

    private static GoldenQueryService CappedService(int cap, string domain, string table, int hidden, int visible)
    {
        var demo = new Autheris.Domain.Options.DemoDataSwitch(false);
        var service = new GoldenQueryService(
            Options.Create(new GatewayOptions { GoldenQueries = new GoldenQueryOptions { MaxResultsPerRequest = cap } }),
            NullLogger<GoldenQueryService>.Instance,
            demo);
        for (var i = 0; i < hidden; i++)
        {
            service.RegisterGoldenQuery(new GoldenQuery($"hidden-{i}", "hr", "payroll", "t", "d", "query { hr { payroll { id } } }"));
        }

        for (var i = 0; i < visible; i++)
        {
            service.RegisterGoldenQuery(new GoldenQuery($"visible-{i}", domain, table, "t", "d", "query { x { y { id } } }"));
        }

        return service;
    }

    private AiDataGuardrailService GuardrailWith(IGoldenQueryService golden, bool withConsentRepo = true) => new(
        _toolRegistry,
        Options.Create(new GatewayOptions()),
        NullLogger<AiDataGuardrailService>.Instance,
        global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
        tableMetadataRepository: _metadataRepo,
        goldenQueryService: golden,
        consentRepository: withConsentRepo ? _consentRepo : null,
        decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll());

    private static McpSessionContext Session(string sid, string role) => new(
        SessionId: "sess-" + sid,
        ServicePrincipalId: "sp-" + sid,
        CreatedAt: DateTimeOffset.UtcNow,
        LastActiveAt: DateTimeOffset.UtcNow,
        UserSid: "S-1-5-21-" + sid,
        Roles: [role],
        GroupSids: []);

    private void AllowFinanceFor(string sid) =>
        _consentRepo.GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(),
            Arg.Any<IEnumerable<string>?>(),
            Arg.Any<DateTimeOffset?>(),
            Arg.Any<CancellationToken>())
            .Returns(new[]
            {
                new Consent
                {
                    Id = Guid.NewGuid(),
                    TableIdentifier = _customersTable.Identifier,
                    Effect = ConsentEffect.Allow,
                    GranteeType = GranteeType.User,
                    GranteeSid = new Sid("S-1-5-21-" + sid),
                    RowFilters = [],
                    ColumnRules = []
                }
            });

    private static ValueTask<McpToolCallResult> CallGolden(AiDataGuardrailService guardrail, McpSessionContext session) =>
        guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("get_golden_queries", "{}", session.SessionId), session);

    [Fact]
    [Trait("Category", "Security")]
    public async Task GetGoldenQueries_Output_CarriesUntrustedContentNotice()
    {
        var session = Session("MCP54N", "AiAgent");
        AllowFinanceFor("MCP54N");
        var guardrail = GuardrailWith(CappedService(5, "finance", "customers", hidden: 0, visible: 1));

        var result = await CallGolden(guardrail, session);

        using (var doc = JsonDocument.Parse(result.ContentJson))
        {
            doc.RootElement.GetProperty("contentNotice").GetString().ShouldBe(McpDocTools.UntrustedContentNotice);
        }

        ExtractQueryIds(result.ContentJson).ShouldBe(["visible-0"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mcp15_MoreGoldensThanCap_VisibleOnesStillReturned()
    {
        var session = Session("MCP15A", "AiAgent");
        AllowFinanceFor("MCP15A");
        var guardrail = GuardrailWith(CappedService(2, "finance", "customers", hidden: 10, visible: 1));

        var result = await CallGolden(guardrail, session);

        ExtractQueryIds(result.ContentJson).ShouldBe(["visible-0"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mcp15_CapStillLimitsFilteredResult()
    {
        var session = Session("MCP15B", "AiAgent");
        AllowFinanceFor("MCP15B");
        var guardrail = GuardrailWith(CappedService(2, "finance", "customers", hidden: 3, visible: 6));

        var ids = ExtractQueryIds((await CallGolden(guardrail, session)).ContentJson);

        ids.Count.ShouldBe(2);
        ids.ShouldAllBe(id => id.StartsWith("visible-", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mcp15_AdminPath_StillCapped()
    {
        var guardrail = GuardrailWith(CappedService(2, "finance", "customers", hidden: 3, visible: 3));

        var ids = ExtractQueryIds((await CallGolden(guardrail, Session("MCP15C", "ClusterAdmin"))).ContentJson);

        ids.Count.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mcp15_NoConsentRepo_FailsClosedWithoutServiceCall()
    {
        var golden = Substitute.For<IGoldenQueryService>();
        var guardrail = GuardrailWith(golden, withConsentRepo: false);

        var result = await CallGolden(guardrail, Session("MCP15D", "AiAgent"));

        ExtractQueryIds(result.ContentJson).ShouldBeEmpty();
        golden.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mcp15_ConsentRepoThrows_ReturnsEmpty()
    {
        var golden = Substitute.For<IGoldenQueryService>();
        _consentRepo.GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(),
            Arg.Any<IEnumerable<string>?>(),
            Arg.Any<DateTimeOffset?>(),
            Arg.Any<CancellationToken>())
            .Returns<IReadOnlyList<Consent>>(_ => throw new InvalidOperationException("repo down"));
        var guardrail = GuardrailWith(golden);

        var result = await CallGolden(guardrail, Session("MCP15E", "AiAgent"));

        // The candidate list is read first (cheap early exit); no entry is ever served when visibility cannot be evaluated.
        ExtractQueryIds(result.ContentJson).ShouldBeEmpty();
        golden.ReceivedCalls().Select(c => c.GetMethodInfo().Name).ShouldNotContain(nameof(IGoldenQueryService.GetGoldenQueriesAsync));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mcp15_PredicateThrows_EntryExcluded()
    {
        var service = CappedService(10, "finance", "customers", hidden: 0, visible: 3);

        var result = await service.GetGoldenQueriesAsync(null, null, q => q.Id == "visible-1" ? throw new InvalidOperationException("boom") : true, CancellationToken.None);

        result.Select(q => q.Id).OrderBy(x => x).ShouldBe(["visible-0", "visible-2"]);
    }

    [Fact]
    public async Task GoldenQuery_SelectingAliasedHiddenField_IsDropped()
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("finance", "dbo", "customers"),
            Table = new Table { SchemaName = "dbo", TableName = "customers" },
            Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }, new TableColumn { ColumnName = "ssn", DataType = "varchar" }]
        };
        _metadataRepo.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>([table]));
        _goldenService.RegisterGoldenQuery(new GoldenQuery("golden-alias", "finance", "customers", "Tax numbers", "Aliased", "query { customers { taxNumber } }"));

        var pdp = Substitute.For<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>();
        pdp.DecideManyAsync(default!, default!, default, default, default).ReturnsForAnyArgs(ci =>
            ValueTask.FromResult<IReadOnlyList<Autheris.Domain.Interfaces.TableAccessDecision>>(
            [
                Autheris.Domain.Interfaces.TableAccessDecision.Allowed(
                    table.Identifier,
                    new Dictionary<string, Autheris.Domain.Interfaces.ColumnAccessLevel>
                    {
                        ["id"] = Autheris.Domain.Interfaces.ColumnAccessLevel.Clear,
                        ["ssn"] = Autheris.Domain.Interfaces.ColumnAccessLevel.Mask
                    },
                    hasUnconstrainedColumnAllow: false) with { HiddenCatalogTextColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "ssn" } }
            ]));
        var map = Substitute.For<IGraphQlCatalogMap>();
        map.GetTableAsync(table.Identifier, Arg.Any<CancellationToken>()).Returns(new GraphQlTableMapping(
            table.Identifier, "customers", "Customer", "CustomerFilter", "CustomerOrder",
            [new GraphQlColumnMapping("id", "id", "Int"), new GraphQlColumnMapping("ssn", "taxNumber", "String")], []));

        var guardrail = new AiDataGuardrailService(
            _toolRegistry,
            Options.Create(new GatewayOptions()),
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            tableMetadataRepository: _metadataRepo,
            goldenQueryService: _goldenService,
            graphQlCatalogMap: map,
            consentRepository: _consentRepo,
            decisionPoint: pdp);
        var session = new McpSessionContext("sess-alias", "sp-alias", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "S-1-5-21-AGENT9", ["AiAgent"], []);
        _consentRepo.GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns(new[]
            {
                new Consent
                {
                    Id = Guid.NewGuid(), TableIdentifier = table.Identifier, Effect = ConsentEffect.Allow,
                    GranteeType = GranteeType.User, GranteeSid = new Sid("S-1-5-21-AGENT9"), RowFilters = [], ColumnRules = []
                }
            });

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("get_golden_queries", """{ "domain": "finance", "tableName": "customers" }""", session.SessionId), session);

        result.IsSuccess.ShouldBeTrue();
        var ids = ExtractQueryIds(result.ContentJson);
        ids.ShouldContain("golden-customers");
        ids.ShouldNotContain("golden-alias");
    }

    private static readonly TableIdentifier FinanceOrders = new("finance", "dbo", "orders");
    private static readonly TableIdentifier Unrelated = new("finance", "dbo", "ledger");

    private static TableMetadata Meta(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { SchemaName = id.Schema, TableName = id.TableName },
        Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
    };

    private static Consent AllowConsent(TableIdentifier table, string sid) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = table,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid("S-1-5-21-" + sid),
        RowFilters = [],
        ColumnRules = []
    };

    /// <summary>customers has a relation <c>orders</c> to finance.dbo.orders; a golden query of customers selects it.</summary>
    private (AiDataGuardrailService Guardrail, List<TableIdentifier> Decided) RelationScenario(string sid, params TableIdentifier[] consented) =>
        RelationScenario(sid, failingTarget: null, consented);

    /// <summary>As <see cref="RelationScenario(string, TableIdentifier[])"/>; a decision batch containing <paramref name="failingTarget"/> throws.</summary>
    private (AiDataGuardrailService Guardrail, List<TableIdentifier> Decided) RelationScenario(
        string sid, TableIdentifier? failingTarget, params TableIdentifier[] consented)
    {
        _metadataRepo.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>(
            [_customersTable, Meta(FinanceOrders), _ordersTable, Meta(Unrelated)]));
        _goldenService.RegisterGoldenQuery(new GoldenQuery(
            "golden-rel", "finance", "customers", "Customers with orders", "Relation", "query { customers { id orders { id } } }"));
        _consentRepo.GetAllActiveConsentsForSubjectsAsync(
            Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns(consented.Select(t => AllowConsent(t, sid)).ToArray());

        var map = Substitute.For<IGraphQlCatalogMap>();
        map.GetTableAsync(_customersTable.Identifier, Arg.Any<CancellationToken>()).Returns(new GraphQlTableMapping(
            _customersTable.Identifier, "customers", "Customer", "CustomerFilter", "CustomerOrder",
            [new GraphQlColumnMapping("id", "id", "String")],
            [new GraphQlRelationMapping("orders", FinanceOrders, true)]));
        map.GetTableAsync(FinanceOrders, Arg.Any<CancellationToken>()).Returns(new GraphQlTableMapping(
            FinanceOrders, "orders", "Order", "OrderFilter", "OrderOrder", [new GraphQlColumnMapping("id", "id", "String")], []));

        var decided = new List<TableIdentifier>();
        var pdp = Substitute.For<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>();
        pdp.DecideManyAsync(default!, default!, default, default, default).ReturnsForAnyArgs(ci =>
        {
            var tables = ci.Arg<IReadOnlyList<TableMetadata>>();
            if (failingTarget is { } failing && tables.Any(t => t.Identifier == failing))
            {
                throw new InvalidOperationException("pdp down");
            }

            lock (decided)
            {
                decided.AddRange(tables.Select(t => t.Identifier));
            }

            return ValueTask.FromResult<IReadOnlyList<Autheris.Domain.Interfaces.TableAccessDecision>>(tables
                .Select(t => Autheris.Domain.Interfaces.TableAccessDecision.Allowed(
                    t.Identifier, new Dictionary<string, Autheris.Domain.Interfaces.ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true))
                .ToList());
        });

        var guardrail = new AiDataGuardrailService(
            _toolRegistry,
            Options.Create(new GatewayOptions()),
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            tableMetadataRepository: _metadataRepo,
            goldenQueryService: _goldenService,
            graphQlCatalogMap: map,
            consentRepository: _consentRepo,
            decisionPoint: pdp);
        return (guardrail, decided);
    }

    [Fact]
    public async Task GetGoldenQueries_NoCandidates_MakesNoDecisionAndNoCatalogRead()
    {
        var (guardrail, decided) = RelationScenario("GQ1", _customersTable.Identifier, FinanceOrders, _ordersTable.Identifier, Unrelated);
        _metadataRepo.ClearReceivedCalls();
        var session = Session("GQ1", "AiAgent");

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("get_golden_queries", """{ "domain": "finance", "tableName": "ledger" }""", session.SessionId), session);

        result.IsSuccess.ShouldBeTrue();
        ExtractQueryIds(result.ContentJson).ShouldBeEmpty();
        decided.ShouldBeEmpty();
        await _metadataRepo.DidNotReceiveWithAnyArgs().QueryTablesAsync(default!, default);
        await _metadataRepo.DidNotReceiveWithAnyArgs().GetAllTablesAsync(default);
    }

    [Fact]
    public async Task GetGoldenQueries_DecidesOnlySeedAndReachableTargets()
    {
        var (guardrail, decided) = RelationScenario("GQ2", _customersTable.Identifier, FinanceOrders, _ordersTable.Identifier, Unrelated);
        var session = Session("GQ2", "AiAgent");

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("get_golden_queries", """{ "domain": "finance", "tableName": "customers" }""", session.SessionId), session);

        result.IsSuccess.ShouldBeTrue();
        var ids = ExtractQueryIds(result.ContentJson);
        ids.ShouldContain("golden-customers");
        ids.ShouldContain("golden-rel");
        decided.ShouldBe([_customersTable.Identifier, FinanceOrders], ignoreOrder: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GetGoldenQueries_HiddenRelationTarget_StaysHidden()
    {
        // Narrowing the decisions must not widen visibility: a golden query reaching a relation target the caller cannot see stays hidden.
        var (guardrail, decided) = RelationScenario("GQ3", _customersTable.Identifier);
        var session = Session("GQ3", "AiAgent");

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("get_golden_queries", """{ "domain": "finance", "tableName": "customers" }""", session.SessionId), session);

        result.IsSuccess.ShouldBeTrue();
        var ids = ExtractQueryIds(result.ContentJson);
        ids.ShouldContain("golden-customers");
        ids.ShouldNotContain("golden-rel");
        decided.ShouldNotContain(FinanceOrders);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GetGoldenQueries_TargetDecisionFails_ReturnsEmpty()
    {
        var (guardrail, _) = RelationScenario("GQ4", failingTarget: FinanceOrders, _customersTable.Identifier, FinanceOrders);
        var session = Session("GQ4", "AiAgent");

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("get_golden_queries", """{ "domain": "finance", "tableName": "customers" }""", session.SessionId), session);

        result.IsSuccess.ShouldBeTrue();
        ExtractQueryIds(result.ContentJson).ShouldBeEmpty();
    }
}
