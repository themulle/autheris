namespace Autheris.Tests.Unit.Mcp;

using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Mcp.Tools;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Catalog;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Channel parity of <c>admin_set_dataset_catalog</c> with REST PATCH catalog-settings: same service, same gate, same result.</summary>
[Trait("Category", "Security")]
public sealed class McpDatasetCatalogChannelParityTests
{
    private const string Dataset = "sales.dbo.orders";
    private static readonly TableIdentifier Orders = DatasetSettingsHarness.Orders;

    private static McpSessionContext Session(string sid = "S-root", string tenant = "tenant-a") =>
        new("s1", "sp1", tenant, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: sid, Roles: ["ClusterAdmin"]);

    private readonly IAccessPlanningService _planning = Substitute.For<IAccessPlanningService>();
    private readonly IDatasetCatalogAdminService _stub = Substitute.For<IDatasetCatalogAdminService>();
    private readonly DatasetSettingsHarness _h = new();

    private Task<McpToolCallResult> Run(string json, IDatasetCatalogAdminService service, McpSessionContext? session = null) =>
        McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog, json, session ?? Session(), _planning, service).AsTask();

    private static string Confirmed(string body) => body[..^1] + ""","planId":"plan_1","confirmationToken":"tok"}""";

    [Theory]
    [InlineData("""{"dataset":"sales.dbo.orders","state":"active","includeInactive":true}""")]
    [InlineData("""{"dataset":"sales.dbo.orders","state":"active","tenant":"tenant-b"}""")]
    [InlineData("""{"dataset":"sales.dbo.orders","state":"active","force":true}""")]
    [InlineData("""{"dataset":"sales.dbo.orders","keys":{"primaryKey":["id"],"bogus":1}}""")]
    [InlineData("""{"dataset":"sales.dbo.orders","requiredFilters":{"columns":["id"]}}""")]
    [InlineData("""{"dataset":"sales.dbo.orders","state":"active","state":"inactive"}""")]
    public async Task SetCatalog_UnknownMember_Rejected(string json)
    {
        var result = await Run(Confirmed(json), _stub);

        result.IsSuccess.ShouldBeFalse();
        _stub.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    public async Task SetCatalog_UsesSessionPrincipal_NoSynthetic()
    {
        _stub.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(DatasetCatalogOutcome.NotFound));

        await Run(Confirmed("""{"dataset":"sales.dbo.orders","state":"active"}"""), _stub, Session("S-1-5-21-77"));

        await _stub.Received(1).ApplyAsync(
            Arg.Is<ClaimsPrincipal?>(p => p != null && p.FindFirst(ClaimTypes.PrimarySid)!.Value == "S-1-5-21-77" && p.IsInRole("ClusterAdmin") && !p.IsInRole("GovernanceAdmin")),
            Dataset, Arg.Any<DatasetCatalogEdit>(), "mcp", Arg.Any<CancellationToken>(), false);
    }

    [Fact]
    public async Task SetCatalog_StateOnForeignTenantTable_NotFound()
    {
        _h.Store.OwnerTenantId = "tenant-b";

        var result = await Run(Confirmed("""{"dataset":"sales.dbo.orders","state":"quarantined"}"""), _h.Service(TenancyShape.Multi));

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage.ShouldBe("NOT_FOUND");
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task SetCatalog_StateByNonGovernance_Forbidden_RequiredPolicy()
    {
        var result = await Run(Confirmed("""{"dataset":"sales.dbo.orders","state":"quarantined"}"""), _h.Service(), Session("S-nogov"));

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage!.ShouldContain("FORBIDDEN");
        result.ErrorMessage!.ShouldContain("GovernanceAdmin");
        result.ErrorMessage!.ShouldNotContain("orders");
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task StateTool_Removed_UnknownTool()
    {
        McpAdminTools.IsAdminTool("admin_set_dataset_state").ShouldBeFalse();
        McpAdminTools.Definitions().ShouldNotContain(d => d.Name == "admin_set_dataset_state");

        var result = await McpAdminTools.ExecuteAdminToolAsync("admin_set_dataset_state", """{"datasetId":"a.b.c","state":"active"}""", Session(), _planning, _stub);

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage!.ShouldContain("Unsupported admin tool");
        _stub.ReceivedCalls().ShouldBeEmpty();
        _planning.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    public async Task SetCatalog_DryRun_NoWrite_NoPendingConfirmable()
    {
        var result = await Run("""{"dataset":"sales.dbo.orders","state":"quarantined","dryRun":true,"ifMatch":"*"}""", _h.Service());

        result.IsSuccess.ShouldBeTrue();
        using var doc = JsonDocument.Parse(result.ContentJson);
        doc.RootElement.GetProperty("dryRun").GetBoolean().ShouldBeTrue();
        doc.RootElement.GetProperty("state").GetString().ShouldBe("quarantined");
        _h.Store.Commits.ShouldBe(0);
        _h.Store.State.State.ShouldBe("active");
        _h.Audit.Entries.ShouldBeEmpty();
        _h.Bus.Published.ShouldBeEmpty();
        _planning.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    public async Task SetCatalog_ConfirmationHash_CoversIfMatchAndState()
    {
        var digests = new List<string>();
        _planning.PlanAdminOperationAsync(default!, default!, default!, default!, default, default)
            .ReturnsForAnyArgs(ci =>
            {
                digests.Add(ci.ArgAt<string>(2));
                return Task.FromResult(new AdminPlanAccessResult("plan_9", Dataset, [], [], DateTimeOffset.UtcNow.AddMinutes(10)));
            });

        foreach (var json in new[]
        {
            """{"dataset":"sales.dbo.orders","state":"quarantined"}""",
            """{"dataset":"sales.dbo.orders","state":"quarantined","ifMatch":"\"abc\""}""",
            """{"dataset":"sales.dbo.orders","state":"quarantined","ifMatch":"\"abd\""}""",
            """{"dataset":"sales.dbo.orders","state":"deprecated"}""",
            """{"dataset":"sales.dbo.orders","state":"quarantined","dryRun":false}""",
        })
        {
            (await Run(json, _stub)).ContentJson.ShouldContain("CONFIRMATION_REQUIRED");
        }

        digests.Count.ShouldBe(5);
        digests.Distinct().Count().ShouldBe(5);
        _stub.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    public async Task SetCatalog_NonGovernanceResult_RedactsStructuralFields()
    {
        var snapshot = new DatasetSettingsSnapshot("quarantined", new TableKeyDefinition(["secret_pk"], []), new DatasetRequiredFilters(["secret_filter"], []), new DatasetCatalogSettings([]));
        _stub.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(
            DatasetCatalogOutcome.Applied, Orders, snapshot.Catalog, Snapshot: snapshot, ETag: "abc") { StructuralVisible = false });

        var result = await Run(Confirmed("""{"dataset":"sales.dbo.orders","tags":["x"]}"""), _stub);

        result.IsSuccess.ShouldBeTrue();
        result.ContentJson.ShouldNotContain("secret_pk");
        result.ContentJson.ShouldNotContain("secret_filter");
        result.ContentJson.ShouldNotContain("quarantined");
        using var doc = JsonDocument.Parse(result.ContentJson);
        doc.RootElement.TryGetProperty("state", out _).ShouldBeFalse();
        doc.RootElement.TryGetProperty("keys", out _).ShouldBeFalse();
        doc.RootElement.TryGetProperty("requiredFilters", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task SetCatalog_SameEdit_SameAfterStateAndAudit_AsRest()
    {
        var rest = new DatasetSettingsHarness();
        var mcp = new DatasetSettingsHarness();
        var body = """{"state":"deprecated","stateReason":"retire","keys":{"primaryKey":["id"]},"requiredFilters":{"requiredFilterColumns":["region"]},"tags":["pii"]}""";

        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        ctx.User = DatasetSettingsHarness.Root();
        ctx.Request.Body = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(body));
        ctx.Features.Set(new Autheris.Domain.Audit.AuditContext());
        ctx.Request.Headers.IfMatch = "*";
        var restResult = await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler(Dataset, ctx, rest.Service(), default);
        var restCtx = new DefaultHttpContext { RequestServices = ctx.RequestServices };
        restCtx.Response.Body = new MemoryStream();
        await restResult.ExecuteAsync(restCtx);
        restCtx.Response.StatusCode.ShouldBe(200);

        var mcpResult = await Run(Confirmed("{\"dataset\":\"sales.dbo.orders\",\"ifMatch\":\"*\"," + body[1..]), mcp.Service());

        mcpResult.IsSuccess.ShouldBeTrue();
        mcp.Store.ETag.ShouldBe(rest.Store.ETag);
        mcp.Store.State.State.ShouldBe(rest.Store.State.State);
        mcp.Store.State.Keys.PrimaryKey.ShouldBe(rest.Store.State.Keys.PrimaryKey);
        mcp.Store.State.RequiredFilters.Columns.ShouldBe(rest.Store.State.RequiredFilters.Columns);
        mcp.Audit.Entries.Select(e => e.EventType).ShouldBe(rest.Audit.Entries.Select(e => e.EventType));
        mcp.Bus.Published.Select(e => e.GetType()).ShouldBe(rest.Bus.Published.Select(e => e.GetType()));
        using var doc = JsonDocument.Parse(mcpResult.ContentJson);
        doc.RootElement.GetProperty("etag").GetString().ShouldBe("\"" + rest.Store.ETag + "\"");
    }
}
