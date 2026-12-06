namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Common.Quota;
using Autheris.Application.DataSources.Changes;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Application.State.Caching.Services;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.RateLimiting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Issue #1556 (B5): the MCP get_changes tool is bounded by the MCP row cap and runs under the guardrail.</summary>
public sealed class McpGetChangesToolTests
{
    private const string Dataset = "crm.public.customers";
    private static readonly TableIdentifier Table = new("crm", "public", "customers");

    private static McpSessionContext Session(IReadOnlyDictionary<string, string>? claims = null) =>
        new("sess-1", "user-a", "tenant-a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "user-a", Roles: ["Viewer"], AdditionalClaims: claims);

    private static McpToolDefinition Tool => McpDatasetTools.Definitions().Single(t => t.Name == McpDatasetTools.GetChanges);

    private static IGovernedChangeDetectionService Service(List<ChangesSinceRequest> seen, ChangesSinceResponse? response = null)
    {
        var service = Substitute.For<IGovernedChangeDetectionService>();
        service.GetChangesSinceAsync(Arg.Any<ChangesSinceRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                seen.Add(ci.Arg<ChangesSinceRequest>());
                return response ?? new ChangesSinceResponse(Dataset, "cursor-2", 7, [], [], HasMore: false);
            });
        return service;
    }

    private static McpToolExecutionHandler Handler(IGovernedChangeDetectionService? changes, GatewayOptions? options = null, IScopeQueryExecutionGuard? guard = null) =>
        new(
            Substitute.For<IGovernedSqlExecutionService>(),
            Substitute.For<IGovernedDataQueryService>(),
            Substitute.For<ICatalogDiscoveryService>(),
            Substitute.For<IApiDispatcherService>(),
            Substitute.For<ILineageGraphStore>(),
            new InMemoryTableMetadataRepository(),
            gatewayOptions: Options.Create(options ?? new GatewayOptions()),
            scopeGuard: guard,
            changeDetection: changes);

    private static string ErrorCode(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.TryGetProperty("error", out var e) ? e.GetProperty("code").GetString()! : string.Empty;
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData(null, 50)]
    [InlineData(10, 10)]
    [InlineData(500, 50)]
    public async Task GetChanges_PassesMcpRowCapToService(int? limit, int expectedCap)
    {
        var seen = new List<ChangesSinceRequest>();
        var handler = Handler(Service(seen), new GatewayOptions { Mcp = new McpOptions { MaxResultRows = 50 } });
        var args = limit is null
            ? JsonSerializer.Serialize(new { dataset = Dataset, cursor = "c1" })
            : JsonSerializer.Serialize(new { dataset = Dataset, cursor = "c1", limit });

        await handler.ExecuteToolAsync(Tool, args, Session());

        seen.Single().MaxChanges.ShouldBe(expectedCap);
        seen.Single().Table.ShouldBe(Table);
        seen.Single().Cursor.ShouldBe("c1");
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task GetChanges_ScopeClampLowersCap()
    {
        var options = ScopeQueryExecutionGuardTests.CreateGatewayOptions(
            scopeLimits: new Dictionary<string, ClientTierLimitOverride>(StringComparer.OrdinalIgnoreCase)
            {
                ["Agent.Read"] = new() { MaxResultRows = 3 }
            },
            maxResultRowsGlobal: 500);
        var guard = new ScopeQueryExecutionGuard(new ClientTierResolver(NullLogger<ClientTierResolver>.Instance, Options.Create(options)));
        var seen = new List<ChangesSinceRequest>();
        var handler = Handler(Service(seen), options, guard);

        await handler.ExecuteToolAsync(Tool, JsonSerializer.Serialize(new { dataset = Dataset }), Session(new Dictionary<string, string> { ["scp"] = "Agent.Read" }));

        seen.Single().MaxChanges.ShouldBe(3);
    }

    [Fact]
    public async Task GetChanges_ReturnsChangesWithCountsAndCursor()
    {
        var response = new ChangesSinceResponse(
            Dataset,
            "cursor-3",
            9,
            [new Dictionary<string, object?> { ["id"] = 1, ["name"] = "a" }],
            [new Dictionary<string, object?> { ["id"] = 2 }],
            HasMore: true);
        var handler = Handler(Service([], response), new GatewayOptions { Mcp = new McpOptions { MaxResultRows = 2 } });

        var json = await handler.ExecuteToolAsync(Tool, JsonSerializer.Serialize(new { dataset = Dataset, cursor = "c", select = new[] { "id", "name" } }), Session());

        using var doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("nextCursor").GetString().ShouldBe("cursor-3");
        doc.RootElement.GetProperty("upsertedCount").GetInt32().ShouldBe(1);
        doc.RootElement.GetProperty("removedCount").GetInt32().ShouldBe(1);
        doc.RootElement.GetProperty("hasMore").GetBoolean().ShouldBeTrue();
        doc.RootElement.GetProperty("changeCap").GetInt32().ShouldBe(2);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData(ChangeDetectionErrorCodes.CursorCallerMismatch, "CURSOR_INVALID")]
    [InlineData(ChangeDetectionErrorCodes.CursorInvalid, "CURSOR_INVALID")]
    [InlineData(ChangeDetectionErrorCodes.CursorExpired, "CURSOR_EXPIRED")]
    [InlineData(ChangeDetectionErrorCodes.ChangeTrackingNotSupported, "CHANGE_TRACKING_NOT_SUPPORTED")]
    [InlineData("SOMETHING_ELSE", "DATASET_NOT_FOUND")]
    public async Task GetChanges_ForeignCursor_AnswersCursorInvalid(string serviceCode, string expected)
    {
        var service = Substitute.For<IGovernedChangeDetectionService>();
        service.GetChangesSinceAsync(Arg.Any<ChangesSinceRequest>(), Arg.Any<CancellationToken>())
            .Returns<ChangesSinceResponse>(_ => throw new GatewaySecurityException("owner S-1-5-21-9 of table crm.public.customers", serviceCode));
        var handler = Handler(service);

        var json = await handler.ExecuteToolAsync(Tool, JsonSerializer.Serialize(new { dataset = Dataset, cursor = "foreign" }), Session());

        ErrorCode(json).ShouldBe(expected);
        json.ShouldNotContain("S-1-5-21-9");
        json.ShouldNotContain("crm.public");
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task GetChanges_DeniedTable_AnswersDatasetNotFound()
    {
        var service = Substitute.For<IGovernedChangeDetectionService>();
        service.GetChangesSinceAsync(Arg.Any<ChangesSinceRequest>(), Arg.Any<CancellationToken>())
            .Returns<ChangesSinceResponse>(_ => throw new GatewayForbiddenException("Table 'crm.public.customers' is not active."));
        var handler = Handler(service);

        var inactive = await handler.ExecuteToolAsync(Tool, JsonSerializer.Serialize(new { dataset = Dataset }), Session());

        ErrorCode(inactive).ShouldBe(McpErrorCodes.DatasetNotFound);

        var registry = new McpToolRegistry();
        registry.RegisterTool(Tool);
        var executor = Substitute.For<IMcpQueryExecutor>();
        var guardrail = new AiDataGuardrailService(
            registry,
            Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true } }),
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            queryExecutor: executor,
            decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.From(r => TableAccessDecision.Denied(r.Object.Identifier, "denied")),
            tableMetadataRepository: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AnyTable());

        var denied = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.GetChanges, JsonSerializer.Serialize(new { dataset = Dataset })), Session());

        McpErrorEnvelopeAssert.Code(denied).ShouldBe(McpErrorCodes.DatasetNotFound);
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task GuardrailGetChanges_ScrubsPiiInOutput()
    {
        var registry = new McpToolRegistry();
        registry.RegisterTool(Tool);
        var executor = Substitute.For<IMcpQueryExecutor>();
        executor.ExecuteOperationAsync(Arg.Any<McpToolDefinition>(), Arg.Any<string>(), Arg.Any<McpSessionContext>(), Arg.Any<CancellationToken>())
            .Returns("""{"dataset":"crm.public.customers","nextCursor":"c2","upsertedCount":1,"upserted":[{"id":1,"email":"john.doe@example.com"}]}""");
        var guardrail = new AiDataGuardrailService(
            registry,
            Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true } }),
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            queryExecutor: executor,
            decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(),
            tableMetadataRepository: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AnyTable());

        var result = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.GetChanges, JsonSerializer.Serialize(new { dataset = Dataset, cursor = "c1" })), Session());

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        result.ContentJson!.ShouldNotContain("john.doe@example.com");
        result.ContentJson!.ShouldContain("nextCursor");
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"dataset\":\"customers\"}")]
    [InlineData("{\"dataset\":\"crm.public.customers\",\"limit\":0}")]
    [InlineData("{\"dataset\":\"crm.public.customers\",\"select\":\"id\"}")]
    [InlineData("{\"dataset\":\"crm.public.customers\",\"knownKeys\":[1]}")]
    [InlineData("{\"dataset\":\"crm.public.customers\",\"cursor\":5}")]
    public async Task GetChanges_InvalidArguments_AnswerInvalidParams(string args)
    {
        var seen = new List<ChangesSinceRequest>();
        var handler = Handler(Service(seen));

        var json = await handler.ExecuteToolAsync(Tool, args, Session());

        ErrorCode(json).ShouldBe(McpErrorCodes.InvalidParams);
        seen.ShouldBeEmpty();
    }

    [Fact]
    public void GetChanges_IsRegisteredAndClassified()
    {
        McpDatasetTools.IsDatasetTool(McpDatasetTools.GetChanges).ShouldBeTrue();
        McpDatasetTools.ReadsRows(McpDatasetTools.GetChanges).ShouldBeTrue();
        McpDatasetTools.TargetTable(McpDatasetTools.GetChanges, JsonSerializer.Serialize(new { dataset = Dataset })).ShouldBe(Table);
        McpToolGroups.Of(McpDatasetTools.GetChanges).ShouldBe(McpToolGroup.Query);
        McpToolAnnotations.For(McpDatasetTools.GetChanges, false, false).ReadOnly.ShouldBeTrue();
        Handler(null).CanHandle(McpDatasetTools.GetChanges).ShouldBeTrue();
    }
}
