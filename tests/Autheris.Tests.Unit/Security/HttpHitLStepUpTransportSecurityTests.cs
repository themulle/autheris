using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.TestSupport;
using Autheris.Application.Sql.Tree;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

[Trait("Category", "Security")]
public sealed class HttpHitLStepUpTransportSecurityTests
{
    private const string Approver = "sec-approver";

    private readonly record struct Probe(string Status, string Code, bool LeaksTicket);

    private static async Task<Probe> RunHttpAsync(Func<Task<(int Status, JsonElement Body)>> call)
    {
        try
        {
            var (status, body) = await call();
            var code = body.ValueKind == JsonValueKind.Object && body.TryGetProperty("code", out var c) && c.ValueKind == JsonValueKind.String
                ? c.GetString()! : string.Empty;
            var leaks = body.ValueKind == JsonValueKind.Object && body.TryGetProperty("ticketId", out _);
            return new Probe(status.ToString(), code, leaks);
        }
        catch (Exception ex)
        {
            return new Probe("EX:" + ex.GetType().Name, string.Empty, ex is HitLStepUpRequiredException);
        }
    }

    private static async Task<Probe> RunServiceAsync(Func<Task> call)
    {
        try
        {
            await call();
            return new Probe("OK", string.Empty, false);
        }
        catch (Exception ex)
        {
            return new Probe("EX:" + ex.GetType().Name, string.Empty, ex is HitLStepUpRequiredException);
        }
    }

    private static Task<Probe> ProbeAsync(HitLHttpTestFixture fx, string transport, TableIdentifier table, string procedure)
    {
        var user = fx.AgentAlice;
        return transport switch
        {
            "rest" => RunHttpAsync(() => fx.InvokeRestDataAsync(user, table)),
            "websql" => RunHttpAsync(() => fx.InvokeWebSqlAsync(user, $"SELECT id FROM {table.ToQualifiedName()}")),
            "procedure" => RunHttpAsync(() => fx.InvokeRestProcedureAsync(user, procedure)),
            "graphql" => RunServiceAsync(async () =>
            {
                using var _ = await fx.InvokeGraphQlTreeAsync(user, new TreeQueryNode(table, ["id"]), "op-oracle");
            }),
            "odata" => RunODataAsync(fx, user, table),
            _ => throw new ArgumentOutOfRangeException(nameof(transport))
        };
    }

    private static async Task<Probe> RunODataAsync(HitLHttpTestFixture fx, ClaimsPrincipal user, TableIdentifier table)
    {
        try
        {
            var res = await fx.InvokeODataAsync(user, table);
            var leaks = JsonSerializer.Serialize(res.Payload).Contains("ticketId", StringComparison.OrdinalIgnoreCase);
            return new Probe(res.StatusCode.ToString(), res.ErrorCode ?? string.Empty, leaks);
        }
        catch (Exception ex)
        {
            return new Probe("EX:" + ex.GetType().Name, string.Empty, ex is HitLStepUpRequiredException);
        }
    }

    [Theory]
    [InlineData("rest")]
    [InlineData("websql")]
    [InlineData("graphql")]
    [InlineData("odata")]
    [InlineData("procedure")]
    [Trait("Category", "Security")]
    public async Task AllTransports_InvisibleOrNonexistent_NeverStepUp(string transport)
    {
        var fx = new HitLHttpTestFixture();

        var missing = await ProbeAsync(fx, transport, HitLHttpTestFixture.MissingTable, "hr_missing_proc");
        var invisibleStepUp = await ProbeAsync(fx, transport, HitLHttpTestFixture.UngrantedSecretTable, "hr_get_ungranted");
        var invisiblePlain = await ProbeAsync(fx, transport, HitLHttpTestFixture.UngrantedPlainTable, "hr_get_ungranted_plain");

        foreach (var probe in new[] { missing, invisibleStepUp, invisiblePlain })
        {
            probe.Code.ShouldNotBe("STEP_UP_REQUIRED");
            probe.LeaksTicket.ShouldBeFalse();
            probe.Status.ShouldNotBe("OK");
            probe.Status.ShouldNotBe("200");
        }

        invisibleStepUp.ShouldBe(invisiblePlain);
        fx.PendingChallengeCount.ShouldBe(0);
    }

    [Fact]
    public async Task WebSql_JoinTwoStepUpTables_ReturnsChallengeNot500()
    {
        var fx = new HitLHttpTestFixture();
        const string sql = "SELECT a.id, b.salary FROM pg.hr.salaries a JOIN pg.hr.salaries_v2 b ON a.id = b.id";

        var (status, body) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql);

        status.ShouldBe(StatusCodes.Status403Forbidden, body.GetRawText());
        body.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
    }

    [Fact]
    public async Task WebSql_JoinTwoPlainTables_ReturnsRows()
    {
        var fx = new HitLHttpTestFixture();
        const string sql = "SELECT a.id, b.department FROM pg.hr.public_departments a JOIN pg.hr.public_departments b ON a.id = b.id";

        var (status, body) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql);

        status.ShouldBe(StatusCodes.Status200OK, body.GetRawText());
    }

    private sealed class SingleToolRegistry(McpToolDefinition tool) : IMcpToolRegistry
    {
        public void RegisterTool(McpToolDefinition t) { }
        public IReadOnlyList<McpToolDefinition> GetAvailableTools() => [tool];
        public McpToolDefinition? FindTool(string toolName) =>
            string.Equals(tool.Name, toolName, StringComparison.OrdinalIgnoreCase) ? tool : null;
    }

    /// <summary>Runs the governed data service the way an MCP data tool does, inside the same request scope as the guardrail.</summary>
    private sealed class DataServiceExecutor(HitLHttpTestFixture fx, IHitLStepUpTicketContext ticketContext) : IMcpQueryExecutor
    {
        public int CallCount { get; private set; }

        public async Task<string> ExecuteOperationAsync(McpToolDefinition tool, string argumentsJson, McpSessionContext sessionContext, CancellationToken cancellationToken = default)
        {
            CallCount++;
            var service = fx.CreateDataQueryService(ticketContext);
            var envelope = await service.ExecuteQueryAsync(
                new DatasetQueryRequest(HitLHttpTestFixture.SecretTable, ["id", "salary"], null, null, 10, 0, "mcp"),
                new RequestContext(fx.AgentAlice, new TenantId("default")),
                cancellationToken);
            return JsonSerializer.Serialize(new { count = envelope.Data.Count });
        }
    }

    [Fact]
    public async Task Mcp_DataToolOnStepUpTable_ApprovedTicket_NoSecondChallenge()
    {
        var fx = new HitLHttpTestFixture();
        var ticketContext = new HitLStepUpTicketContext();
        var tool = new McpToolDefinition("query_salaries", "Reads salaries", "{}", "query { salaries }", HitLHttpTestFixture.SecretTable);
        var executor = new DataServiceExecutor(fx, ticketContext);
        var guardrail = new AiDataGuardrailService(
            new SingleToolRegistry(tool),
            fx.Options,
            NullLogger<AiDataGuardrailService>.Instance,
            fx.AuditRepo,
            queryExecutor: executor,
            decisionPoint: PdpTestDoubles.AllowAll(),
            tableMetadataRepository: fx.MetadataRepo,
            stepUpApprovalService: fx.ApprovalService,
            timeProvider: fx.TimeProvider,
            protectionProvider: fx.ProtectionProvider,
            stepUpEnforcer: fx.CreateEnforcer(ticketContext));
        var now = fx.TimeProvider.GetUtcNow();
        var session = new McpSessionContext("sess-1", "sp-agent", "default", now, now, UserSid: "agent-alice");

        var blocked = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("query_salaries", "{}"), session);
        blocked.IsSuccess.ShouldBeFalse();
        executor.CallCount.ShouldBe(0);
        var pending = fx.ApprovalService.GetPendingTickets(null);
        pending.Count.ShouldBe(1);
        var ticketId = pending[0].ApprovalId;
        (await fx.ApproveAsync(ticketId, Approver)).IsApproved.ShouldBeTrue();

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_salaries", "{}", ApprovalTicketId: ticketId), session);

        result.IsSuccess.ShouldBeTrue(result.ContentJson);
        executor.CallCount.ShouldBe(1);
        fx.PendingChallengeCount.ShouldBe(0);
        (await fx.ApprovalService.FindApprovedTicketAsync("query_salaries", "default", "agent-alice", HitLHttpTestFixture.SecretTable, null)).ShouldBeNull();
    }

    [Fact]
    public void TicketContext_ScopeKey_IsCaseInsensitiveForTenantAndOrdinalForSubject()
    {
        var ctx = new HitLStepUpTicketContext();
        ctx.MarkSatisfiedInScope("Default", " agent-alice ", HitLHttpTestFixture.SecretTable);

        ctx.IsSatisfiedInScope("default", "agent-alice", HitLHttpTestFixture.SecretTable).ShouldBeTrue();
        ctx.IsSatisfiedInScope("default", "Agent-Alice", HitLHttpTestFixture.SecretTable).ShouldBeFalse();
        ctx.IsSatisfiedInScope("default", "agent-alice", HitLHttpTestFixture.SecondSecretTable).ShouldBeFalse();
        ctx.IsSatisfiedInScope("other", "agent-alice", HitLHttpTestFixture.SecretTable).ShouldBeFalse();
    }
}
