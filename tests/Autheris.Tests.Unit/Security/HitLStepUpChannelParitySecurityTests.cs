using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Security;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Mcp;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

/// <summary>
/// Issue #1720: HitL step-up applies to every caller on every channel, whatever the token scope. The same principal reading the same
/// step-up table gets the same outcome over REST, GraphQL, WebSQL and MCP: a challenge without a ticket, no rows before approval, and
/// success with an approved ticket bound to that request.
/// </summary>
[Trait("Category", "Security")]
public sealed class HitLStepUpChannelParitySecurityTests
{
    private const string Approver = "sec-approver";
    private const string SalariesSql = "SELECT id, salary FROM pg.hr.salaries";
    private const string McpToolName = "query_salaries";

    private enum Channel
    {
        Rest,
        GraphQl,
        WebSql,
        Mcp,
    }

    private sealed record ChannelOutcome(bool Challenged, string? TicketId, bool ReturnedRows);

    private sealed class SpyQueryExecutor : IMcpQueryExecutor
    {
        public int CallCount { get; private set; }

        public Task<string> ExecuteOperationAsync(McpToolDefinition tool, string argumentsJson, McpSessionContext sessionContext, CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult("""{"rows":[{"id":1,"salary":100}]}""");
        }
    }

    private sealed class SingleToolRegistry(McpToolDefinition tool) : IMcpToolRegistry
    {
        public void RegisterTool(McpToolDefinition t) { }
        public IReadOnlyList<McpToolDefinition> GetAvailableTools() => [tool];
        public McpToolDefinition? FindTool(string toolName) =>
            string.Equals(tool.Name, toolName, StringComparison.OrdinalIgnoreCase) ? tool : null;
    }

    public static TheoryData<string> Callers => new() { "agent", "human" };

    private static ClaimsPrincipal CallerOf(HitLHttpTestFixture fx, string caller) => caller == "agent" ? fx.AgentAlice : fx.HumanCarol;

    private static McpSessionContext SessionOf(ClaimsPrincipal principal)
    {
        var sid = principal.GetUserSid()!.Value.Value;
        var scope = principal.FindFirst("scope")!.Value;
        var now = DateTimeOffset.UtcNow;
        return new McpSessionContext("sess-" + sid, sid, "default", now, now, UserSid: sid, Roles: ["reader"],
            AdditionalClaims: new Dictionary<string, string> { ["scp"] = scope });
    }

    private static AiDataGuardrailService McpGuardrail(HitLHttpTestFixture fx, SpyQueryExecutor executor)
    {
        var ticketContext = new HitLStepUpTicketContext();
        var tool = new McpToolDefinition(McpToolName, "Reads salaries", "{}", "query { salaries }", HitLHttpTestFixture.SecretTable);
        return new AiDataGuardrailService(
            new SingleToolRegistry(tool),
            fx.Options,
            NullLogger<AiDataGuardrailService>.Instance,
            fx.AuditRepo,
            queryExecutor: executor,
            decisionPoint: fx.Pdp,
            tableMetadataRepository: fx.MetadataRepo,
            stepUpApprovalService: fx.ApprovalService,
            protectionProvider: fx.ProtectionProvider,
            stepUpEnforcer: fx.CreateEnforcer(ticketContext),
            stepUpTicketContext: ticketContext);
    }

    private static async Task<ChannelOutcome> ReadAsync(HitLHttpTestFixture fx, SpyQueryExecutor executor, Channel channel, ClaimsPrincipal caller, string? ticketId)
    {
        switch (channel)
        {
            case Channel.Rest:
            {
                var (status, body) = await fx.InvokeRestDataAsync(caller, HitLHttpTestFixture.SecretTable, ticketId);
                return HttpOutcome(status, body, "data");
            }

            case Channel.WebSql:
            {
                var (status, body) = await fx.InvokeWebSqlAsync(caller, SalariesSql, ticketId);
                return HttpOutcome(status, body, "rows");
            }

            case Channel.GraphQl:
            {
                var root = new TreeQueryNode(HitLHttpTestFixture.SecretTable, ["id", "salary"]);
                try
                {
                    using var doc = await fx.InvokeGraphQlTreeAsync(caller, root, opId: "op-" + Guid.NewGuid().ToString("N"), ticketId: ticketId);
                    return new ChannelOutcome(false, null, doc.RootElement.GetArrayLength() > 0);
                }
                catch (HitLStepUpRequiredException ex)
                {
                    return new ChannelOutcome(true, ex.TicketId, false);
                }
            }

            case Channel.Mcp:
            {
                var before = executor.CallCount;
                var result = await McpGuardrail(fx, executor).ExecuteToolWithGuardrailAsync(
                    new McpToolCallRequest(McpToolName, """{"limit":10}""", ApprovalTicketId: ticketId), SessionOf(caller));
                if (result.IsSuccess)
                {
                    return new ChannelOutcome(false, null, executor.CallCount > before);
                }

                executor.CallCount.ShouldBe(before, "no MCP execution may run before step-up is satisfied");
                var challenged = McpErrorEnvelopeAssert.Code(result) == McpErrorCodes.StepUpRequired;
                var ticket = challenged ? McpErrorEnvelopeAssert.Error(result.ContentJson).GetProperty("ticketId").GetString() : null;
                return new ChannelOutcome(challenged, ticket, false);
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(channel));
        }
    }

    private static ChannelOutcome HttpOutcome(int status, JsonElement body, string rowsProperty)
    {
        if (status == StatusCodes.Status200OK)
        {
            return new ChannelOutcome(false, null, body.TryGetProperty(rowsProperty, out var rows) && rows.GetArrayLength() > 0);
        }

        var challenged = status == StatusCodes.Status403Forbidden && body.GetProperty("code").GetString() == HitLStepUpRequiredException.Code;
        body.TryGetProperty(rowsProperty, out _).ShouldBeFalse("a denied read returns no rows");
        return new ChannelOutcome(challenged, challenged ? body.GetProperty("ticketId").GetString() : null, false);
    }

    [Theory]
    [MemberData(nameof(Callers))]
    public async Task SameCallerSameTable_SameStepUpOutcome_AcrossRestGraphQlWebSqlMcp(string callerKind)
    {
        var fx = new HitLHttpTestFixture();
        var executor = new SpyQueryExecutor();
        var caller = CallerOf(fx, callerKind);
        var channels = Enum.GetValues<Channel>();

        var withoutTicket = new Dictionary<Channel, ChannelOutcome>();
        foreach (var channel in channels)
        {
            withoutTicket[channel] = await ReadAsync(fx, executor, channel, caller, ticketId: null);
        }

        withoutTicket.Values.ShouldAllBe(o => o.Challenged && !o.ReturnedRows && !string.IsNullOrWhiteSpace(o.TicketId), callerKind);
        executor.CallCount.ShouldBe(0);

        var withTicket = new Dictionary<Channel, ChannelOutcome>();
        foreach (var channel in channels)
        {
            (await fx.ApproveAsync(withoutTicket[channel].TicketId!, Approver)).IsApproved.ShouldBeTrue(channel.ToString());
            withTicket[channel] = await ReadAsync(fx, executor, channel, caller, withoutTicket[channel].TicketId);
        }

        withTicket.Values.ShouldAllBe(o => !o.Challenged && o.ReturnedRows, callerKind);
        executor.CallCount.ShouldBe(1);
    }

    [Fact]
    public async Task CallerWithoutRestrictedScope_IsChallengedOverHttp_AndNoRowsReturned()
    {
        var fx = new HitLHttpTestFixture();

        var (restStatus, restBody) = await fx.InvokeRestDataAsync(fx.HumanCarol, HitLHttpTestFixture.SecretTable);
        restStatus.ShouldBe(StatusCodes.Status403Forbidden);
        restBody.GetProperty("code").GetString().ShouldBe(HitLStepUpRequiredException.Code);
        restBody.GetProperty("ticketId").GetString().ShouldNotBeNullOrWhiteSpace();
        restBody.TryGetProperty("data", out _).ShouldBeFalse();

        var (sqlStatus, sqlBody) = await fx.InvokeWebSqlAsync(fx.HumanCarol, SalariesSql);
        sqlStatus.ShouldBe(StatusCodes.Status403Forbidden);
        sqlBody.GetProperty("code").GetString().ShouldBe(HitLStepUpRequiredException.Code);
        sqlBody.TryGetProperty("rows", out _).ShouldBeFalse();

        await Should.ThrowAsync<HitLStepUpRequiredException>(() => fx.InvokeFlatTablePageAsync(fx.HumanCarol, HitLHttpTestFixture.SecretTable));

        // A table that is not step-up restricted stays unaffected for the same caller.
        var (publicStatus, _) = await fx.InvokeRestDataAsync(fx.HumanCarol, HitLHttpTestFixture.PublicTable);
        publicStatus.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task CallerWithoutRestrictedScope_ApprovedTicket_Passes()
    {
        var fx = new HitLHttpTestFixture();

        var (_, challenge) = await fx.InvokeRestDataAsync(fx.HumanCarol, HitLHttpTestFixture.SecretTable);
        var ticketId = challenge.GetProperty("ticketId").GetString()!;
        (await fx.ApproveAsync(ticketId, Approver)).IsApproved.ShouldBeTrue();

        var (status, body) = await fx.InvokeRestDataAsync(fx.HumanCarol, HitLHttpTestFixture.SecretTable, ticketId);
        status.ShouldBe(StatusCodes.Status200OK);
        body.GetProperty("data").GetArrayLength().ShouldBe(1);

        // Single use: the consumed ticket does not unlock a second read.
        var (replayStatus, replayBody) = await fx.InvokeRestDataAsync(fx.HumanCarol, HitLHttpTestFixture.SecretTable, ticketId);
        replayStatus.ShouldBe(StatusCodes.Status403Forbidden);
        replayBody.TryGetProperty("data", out _).ShouldBeFalse();
    }

    [Fact]
    public void HitLStepUpRequest_HasNoScopeSwitch()
    {
        // No call site can choose a weaker rule: the request carries no scope-based opt-out.
        typeof(HitLStepUpRequest).GetProperties()
            .Select(p => p.Name)
            .ShouldNotContain(name => name.Contains("Scope", StringComparison.OrdinalIgnoreCase));
    }
}
