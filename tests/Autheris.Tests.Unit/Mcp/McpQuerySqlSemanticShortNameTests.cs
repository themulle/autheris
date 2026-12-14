using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Mcp;

/// <summary>
/// Issue #1765: MCP <c>query_sql</c> with the short semantic form <c>FROM semantic.&lt;model&gt;</c> is decided on the governance domain's semantic
/// model, as the WebSQL semantic route resolves it.
/// </summary>
public sealed class McpQuerySqlSemanticShortNameTests
{
    private static async Task<List<TableIdentifier>> DecidedTablesAsync(string sql)
    {
        var decided = new List<TableIdentifier>();
        var pdp = PdpTestDoubles.From(request =>
        {
            decided.Add(request.Object.Identifier);
            return TableAccessDecision.Allowed(request.Object.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
        });
        var guardrail = new AiDataGuardrailService(
            new McpToolRegistry(Options.Create(new GatewayOptions()), new FixedDemoDataSwitch(false)),
            Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true } }),
            NullLogger<AiDataGuardrailService>.Instance,
            NullAuditLogRepository.Instance,
            queryExecutor: new FixedExecutor(),
            decisionPoint: pdp,
            tableMetadataRepository: PdpTestDoubles.AnyTable());
        var session = new McpSessionContext("sess-sem", "agent", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, UserSid: "S-1-5-21-A");

        var json = System.Text.Json.JsonSerializer.Serialize(new { sql });
        await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.QuerySql, json, session.SessionId), session);
        return decided;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ShortSemanticForm_IsDecidedOnTheDomainModel()
    {
        var decided = await DecidedTablesAsync("SELECT region FROM semantic.sales");

        decided.ShouldContain(SemanticVirtualTables.IdentifierFor("sales"));
        decided.ShouldNotContain(id => string.Equals(id.Schema, "semantic", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PlainSqlOnASchemaNamedSemantic_IsNotRemapped()
    {
        var decided = await DecidedTablesAsync("SELECT id FROM pg.semantic.sales");

        decided.ShouldContain(new TableIdentifier("pg", "semantic", "sales"));
        decided.ShouldNotContain(SemanticVirtualTables.IdentifierFor("sales"));
    }

    private sealed class FixedDemoDataSwitch(bool enabled) : IDemoDataSwitch
    {
        public bool Enabled => enabled;
    }

    private sealed class FixedExecutor : IMcpQueryExecutor
    {
        public Task<string> ExecuteOperationAsync(McpToolDefinition tool, string argumentsJson, McpSessionContext sessionContext, CancellationToken cancellationToken = default) =>
            Task.FromResult("""{"rows":[]}""");
    }
}
