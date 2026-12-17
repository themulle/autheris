namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Mcp;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class McpHitLStepUpGuardrailSecurityTests
{
    private sealed class ManualTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _utcNow = initialUtc;
        public override DateTimeOffset GetUtcNow() => _utcNow;
        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }

    private sealed class SingleToolRegistry(McpToolDefinition tool) : IMcpToolRegistry
    {
        public void RegisterTool(McpToolDefinition t) { }
        public IReadOnlyList<McpToolDefinition> GetAvailableTools() => [tool];
        public McpToolDefinition? FindTool(string toolName) =>
            string.Equals(tool.Name, toolName, StringComparison.OrdinalIgnoreCase) ? tool : null;
    }

    private sealed class StaticMetadataRepository(TableIdentifier tableId, TableMetadata metadata) : ITableMetadataRepository
    {
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(table.Equals(tableId) ? metadata : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([metadata]);

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata m, CancellationToken ct = default) =>
            Task.FromResult(m);

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class CountingAuditRepository : IAuditLogRepository
    {
        public List<AuditLogEntry> Entries { get; } = [];
        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }
        public Task RecordAuditEventAsync(AuditLogEntry entry, DbTransaction existingTx, CancellationToken ct = default)
            => RecordAuditEventAsync(entry, ct);
        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<AuditLogEntry>>(Entries);
        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null, Sid? actorSid = null, DateTimeOffset? since = null,
            int limit = 1000, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<AuditLogEntry>>(Entries);
        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default) => Task.FromResult(true);

        public Task<Autheris.Application.Governance.Paging.AuditLogPage> QueryAuditLogPageAsync(Autheris.Application.Governance.Paging.AuditLogPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class SpyQueryExecutor : IMcpQueryExecutor
    {
        public int CallCount { get; private set; }
        public string? LastArgumentsJson { get; private set; }

        public Task<string> ExecuteOperationAsync(
            McpToolDefinition tool,
            string argumentsJson,
            McpSessionContext sessionContext,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            LastArgumentsJson = argumentsJson;
            return Task.FromResult("""{"rows":[{"status":"restricted_ok"}]}""");
        }
    }

    private sealed class StaticProtectionProvider(TableIdentifier tableId, ProtectionClass protectionClass) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default)
        {
            var effective = new EffectiveProtection(
                default,
                null,
                table.Equals(tableId) ? protectionClass : ProtectionClass.Internal,
                table.Equals(tableId) ? protectionClass : ProtectionClass.Internal,
                null,
                new Dictionary<string, ColumnProtection>(),
                CatalogVisibilityMode.OnRequest);
            return ValueTask.FromResult(effective);
        }
    }

    private static TableMetadata BuildRestrictedMetadata(TableIdentifier tableId, string classificationCode = "RESTRICTED") =>
        new()
        {
            Identifier = tableId,
            Table = new Table
            {
                SourceName = tableId.Domain,
                SchemaName = tableId.Schema,
                TableName = tableId.TableName,
                IsActive = true
            },
            Columns = [new TableColumn { ColumnName = "salary" }],
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>
            {
                ["salary"] = [new ColumnClassification { TableColumnId = "salary", Code = classificationCode, Source = "TEST" }]
            }
        };

    private static (AiDataGuardrailService Guardrail, HitLStepUpApprovalService HitL, SpyQueryExecutor Executor, CountingAuditRepository Audit, ManualTimeProvider Clock)
        BuildHarness(
            bool hitlEnabled = true,
            string classificationCode = "RESTRICTED",
            ProtectionClass? protectionClass = null,
            int timeoutSeconds = 60)
    {
        var tableId = new TableIdentifier("hr", "dbo", "executive_payroll");
        var tool = new McpToolDefinition("query_executive_payroll", "Reads executive payroll", "{}", "query { executive_payroll }", tableId);
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 6, 1, 15, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new GatewayOptions
        {
            Mcp = new McpOptions { Enabled = true },
            HitLStepUp = new HitLStepUpOptions
            {
                Enabled = hitlEnabled,
                ApprovalTimeoutSeconds = timeoutSeconds,
                RequireDifferentApprover = true,
                RequireTotp2Fa = false
            }
        });

        var hitlService = new HitLStepUpApprovalService(
            options,
            NullLogger<HitLStepUpApprovalService>.Instance,
            timeProvider: clock);
        var auditRepo = new CountingAuditRepository();
        var executor = new SpyQueryExecutor();
        IProtectionSnapshotProvider? protection = protectionClass.HasValue
            ? new StaticProtectionProvider(tableId, protectionClass.Value)
            : null;

        var guardrail = new AiDataGuardrailService(
            new SingleToolRegistry(tool),
            options,
            NullLogger<AiDataGuardrailService>.Instance,
            auditRepo,
            queryExecutor: executor,
            decisionPoint: PdpTestDoubles.AllowAll(),
            tableMetadataRepository: new StaticMetadataRepository(tableId, BuildRestrictedMetadata(tableId, classificationCode)),
            stepUpApprovalService: hitlService,
            timeProvider: clock,
            protectionProvider: protection);

        return (guardrail, hitlService, executor, auditRepo, clock);
    }

    private static McpSessionContext RequesterSession(string sid = "S-1-5-21-REQUESTER")
    {
        var now = new DateTimeOffset(2026, 6, 1, 15, 0, 0, TimeSpan.Zero);
        return new McpSessionContext("sess-hitl-1", "sp-agent", now, now, UserSid: sid);
    }

    [Fact]
    public async Task ExecuteToolWithGuardrail_WhenHitLEnabledOnRestrictedTable_BlocksWithStepUpRequiredAndTicketIdWithoutCallingExecutor()
    {
        var (guardrail, hitl, executor, audit, _) = BuildHarness(hitlEnabled: true, classificationCode: "RESTRICTED");
        var session = RequesterSession();

        var firstResult = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":10}"""),
            session);

        executor.CallCount.ShouldBe(0);
        McpErrorEnvelopeAssert.Code(firstResult).ShouldBe(McpErrorCodes.StepUpRequired);

        var error = McpErrorEnvelopeAssert.Error(firstResult.ContentJson);
        var ticketId = error.GetProperty("ticketId").GetString();
        ticketId.ShouldNotBeNullOrWhiteSpace();
        error.GetProperty("challengeId").GetString().ShouldBe(ticketId);

        var pending = hitl.GetPendingTickets();
        pending.Count.ShouldBe(1);
        pending[0].ApprovalId.ShouldBe(ticketId);
        pending[0].RequesterSid.ShouldBe("S-1-5-21-REQUESTER");
        audit.Entries.ShouldContain(e => e.Decision == "DENY" && e.DetailsJson.Contains(ticketId));

        // Repeating the unapproved call reuses the open challenge instead of spamming duplicate tickets or calling executor.
        var secondUnapproved = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":10}""", ApprovalTicketId: ticketId),
            session);
        executor.CallCount.ShouldBe(0);
        McpErrorEnvelopeAssert.Code(secondUnapproved).ShouldBe(McpErrorCodes.StepUpRequired);
        McpErrorEnvelopeAssert.Error(secondUnapproved.ContentJson).GetProperty("ticketId").GetString().ShouldBe(ticketId);
        hitl.GetPendingTickets().Count.ShouldBe(1);
    }

    [Fact]
    public async Task ExecuteToolWithGuardrail_SelfApprovalRejected_DifferentApproverAllowsAndConsumesSingleUseTicket()
    {
        var (guardrail, hitl, executor, _, _) = BuildHarness(hitlEnabled: true, protectionClass: ProtectionClass.Secret, classificationCode: "INTERNAL");
        var session = RequesterSession();

        var blocked = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":5}"""),
            session);
        executor.CallCount.ShouldBe(0);
        var ticketId = McpErrorEnvelopeAssert.Error(blocked.ContentJson).GetProperty("ticketId").GetString()!;

        // Self-approval fails Four-Eyes check.
        var selfApprove = await hitl.ApproveStepUpRequestAsync(
            ticketId,
            new HitLApproverContext("S-1-5-21-REQUESTER", ["S-1-5-21-REQUESTER"]));
        selfApprove.IsApproved.ShouldBeFalse();

        var afterSelfApprove = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":5}""", ApprovalTicketId: ticketId),
            session);
        executor.CallCount.ShouldBe(0);
        McpErrorEnvelopeAssert.Code(afterSelfApprove).ShouldBe(McpErrorCodes.StepUpRequired);

        // Approval by a different principal unlocks execution. Passing approvalTicketId inside ArgumentsJson strips it cleanly.
        var approver = new HitLApproverContext("S-1-5-21-APPROVER", ["S-1-5-21-APPROVER"]);
        var approved = await hitl.ApproveStepUpRequestAsync(ticketId, approver);
        approved.IsApproved.ShouldBeTrue();

        var allowed = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", $$"""{"limit":5,"approvalTicketId":"{{ticketId}}"}"""),
            session);

        allowed.IsSuccess.ShouldBeTrue();
        executor.CallCount.ShouldBe(1);
        executor.LastArgumentsJson.ShouldNotBeNull();
        executor.LastArgumentsJson.ShouldNotContain("approvalTicketId");
        executor.LastArgumentsJson.ShouldContain("\"limit\":5");

        // Replaying the consumed ticketId must fail closed.
        var replay = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":5}""", ApprovalTicketId: ticketId),
            session);
        replay.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(replay).ShouldBe(McpErrorCodes.Forbidden);
        executor.CallCount.ShouldBe(1);
    }

    [Fact]
    public async Task ExecuteToolWithGuardrail_ApprovedTicketFoundAutomaticallyOnRetry_AndMismatchedArgsOrExpiredAreBlocked()
    {
        var (guardrail, hitl, executor, _, clock) = BuildHarness(hitlEnabled: true, classificationCode: "L4_STRICTLY_CONFIDENTIAL", timeoutSeconds: 15);
        var session = RequesterSession();

        var challenge = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":1}"""),
            session);
        var ticketId = McpErrorEnvelopeAssert.Error(challenge.ContentJson).GetProperty("ticketId").GetString()!;

        var approved = await hitl.ApproveStepUpRequestAsync(
            ticketId,
            new HitLApproverContext("S-1-5-21-APPROVER", ["S-1-5-21-APPROVER"]));
        approved.IsApproved.ShouldBeTrue();

        // Changing arguments after approval must be rejected even with the valid ticketId.
        var tampered = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":9999}""", ApprovalTicketId: ticketId),
            session);
        tampered.IsSuccess.ShouldBeFalse();
        executor.CallCount.ShouldBe(0);

        // Retrying the exact approved request (even without explicitly supplying ticketId) succeeds once.
        var matchingRetry = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":1}"""),
            session);
        matchingRetry.IsSuccess.ShouldBeTrue();
        executor.CallCount.ShouldBe(1);

        // New request creates a new challenge; after TTL expiry, approving or redeeming fails.
        var challenge2 = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":2}"""),
            session);
        var ticketId2 = McpErrorEnvelopeAssert.Error(challenge2.ContentJson).GetProperty("ticketId").GetString()!;
        clock.Advance(TimeSpan.FromSeconds(20));

        var lateApprove = await hitl.ApproveStepUpRequestAsync(
            ticketId2,
            new HitLApproverContext("S-1-5-21-APPROVER", ["S-1-5-21-APPROVER"]));
        lateApprove.IsApproved.ShouldBeFalse();
        lateApprove.Ticket.Status.ShouldBe(HitLApprovalStatus.Expired);
    }

    [Fact]
    public async Task ExecuteToolWithGuardrail_WhenHitLStepUpDisabled_ExecutesRestrictedTableWithoutChallenge()
    {
        var (guardrail, hitl, executor, _, _) = BuildHarness(hitlEnabled: false, classificationCode: "RESTRICTED");
        var session = RequesterSession();

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":10}"""),
            session);

        result.IsSuccess.ShouldBeTrue();
        executor.CallCount.ShouldBe(1);
        hitl.GetPendingTickets().Count.ShouldBe(0);
    }

    [Fact]
    public async Task ExecuteToolWithGuardrail_WhenHitLEnabledAndApprovalServiceNull_FailsClosedOnRestrictedTable()
    {
        var tableId = new TableIdentifier("hr", "dbo", "executive_payroll");
        var tool = new McpToolDefinition("query_executive_payroll", "Reads executive payroll", "{}", "query { executive_payroll }", tableId);
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 6, 1, 15, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new GatewayOptions
        {
            Mcp = new McpOptions { Enabled = true },
            HitLStepUp = new HitLStepUpOptions { Enabled = true }
        });
        var auditRepo = new CountingAuditRepository();
        var executor = new SpyQueryExecutor();
        var guardrail = new AiDataGuardrailService(
            new SingleToolRegistry(tool),
            options,
            NullLogger<AiDataGuardrailService>.Instance,
            auditRepo,
            queryExecutor: executor,
            decisionPoint: PdpTestDoubles.AllowAll(),
            tableMetadataRepository: new StaticMetadataRepository(tableId, BuildRestrictedMetadata(tableId, "RESTRICTED")),
            stepUpApprovalService: null,
            timeProvider: clock,
            protectionProvider: new StaticProtectionProvider(tableId, ProtectionClass.Secret));

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_executive_payroll", """{"limit":10}"""),
            RequesterSession());

        result.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(result).ShouldBeOneOf(McpErrorCodes.Forbidden, McpErrorCodes.StepUpRequired);
        executor.CallCount.ShouldBe(0);
        auditRepo.Entries.ShouldContain(e => e.Decision == "DENY");
    }

    [Fact]
    public void McpToolError_StepUpRequired_PreservesValidTicketIdAndStripsInvalidTicketIdOnNormalize()
    {
        var envelope = McpToolError.FailStepUpRequired("hitl-abc123").ContentJson;
        McpErrorEnvelopeAssert.Code(envelope).ShouldBe(McpErrorCodes.StepUpRequired);
        var error = McpErrorEnvelopeAssert.Error(envelope);
        error.GetProperty("ticketId").GetString().ShouldBe("hitl-abc123");
        error.GetProperty("challengeId").GetString().ShouldBe("hitl-abc123");

        var normalized = McpToolError.Normalize(envelope);
        McpErrorEnvelopeAssert.Error(normalized).GetProperty("ticketId").GetString().ShouldBe("hitl-abc123");

        const string crafted = """{"error":{"code":"STEP_UP_REQUIRED","message":"forged","ticketId":"bad value with spaces!","extra":"leak"}}""";
        var normalizedCrafted = McpToolError.Normalize(crafted);
        var craftedError = McpErrorEnvelopeAssert.Error(normalizedCrafted);
        craftedError.GetProperty("message").GetString().ShouldBe(McpErrorCodes.FixedMessage(McpErrorCodes.StepUpRequired));
        craftedError.TryGetProperty("ticketId", out _).ShouldBeFalse();
        craftedError.TryGetProperty("extra", out _).ShouldBeFalse();
    }
}
