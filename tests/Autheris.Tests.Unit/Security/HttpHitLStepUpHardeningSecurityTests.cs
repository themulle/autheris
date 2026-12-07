using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

[Trait("Category", "Security")]
public sealed class HttpHitLStepUpHardeningSecurityTests
{
    private const string Surface = "http:sql";
    private const string Payload = "q";
    private const string Approver = "sec-approver";

    private static readonly TableIdentifier TableA = HitLHttpTestFixture.SecretTable;
    private static readonly TableIdentifier TableB = HitLHttpTestFixture.SecondSecretTable;

    private static HitLStepUpRequest Req(
        ClaimsPrincipal principal,
        string tenant,
        string? ticket,
        bool throwOnDeny = false,
        params TableIdentifier[] tables) =>
        new(
            Surface,
            principal,
            tenant,
            "agent-alice",
            tables.Select(static t => new HitLStepUpTableTarget(t)).ToList(),
            SuppliedTicketId: ticket,
            CanonicalPayload: Payload,
            ThrowOnDeny: throwOnDeny);

    private static HitLStepUpEnforcer Build(
        HitLHttpTestFixture fx,
        IHitLStepUpApprovalService? approval,
        IProtectionSnapshotProvider? provider,
        ITableMetadataRepository? repo,
        IHitLStepUpTicketContext? ctx) =>
        new(fx.Options, approval, provider, repo, ctx, fx.AuditWriter, NullLogger<HitLStepUpEnforcer>.Instance);

    [Fact]
    public async Task WebSql_JoinTwoSecretTables_ApproveBothChallenges_Succeeds()
    {
        var fx = new HitLHttpTestFixture();
        const string sql = "SELECT id, salary FROM pg.hr.salaries WHERE id IN (SELECT id FROM pg.hr.salaries_v2)";

        var (s1, b1) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql);
        s1.ShouldBe(StatusCodes.Status403Forbidden);
        b1.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        var ticketA = b1.GetProperty("ticketId").GetString()!;
        await fx.ApproveAsync(ticketA, Approver);

        var (s2, b2) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql, ticketA);
        s2.ShouldBe(StatusCodes.Status403Forbidden);
        b2.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        var ticketB = b2.GetProperty("ticketId").GetString()!;
        ticketB.ShouldNotBe(ticketA);
        await fx.ApproveAsync(ticketB, Approver);

        var (s3, b3) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql, ticketB);
        s3.ShouldBe(StatusCodes.Status200OK, b3.GetRawText());
        b3.GetProperty("rows").GetArrayLength().ShouldBeGreaterThan(0);

        // Both tickets are consumed now: replay is denied.
        var (s4, _) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql, ticketA);
        s4.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task Enforcer_TwoTables_OnlyFirstApproved_DoesNotConsumeFirst()
    {
        var fx = new HitLHttpTestFixture();
        var enforcer = fx.CreateEnforcer(new HitLStepUpTicketContext());

        var first = await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", null, false, TableA, TableB));
        first.IsChallenge.ShouldBeTrue();
        first.BlockedTable.ShouldBe(TableA);
        await fx.ApproveAsync(first.TicketId!, Approver);

        var second = await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", first.TicketId, false, TableA, TableB));
        second.Allowed.ShouldBeFalse();
        second.IsChallenge.ShouldBeTrue();
        second.BlockedTable.ShouldBe(TableB);
        second.TicketId.ShouldNotBe(first.TicketId);

        var stillApproved = await fx.ApprovalService.FindApprovedTicketAsync(
            Surface, "default", "agent-alice", TableA, HitLStepUpEnforcer.ComputeJustification(Surface, TableA, Payload));
        stillApproved.ShouldNotBeNull();
        stillApproved.ApprovalId.ShouldBe(first.TicketId);
    }

    [Fact]
    public async Task Enforcer_TwoTables_SecondTicketInvalid_DeniesAndFirstTicketStillConsumable()
    {
        var fx = new HitLHttpTestFixture();
        var justA = HitLStepUpEnforcer.ComputeJustification(Surface, TableA, Payload);
        var justB = HitLStepUpEnforcer.ComputeJustification(Surface, TableB, Payload);
        var challengeA = await fx.ApprovalService.CreateChallengeAsync(Surface, "default", "agent-alice", TableA, justA);
        var challengeB = await fx.ApprovalService.CreateChallengeAsync(Surface, "default", "agent-alice", TableB, justB);
        await fx.ApproveAsync(challengeA.ApprovalId, Approver);
        await fx.ApproveAsync(challengeB.ApprovalId, Approver);

        // Ticket B is taken by a concurrent request right after the enforcer has seen it as approved.
        var racing = new RacingApprovalService(fx.ApprovalService, TableB, challengeB.ApprovalId, justB);
        var ctx = new HitLStepUpTicketContext();
        var enforcer = Build(fx, racing, fx.ProtectionProvider, fx.MetadataRepo, ctx);

        await Should.ThrowAsync<GatewayForbiddenException>(async () =>
            await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", challengeA.ApprovalId, true, TableA, TableB)));

        var stillApproved = await fx.ApprovalService.FindApprovedTicketAsync(Surface, "default", "agent-alice", TableA, justA);
        stillApproved.ShouldNotBeNull();
        stillApproved.ApprovalId.ShouldBe(challengeA.ApprovalId);
        (await fx.ApprovalService.TryConsumeApprovedTicketAsync(
            challengeA.ApprovalId, Surface, "default", "agent-alice", TableA, justA)).ShouldBeTrue();
    }

    private sealed class RacingApprovalService(
        IHitLStepUpApprovalService inner,
        TableIdentifier stolenTable,
        string stolenTicketId,
        string stolenJustification) : IHitLStepUpApprovalService
    {
        public Task<HitLApprovalResult> RequestStepUpApprovalAsync(string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default)
            => inner.RequestStepUpApprovalAsync(toolName, tenantId, requesterSid, targetTable, justification, ct);

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, CancellationToken ct = default)
            => inner.ApproveStepUpRequestAsync(approvalId, approver, ct);

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? totpCode, CancellationToken ct = default)
            => inner.ApproveStepUpRequestAsync(approvalId, approver, totpCode, ct);

        public Task<HitLApprovalResult> RejectStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? reason = null, CancellationToken ct = default)
            => inner.RejectStepUpRequestAsync(approvalId, approver, reason, ct);

        public Task<HitLApprovalTicket?> GetTicketAsync(string approvalId, CancellationToken ct = default)
            => inner.GetTicketAsync(approvalId, ct);

        public IReadOnlyList<HitLApprovalTicket> GetPendingTickets(string? tenantId = null)
            => inner.GetPendingTickets(tenantId);

        public Task<HitLApprovalTicket> CreateChallengeAsync(string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default)
            => inner.CreateChallengeAsync(toolName, tenantId, requesterSid, targetTable, justification, ct);

        public async Task<HitLApprovalTicket?> FindApprovedTicketAsync(string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default)
        {
            var found = await inner.FindApprovedTicketAsync(toolName, tenantId, requesterSid, targetTable, justification, ct);
            if (found is not null && targetTable == stolenTable)
            {
                (await inner.TryConsumeApprovedTicketAsync(stolenTicketId, toolName, tenantId, requesterSid, targetTable, stolenJustification, ct)).ShouldBeTrue();
            }

            return found;
        }

        public Task<HitLApprovalTicket?> FindPendingTicketAsync(string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default)
            => inner.FindPendingTicketAsync(toolName, tenantId, requesterSid, targetTable, justification, ct);

        public Task<bool> TryConsumeApprovedTicketAsync(string approvalId, string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default)
            => inner.TryConsumeApprovedTicketAsync(approvalId, toolName, tenantId, requesterSid, targetTable, justification, ct);

        public Task<bool> TryConsumeApprovedTicketsAsync(IReadOnlyList<HitLTicketConsumeRequest> requests, CancellationToken ct = default)
            => inner.TryConsumeApprovedTicketsAsync(requests, ct);
    }

    private static HitLStepUpRequest ReqPayload(HitLHttpTestFixture fx, string payload, string? ticket) =>
        new(
            Surface,
            fx.AgentAlice,
            "default",
            "agent-alice",
            [new HitLStepUpTableTarget(TableA)],
            SuppliedTicketId: ticket,
            CanonicalPayload: payload,
            ThrowOnDeny: true);

    [Fact]
    public async Task Ticket_ApprovedForOtherPayloadSameTable_Denied()
    {
        var fx = new HitLHttpTestFixture();
        var enforcer = fx.CreateEnforcer(new HitLStepUpTicketContext());
        var challenge = await Should.ThrowAsync<HitLStepUpRequiredException>(async () => await enforcer.EnforceAsync(ReqPayload(fx, "payload-a", null)));
        await fx.ApproveAsync(challenge.TicketId, Approver);

        var denied = await Should.ThrowAsync<GatewayForbiddenException>(async () =>
            await enforcer.EnforceAsync(ReqPayload(fx, "payload-b", challenge.TicketId)));
        denied.ErrorCode.ShouldBe("ACCESS_DENIED");

        var stillApproved = await fx.ApprovalService.FindApprovedTicketAsync(
            Surface, "default", "agent-alice", TableA, HitLStepUpEnforcer.ComputeJustification(Surface, TableA, "payload-a"));
        stillApproved.ShouldNotBeNull();
        stillApproved.ApprovalId.ShouldBe(challenge.TicketId);
    }

    [Fact]
    public async Task SuppliedTicket_MatchingNoTable_AccessDenied_NoNewChallenge()
    {
        var fx = new HitLHttpTestFixture();
        var enforcer = fx.CreateEnforcer(new HitLStepUpTicketContext());

        await Should.ThrowAsync<GatewayForbiddenException>(async () =>
            await enforcer.EnforceAsync(ReqPayload(fx, "payload-a", "no-such-ticket-1")));

        fx.PendingChallengeCount.ShouldBe(0);
    }

    [Fact]
    public async Task PendingTicketResubmit_ReturnsChallengeWithSameId()
    {
        var fx = new HitLHttpTestFixture();
        var enforcer = fx.CreateEnforcer(new HitLStepUpTicketContext());
        var first = await Should.ThrowAsync<HitLStepUpRequiredException>(async () => await enforcer.EnforceAsync(ReqPayload(fx, "payload-a", null)));

        var again = await Should.ThrowAsync<HitLStepUpRequiredException>(async () =>
            await enforcer.EnforceAsync(ReqPayload(fx, "payload-a", first.TicketId)));

        again.TicketId.ShouldBe(first.TicketId);
        fx.PendingChallengeCount.ShouldBe(1);
    }

    [Fact]
    public async Task Enforcer_ParallelCallsSameScopeSameTable_ConsumeOnce()
    {
        var fx = new HitLHttpTestFixture();
        var challenge = await fx.ApprovalService.CreateChallengeAsync(
            Surface, "default", "agent-alice", TableA, HitLStepUpEnforcer.ComputeJustification(Surface, TableA, Payload));
        await fx.ApproveAsync(challenge.ApprovalId, Approver);
        var approved = await fx.ApprovalService.FindApprovedTicketAsync(
            Surface, "default", "agent-alice", TableA, HitLStepUpEnforcer.ComputeJustification(Surface, TableA, Payload));
        approved.ShouldNotBeNull();

        var consumeCalls = 0;
        var consumed = false;
        var svc = Substitute.For<IHitLStepUpApprovalService>();
        svc.FindApprovedTicketAsync(default!, default!, default!, default, default, default)
            .ReturnsForAnyArgs(_ => Task.FromResult<HitLApprovalTicket?>(consumed ? null : approved));
        svc.TryConsumeApprovedTicketAsync(default!, default!, default!, default!, default, default, default)
            .ReturnsForAnyArgs(async _ =>
            {
                await Task.Yield();
                Thread.SpinWait(200_000);
                Interlocked.Increment(ref consumeCalls);
                consumed = true;
                return true;
            });

        svc.TryConsumeApprovedTicketsAsync(default!, default)
            .ReturnsForAnyArgs(async _ =>
            {
                await Task.Yield();
                Thread.SpinWait(200_000);
                Interlocked.Increment(ref consumeCalls);
                consumed = true;
                return true;
            });

        var ctx = new HitLStepUpTicketContext();
        var enforcer = Build(fx, svc, fx.ProtectionProvider, fx.MetadataRepo, ctx);

        var results = await Task.WhenAll(
            Task.Run(async () => await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", approved.ApprovalId, false, TableA))),
            Task.Run(async () => await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", approved.ApprovalId, false, TableA))));

        results.ShouldAllBe(static r => r.Allowed);
        consumeCalls.ShouldBe(1);
    }

    [Fact]
    public async Task Enforcer_Enabled_NoApprovalService_RestrictedTable_Denies()
    {
        var fx = new HitLHttpTestFixture();
        var enforcer = Build(fx, null, fx.ProtectionProvider, fx.MetadataRepo, new HitLStepUpTicketContext());

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(async () =>
            await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", null, true, TableA)));
        ex.Message.ShouldBe("Step-up approval is unavailable.");

        var denied = await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", null, false, TableA));
        denied.Allowed.ShouldBeFalse();

        (await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", null, true, HitLHttpTestFixture.PublicTable))).Allowed.ShouldBeTrue();

        // Step-up applies whatever the token scope (#1720): a caller without a restricted scope is denied fail-closed too.
        await Should.ThrowAsync<GatewayForbiddenException>(async () =>
            await enforcer.EnforceAsync(Req(fx.HumanCarol, "default", null, true, TableA)));
    }

    [Fact]
    public async Task Enforcer_UnparsableTenant_TreatedAsRestricted()
    {
        var fx = new HitLHttpTestFixture();
        var enforcer = fx.CreateEnforcer(new HitLStepUpTicketContext());

        (await enforcer.IsTableStepUpRestrictedAsync(HitLHttpTestFixture.PublicTable, null, null, "bad tenant!")).ShouldBeTrue();
        (await enforcer.IsTableStepUpRestrictedAsync(HitLHttpTestFixture.PublicTable, null, null, "default")).ShouldBeFalse();

        var outcome = await enforcer.EnforceAsync(Req(fx.AgentAlice, "bad tenant!", null, false, HitLHttpTestFixture.PublicTable));
        outcome.Allowed.ShouldBeFalse();
    }

    [Fact]
    public async Task Enforcer_NullPrincipal_StillEnforcesRestrictedTable()
    {
        var fx = new HitLHttpTestFixture();
        var enforcer = fx.CreateEnforcer(new HitLStepUpTicketContext());
        var request = new HitLStepUpRequest(
            Surface, null, "default", "agent-alice", [new HitLStepUpTableTarget(TableA)], CanonicalPayload: Payload, ThrowOnDeny: false);

        var outcome = await enforcer.EnforceAsync(request);

        outcome.Allowed.ShouldBeFalse();
        outcome.IsChallenge.ShouldBeTrue();
    }

    [Fact]
    public async Task Enforcer_ApprovalServiceThrows_FailsClosed()
    {
        var fx = new HitLHttpTestFixture();
        var svc = Substitute.For<IHitLStepUpApprovalService>();
        svc.FindApprovedTicketAsync(default!, default!, default!, default, default, default)
            .ReturnsForAnyArgs(_ => Task.FromException<HitLApprovalTicket?>(new InvalidOperationException("store down")));
        var enforcer = Build(fx, svc, fx.ProtectionProvider, fx.MetadataRepo, new HitLStepUpTicketContext());

        await Should.ThrowAsync<InvalidOperationException>(async () =>
            await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", null, true, TableA)));
    }

    [Fact]
    public async Task Enforcer_ProtectionProviderThrows_FailsClosed()
    {
        var fx = new HitLHttpTestFixture();
        var enforcer = Build(fx, fx.ApprovalService, new ThrowingProtectionProvider(), fx.MetadataRepo, new HitLStepUpTicketContext());

        await Should.ThrowAsync<InvalidOperationException>(async () =>
            await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", null, true, TableA)));
    }

    [Fact]
    public async Task Enforcer_MetadataRepositoryThrows_FailsClosed()
    {
        var fx = new HitLHttpTestFixture();
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(default!, default)
            .ReturnsForAnyArgs(_ => Task.FromException<TableMetadata?>(new InvalidOperationException("metadata down")));
        var enforcer = Build(fx, fx.ApprovalService, fx.ProtectionProvider, repo, new HitLStepUpTicketContext());

        await Should.ThrowAsync<InvalidOperationException>(async () =>
            await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", null, true, HitLHttpTestFixture.PublicTable)));
    }

    [Fact]
    public async Task RestData_ApprovalServiceThrows_ReturnsNonSuccessWithoutRows()
    {
        var fx = new HitLHttpTestFixture();
        var svc = Substitute.For<IHitLStepUpApprovalService>();
        svc.FindApprovedTicketAsync(default!, default!, default!, default, default, default)
            .ReturnsForAnyArgs(_ => Task.FromException<HitLApprovalTicket?>(new InvalidOperationException("store down")));
        fx.ApprovalServiceOverride = svc;

        int status;
        string? body = null;
        try
        {
            var (code, json) = await fx.InvokeRestDataAsync(fx.AgentAlice, TableA);
            status = code;
            body = json.GetRawText();
        }
        catch (InvalidOperationException)
        {
            status = StatusCodes.Status500InternalServerError;
        }

        status.ShouldBeGreaterThanOrEqualTo(400);
        (body ?? string.Empty).ShouldNotContain("\"data\":[{");
    }

    [Fact]
    public async Task Ticket_FromOtherTenant_Rejected()
    {
        var fx = new HitLHttpTestFixture();
        var enforcer = fx.CreateEnforcer(new HitLStepUpTicketContext());
        var challenge = await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", null, false, TableA));
        await fx.ApproveAsync(challenge.TicketId!, Approver);

        var other = await fx.CreateEnforcer(new HitLStepUpTicketContext())
            .EnforceAsync(Req(fx.AgentAlice, "other-tenant", challenge.TicketId, false, TableA));

        other.Allowed.ShouldBeFalse();
        other.IsChallenge.ShouldBeFalse();
    }

    [Fact]
    public async Task Header_GarbageOrOversized_TreatedAsAbsent_No500()
    {
        var fx = new HitLHttpTestFixture();
        foreach (var garbage in new[] { "bad ticket!!<script>", new string('A', 5000), "a/b\\c" })
        {
            var (status, body) = await fx.InvokeRestDataAsync(fx.AgentAlice, TableA, garbage);
            status.ShouldBe(StatusCodes.Status403Forbidden);
            body.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        }

        HitLStepUpTicketContext.NormalizeTicketId(new string('A', 129)).ShouldBeNull();
        HitLStepUpTicketContext.NormalizeTicketId("ok.id_1:2-3").ShouldBe("ok.id_1:2-3");
        new HitLStepUpTicketContext(() => "bad value").SuppliedTicketId.ShouldBeNull();
    }

    [Fact]
    public async Task AgentPlusExtraUnrestrictedScope_StillEnforced()
    {
        var fx = new HitLHttpTestFixture();
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "agent-alice"),
            new Claim("tenant_id", "default"),
            new Claim("scope", "Agent.Read Apps.Read")
        ], "TestAuth"));
        var enforcer = fx.CreateEnforcer(new HitLStepUpTicketContext());

        var outcome = await enforcer.EnforceAsync(Req(principal, "default", null, false, TableA));

        outcome.Allowed.ShouldBeFalse();
        outcome.IsChallenge.ShouldBeTrue();
    }

    [Fact]
    public async Task MultiSubqueryRequest_ConsumesTicketOnce()
    {
        var fx = new HitLHttpTestFixture();
        var ctx = new HitLStepUpTicketContext();
        var enforcer = fx.CreateEnforcer(ctx);
        var challenge = await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", null, false, TableA));
        await fx.ApproveAsync(challenge.TicketId!, Approver);

        // Duplicate table references (subqueries) and repeated enforcement inside one scope use the single ticket once.
        var first = await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", challenge.TicketId, false, TableA, TableA));
        var second = await enforcer.EnforceAsync(Req(fx.AgentAlice, "default", challenge.TicketId, false, TableA));
        first.Allowed.ShouldBeTrue();
        second.Allowed.ShouldBeTrue();

        var replay = await fx.CreateEnforcer(new HitLStepUpTicketContext())
            .EnforceAsync(Req(fx.AgentAlice, "default", challenge.TicketId, false, TableA));
        replay.Allowed.ShouldBeFalse();
        replay.IsChallenge.ShouldBeFalse();
    }

    private sealed class ThrowingProtectionProvider : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default) =>
            throw new InvalidOperationException("snapshot down");
    }
}
