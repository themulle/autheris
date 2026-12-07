namespace Autheris.Tests.Unit.Security;

using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>The reject path reports an explicit outcome, so callers never infer it from message text.</summary>
[Trait("Category", "Security")]
public sealed class HitLRejectOutcomeTests
{
    private static readonly HitLApproverContext Approver = new("S-1-5-21-STEWARD", ["S-1-5-21-STEWARD"], "tenant-a");

    private static HitLStepUpApprovalService Create(IDistributedClusterStateProvider? cluster = null) => new(
        Options.Create(new GatewayOptions { HitLStepUp = new HitLStepUpOptions { Enabled = true, ApprovalTimeoutSeconds = 30, RequireTotp2Fa = false } }),
        NullLogger<HitLStepUpApprovalService>.Instance,
        clusterState: cluster);

    private static string OpenTicket(HitLStepUpApprovalService service)
    {
        _ = service.RequestStepUpApprovalAsync("query_table", "tenant-a", "S-1-5-21-REQUESTER", new TableIdentifier("sales", "dbo", "orders"));
        return service.GetPendingTickets("tenant-a").Single().ApprovalId;
    }

    [Fact]
    public async Task Reject_PendingTicket_IsApplied()
    {
        // SEC-1621-6
        var service = Create();
        var id = OpenTicket(service);

        var result = await service.RejectStepUpRequestAsync(id, Approver, "no");

        result.Outcome.ShouldBe(HitLDecisionOutcome.Applied);
        result.Ticket.Status.ShouldBe(HitLApprovalStatus.Rejected);
    }

    [Fact]
    public async Task Reject_SecondTime_IsAlreadyDecided_NotApplied()
    {
        // SEC-1621-6: the same approver rejecting twice is not a second rejection.
        var service = Create();
        var id = OpenTicket(service);
        await service.RejectStepUpRequestAsync(id, Approver, "no");

        var again = await service.RejectStepUpRequestAsync(id, Approver, "no");

        again.Outcome.ShouldBe(HitLDecisionOutcome.AlreadyDecided);
    }

    [Fact]
    public async Task Reject_UnknownTicket_IsNotFound()
    {
        // SEC-1621-6
        var result = await Create().RejectStepUpRequestAsync("does-not-exist", Approver, "no");

        result.Outcome.ShouldBe(HitLDecisionOutcome.NotFound);
    }

    [Fact]
    public async Task Reject_WhileAnotherNodeHoldsTheLock_IsContended_AndDoesNotReject()
    {
        // SEC-1621-6
        var cluster = new InMemoryClusterStateProvider();
        var service = Create(cluster);
        var id = OpenTicket(service);
        await using var held = await cluster.TryAcquireLockAsync($"hitl:lock:{id}", TimeSpan.FromSeconds(30));
        held.ShouldNotBeNull();

        var result = await service.RejectStepUpRequestAsync(id, Approver, "no");

        result.Outcome.ShouldBe(HitLDecisionOutcome.Contended);
        (await service.GetTicketAsync(id))!.Status.ShouldBe(HitLApprovalStatus.Pending);
    }
}
