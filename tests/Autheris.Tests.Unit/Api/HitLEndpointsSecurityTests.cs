using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Api.ProblemBodyTestSupport;

namespace Autheris.Tests.Unit.Api;

[Trait("Category", "Security")]
public sealed class HitLEndpointsSecurityTests
{
    private static DefaultHttpContext Ctx(string role, string tenant = "t1")
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, role), new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ME")], "test"));
        ctx.Items[Autheris.Domain.Security.SecurityPrincipalContext.TenantIdItemKey] = new TenantId(tenant);
        ctx.Items[Autheris.Domain.Security.SecurityPrincipalContext.ItemKey] = new Autheris.Domain.Security.SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-ME"),
            TenantId = new TenantId(tenant),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>([role]),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "test"
        };
        return ctx;
    }

    private static HitLApprovalTicket Ticket(string tenant) => new(
        "a1", "tool", tenant, "S-1-5-21-REQ", new TableIdentifier("default", "sales", "orders"), null,
        DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1), HitLApprovalStatus.Pending);

    [Fact]
    public async Task NonApprover_MissingApprovalId_Returns403Not400()
    {
        var hitl = new FakeHitl();

        var approve = await HitLEndpoints.ApproveAsync(null, null, "approvalId", Ctx("DataSteward"), hitl);
        var reject = await HitLEndpoints.RejectAsync("  ", null, Ctx("DataSteward"), hitl);

        StatusOf(approve).ShouldBe(StatusCodes.Status403Forbidden);
        StatusOf(reject).ShouldBe(StatusCodes.Status403Forbidden);
        hitl.TicketLookups.ShouldBe(0);
    }

    [Fact]
    public async Task Approver_MissingApprovalId_Returns400MissingRequiredField()
    {
        var hitl = new FakeHitl();

        foreach (var result in new[]
                 {
                     await HitLEndpoints.ApproveAsync("", null, "approvalId", Ctx("GovernanceAdmin"), hitl),
                     await HitLEndpoints.ApproveAsync(" ", null, "approvalId", Ctx("GovernanceAdmin"), hitl),
                     await HitLEndpoints.RejectAsync(null, null, Ctx("GovernanceAdmin"), hitl)
                 })
        {
            StatusOf(result).ShouldBe(StatusCodes.Status400BadRequest);
            using var doc = JsonDocument.Parse(await BodyAsync(result));
            doc.RootElement.GetProperty("code").GetString().ShouldBe("MISSING_REQUIRED_FIELD");
            doc.RootElement.GetProperty("detail").GetString().ShouldBe("The approvalId field is required.");
        }

        var byTicket = await HitLEndpoints.ApproveAsync(null, null, "ticketId", Ctx("GovernanceAdmin"), hitl);
        (await BodyAsync(byTicket)).ShouldContain("The ticketId field is required.");
    }

    [Fact]
    public async Task UnknownAndForeignTicket_AreByteIdentical()
    {
        var hitl = new FakeHitl();
        hitl.Tickets["foreign"] = Ticket("other-tenant");
        var approver = new HitLApproverContext("S-1-5-21-ME", new List<string>(), "t1");

        var unknown = await HitLEndpoints.EnsureTableApproverAsync(Ctx("DataSteward"), hitl, "missing", approver);
        var foreign = await HitLEndpoints.EnsureTableApproverAsync(Ctx("DataSteward"), hitl, "foreign", approver);

        StatusOf(unknown!).ShouldBe(StatusCodes.Status404NotFound);
        StatusOf(foreign!).ShouldBe(StatusOf(unknown!));
        (await BodyAsync(foreign!)).ShouldBe(await BodyAsync(unknown!));
        (await BodyAsync(unknown!)).ShouldNotContain("foreign");
    }

    [Fact]
    public async Task FailedApproval_ReturnsProblemWithoutDto()
    {
        var hitl = new FakeHitl();
        hitl.Tickets["a1"] = Ticket("t1");
        hitl.ApprovalResult = new HitLApprovalResult(false, Ticket("t1"), "TOTP wrong, 2 attempts left");
        var owners = new AllowAllOwnership();
        var ctx = Ctx("GovernanceAdmin");
        ctx.RequestServices = new ServiceCollection().AddLogging().AddSingleton<IContainerOwnership>(owners).BuildServiceProvider();

        var result = await HitLEndpoints.ApproveAsync("a1", "123456", "approvalId", ctx, hitl);

        StatusOf(result).ShouldBe(StatusCodes.Status400BadRequest);
        var body = await BodyAsync(result);
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe("BAD_REQUEST");
        body.ShouldNotContain("attempts");
        body.ShouldNotContain("S-1-5-21-REQ");
        body.ShouldNotContain("ticket", Case.Insensitive);
        body.ShouldNotContain("isApproved", Case.Insensitive);
    }

    private sealed class FakeHitl : IHitLStepUpApprovalService
    {
        public Dictionary<string, HitLApprovalTicket> Tickets { get; } = [];

        public int TicketLookups { get; private set; }

        public HitLApprovalResult? ApprovalResult { get; set; }

        public Task<HitLApprovalResult> RequestStepUpApprovalAsync(string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, CancellationToken ct = default)
            => Task.FromResult(ApprovalResult!);

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? totpCode, CancellationToken ct = default)
            => Task.FromResult(ApprovalResult!);

        public Task<HitLApprovalResult> RejectStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? reason = null, CancellationToken ct = default)
            => Task.FromResult(ApprovalResult!);

        public Task<HitLApprovalTicket?> GetTicketAsync(string approvalId, CancellationToken ct = default)
        {
            TicketLookups++;
            return Task.FromResult(Tickets.GetValueOrDefault(approvalId));
        }

        public IReadOnlyList<HitLApprovalTicket> GetPendingTickets(string? tenantId = null) => [];

        public Task<bool> TryConsumeApprovedTicketAsync(string approvalId, string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default)
            => Task.FromResult(false);
    }

    private sealed class AllowAllOwnership : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default)
            => Task.FromResult(true);
    }
}
