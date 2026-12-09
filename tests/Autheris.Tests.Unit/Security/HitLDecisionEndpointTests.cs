namespace Autheris.Tests.Unit.Security;

using System.Security.Claims;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Decision sub-resource of a HitL ticket: one gate for both actions, strict body, audit type chosen after the gate.</summary>
[Trait("Category", "Security")]
public sealed class HitLDecisionEndpointTests
{
    private const string Tenant = "tenant-1";
    private const string Totp = "654321";

    private readonly FakeHitL _hitl = new();
    private readonly FakeOwnership _ownership = new();
    private readonly IOptions<GatewayOptions> _options = Options.Create(new GatewayOptions { HitLStepUp = new HitLStepUpOptions { Enabled = true } });

    private static HitLApprovalTicket Ticket(string id, string tenant) =>
        new(id, "query_table", tenant, "user-alice", new TableIdentifier("sales", "dbo", "orders"), null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(5), HitLApprovalStatus.Pending);

    private DefaultHttpContext Context(string role, string body, string tenant = Tenant)
    {
        var services = new ServiceCollection().AddLogging().AddSingleton<IContainerOwnership>(_ownership).BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = services };
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-STEWARD"),
            new Claim("sub", "S-1-5-21-STEWARD"),
            new Claim("oid", "S-1-5-21-STEWARD"),
            new Claim(ClaimTypes.Role, role),
            new Claim("roles", role),
            new Claim("tenant_id", tenant)
        ], "TestAuth"));
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Request.ContentType = "application/json";
        context.Response.Body = new MemoryStream();
        context.Features.Set(new AuditContext());
        return context;
    }

    private static async Task<(int Status, string Body)> ExecuteAsync(IResult result, HttpContext context)
    {
        context.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, await new StreamReader(context.Response.Body).ReadToEndAsync());
    }

    private void OwnTicket(string id, bool owned = true)
    {
        _hitl.Tickets[id] = Ticket(id, Tenant);
        _ownership.Owned = owned;
    }

    [Fact]
    public async Task Approve_PassesTotp()
    {
        OwnTicket("T-1");
        var context = Context("GovernanceAdmin", $$"""{"action":"APPROVE","totpCode":"{{Totp}}"}""");

        var (status, _) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        status.ShouldBe(StatusCodes.Status200OK);
        _hitl.Approvals.ShouldBe([("T-1", Totp)]);
        _hitl.Rejections.ShouldBeEmpty();
    }

    [Fact]
    public async Task Reject_PassesReason_AuditConsentDenied()
    {
        OwnTicket("T-1");
        var context = Context("GovernanceAdmin", """{"action":"REJECT","reason":"not needed"}""");

        var (status, _) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        status.ShouldBe(StatusCodes.Status200OK);
        context.Features.Get<AuditContext>()!.EventType.ShouldBe(AuditEventTypes.ConsentDenied);
        _hitl.Rejections.ShouldBe([("T-1", "not needed")]);
        _hitl.Approvals.ShouldBeEmpty();
    }

    [Fact]
    public async Task NonApprover_InvalidAction_Returns403Not400()
    {
        // SEC-1621-1
        var context = Context("Consumer", """{"action":"approve"}""");

        var (status, _) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        _hitl.TicketLookups.ShouldBe(0);
    }

    [Theory]
    [InlineData("""{"action":"APPROVE"}""")]
    [InlineData("""{"action":"REJECT"}""")]
    public async Task Reject_NeedsSameGateAsApprove_TableApproverRequired(string body)
    {
        // SEC-1621-2: a steward who does not own the table is refused for both actions.
        OwnTicket("T-1", owned: false);
        var context = Context("GovernanceAdmin", body);

        var (status, _) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        _hitl.Approvals.ShouldBeEmpty();
        _hitl.Rejections.ShouldBeEmpty();
    }

    [Fact]
    public async Task Reject_ForeignTenantTicket_Equals_Unknown_Byte_Identical()
    {
        // SEC-1621-7
        _hitl.Tickets["foreign"] = Ticket("foreign", "tenant-other");
        var foreignContext = Context("GovernanceAdmin", """{"action":"REJECT"}""");
        var unknownContext = Context("GovernanceAdmin", """{"action":"REJECT"}""");

        var foreign = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("foreign", foreignContext, _hitl, _options), foreignContext);
        var unknown = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("unknown", unknownContext, _hitl, _options), unknownContext);

        foreign.ShouldBe(unknown);
        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Theory]
    [InlineData(HitLApprovalStatus.Approved)]
    [InlineData(HitLApprovalStatus.Rejected)]
    [InlineData(HitLApprovalStatus.Expired)]
    public async Task Reject_AlreadyDecidedTicket_IsNot200_AndNotAuditedAsDenied(HitLApprovalStatus status)
    {
        // SEC-1621-6: a rejection that was not carried out is never recorded as a denial and never answered 200.
        OwnTicket("T-1");
        _hitl.Tickets["T-1"] = Ticket("T-1", Tenant) with { Status = status, ApproverSid = "S-1-5-21-OTHER", RejectionReason = "earlier" };
        var context = Context("GovernanceAdmin", """{"action":"REJECT","reason":"again"}""");

        var (code, body) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        code.ShouldBe(StatusCodes.Status409Conflict);
        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
        body.ShouldNotContain("S-1-5-21-OTHER");
        body.ShouldNotContain("earlier");
    }

    [Fact]
    public async Task Reject_Contended_Returns409WithRetryAfter_AndNotAuditedAsDenied()
    {
        // SEC-1621-6
        OwnTicket("T-1");
        _hitl.ForcedOutcome = HitLDecisionOutcome.Contended;
        var context = Context("GovernanceAdmin", """{"action":"REJECT"}""");

        var (code, _) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        code.ShouldBe(StatusCodes.Status409Conflict);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("1");
        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
    }

    [Fact]
    public async Task Reject_VanishedTicket_Returns404_AndNotAuditedAsDenied()
    {
        // SEC-1621-6
        OwnTicket("T-1");
        _hitl.ForcedOutcome = HitLDecisionOutcome.NotFound;
        var context = Context("GovernanceAdmin", """{"action":"REJECT"}""");

        var (code, _) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        code.ShouldBe(StatusCodes.Status404NotFound);
        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
    }

    [Fact]
    public async Task Reject_AuditTypeConsentDenied_OnlyAfterGate()
    {
        // SEC-1621-6: a refused or malformed request is never recorded under the REJECT type.
        OwnTicket("T-1", owned: false);
        var denied = Context("GovernanceAdmin", """{"action":"REJECT"}""");
        await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", denied, _hitl, _options), denied);
        denied.Features.Get<AuditContext>()!.EventType.ShouldBeNull();

        OwnTicket("T-1");
        var malformed = Context("GovernanceAdmin", """{"action":"reject"}""");
        await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", malformed, _hitl, _options), malformed);
        malformed.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
    }

    [Fact]
    public async Task TotpCode_NeverInAuditOrResponse()
    {
        // SEC-1621-4
        OwnTicket("T-1");
        _hitl.FailApprovals = true;
        var context = Context("GovernanceAdmin", $$"""{"action":"APPROVE","totpCode":"{{Totp}}"}""");

        var (_, body) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        body.ShouldNotContain(Totp);
        context.Features.Get<AuditContext>()!.AdditionalDetails.Values
            .Select(v => v?.ToString() ?? string.Empty).ShouldAllBe(v => !v.Contains(Totp));
    }

    [Theory]
    [InlineData("""{"action":"approve-Sentinel-7f3a"}""")]
    [InlineData("""{"action":"1"}""")]
    [InlineData("""{}""")]
    [InlineData("")]
    public async Task InvalidAction_Response_DoesNotEchoInput(string body)
    {
        OwnTicket("T-1");
        var context = Context("GovernanceAdmin", body);

        var (status, response) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        response.ShouldNotContain("Sentinel-7f3a");
        response.ShouldContain("BAD_REQUEST");
    }

    [Theory]
    [InlineData("""{"action":"APPROVE","extra":true}""")]
    [InlineData("""{"action":"APPROVE","totpCode":"12ab56"}""")]
    [InlineData("""{"action":"APPROVE","totpCode":"12345678901"}""")]
    public async Task UnknownBodyMember_Returns400(string body)
    {
        OwnTicket("T-1");
        var context = Context("GovernanceAdmin", body);

        var (status, _) = await ExecuteAsync(await HitLEndpoints.DecideTicketAsync("T-1", context, _hitl, _options), context);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        _hitl.Approvals.ShouldBeEmpty();
    }

    [Fact]
    public void OldRoutes_AreNotRegistered()
    {
        var services = new ServiceCollection().AddRouting().AddLogging().AddAuthorization().AddSingleton<IHitLStepUpApprovalService>(_hitl).AddSingleton(_options).BuildServiceProvider();
        var builder = new TestRouteBuilder(services);
        builder.MapHitLEndpoints();

        var routes = builder.DataSources.SelectMany(ds => ds.Endpoints).OfType<RouteEndpoint>().Select(e => e.RoutePattern.RawText).ToList();

        routes.ShouldContain("/api/v1/governance/hitl/tickets/{ticketId}/decision");
        routes.ShouldNotContain("/api/v1/governance/hitl/approve");
        routes.ShouldNotContain("/api/v1/governance/hitl/reject");
        routes.ShouldNotContain("/api/v1/governance/hitl/tickets/{ticketId}/approve");
    }

    private sealed class FakeOwnership : IContainerOwnership
    {
        public bool Owned { get; set; }

        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            Task.FromResult(Owned);
    }

    private sealed class FakeHitL : IHitLStepUpApprovalService
    {
        public Dictionary<string, HitLApprovalTicket?> Tickets { get; } = [];

        public List<(string Id, string? Totp)> Approvals { get; } = [];

        public List<(string Id, string? Reason)> Rejections { get; } = [];

        public int TicketLookups { get; private set; }

        public bool FailApprovals { get; set; }

        public HitLDecisionOutcome? ForcedOutcome { get; set; }

        public Task<HitLApprovalResult> RequestStepUpApprovalAsync(string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, CancellationToken ct = default) =>
            ApproveStepUpRequestAsync(approvalId, approver, null, ct);

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? totpCode, CancellationToken ct = default)
        {
            Approvals.Add((approvalId, totpCode));
            return Task.FromResult(new HitLApprovalResult(!FailApprovals, Tickets[approvalId]!, FailApprovals ? "The code is not valid." : null));
        }

        public Task<HitLApprovalResult> RejectStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? reason = null, CancellationToken ct = default)
        {
            Rejections.Add((approvalId, reason));
            var ticket = Tickets[approvalId]!;
            if (ForcedOutcome is { } forced)
            {
                return Task.FromResult(new HitLApprovalResult(false, ticket, null, forced));
            }

            if (ticket.Status != HitLApprovalStatus.Pending)
            {
                return Task.FromResult(new HitLApprovalResult(false, ticket, $"Ticket is already in status '{ticket.Status}'. Cannot reject.", HitLDecisionOutcome.AlreadyDecided));
            }

            // Like the service: a rejection answers with the Rejected ticket and the rejection reason as message.
            var rejected = ticket with { Status = HitLApprovalStatus.Rejected, ApproverSid = approver.ApproverSid, RejectionReason = reason ?? "Rejected by data steward." };
            Tickets[approvalId] = rejected;
            return Task.FromResult(new HitLApprovalResult(false, rejected, rejected.RejectionReason, HitLDecisionOutcome.Applied));
        }

        public Task<HitLApprovalTicket?> GetTicketAsync(string approvalId, CancellationToken ct = default)
        {
            TicketLookups++;
            return Task.FromResult(Tickets.GetValueOrDefault(approvalId));
        }

        public IReadOnlyList<HitLApprovalTicket> GetPendingTickets(string? tenantId = null) => [];
    }

    private sealed class TestRouteBuilder(IServiceProvider services) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider { get; } = services;

        public ICollection<EndpointDataSource> DataSources { get; } = [];

        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
    }
}
