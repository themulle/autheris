namespace Autheris.Tests.Unit.Api;

using System.Security.Claims;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>Decision sub-resource of a classification proposal: one reviewer gate for both actions, before the body is read.</summary>
[Trait("Category", "Security")]
public sealed class ClassificationDecisionEndpointTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly TableIdentifier Table = new("crm", "public", "customers");

    private readonly InMemoryClassificationProposalStore _store = new();
    private readonly RecordingStateMachine _stateMachine = new();

    private async Task<TableClassificationProposal> SeedAsync(TenantId tenant, string? ownerSid = "S-1-5-21-OWNER")
    {
        var proposal = new TableClassificationProposal(
            Guid.NewGuid(),
            Table,
            ownerSid,
            "PENDING_OWNER_REVIEW",
            [new ColumnClassificationProposal("email", "varchar(255)", "L2_INTERNAL", 2, "EMAIL", "EMAIL_DOMAIN_RETAIN", 0.95, false)],
            DateTimeOffset.UtcNow,
            TenantId: tenant);
        await _store.SaveProposalAsync(proposal);
        return proposal;
    }

    private static DefaultHttpContext Context(string sid, TenantId tenant, string role, string body)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim("tenant_id", tenant.Value),
            new Claim(ClaimTypes.Role, role)
        ], "Bearer"));
        var context = new DefaultHttpContext
        {
            User = principal,
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
            TraceIdentifier = "fixed-trace"
        };
        context.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal, tenant);
        context.Items[SecurityPrincipalContext.TenantIdItemKey] = tenant;
        context.Request.Path = "/api/v1/governance/classification/proposals/decision";
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Response.Body = new MemoryStream();
        return context;
    }

    private async Task<(int Status, string Body)> DecideAsync(Guid id, HttpContext context)
    {
        var result = await GovernanceClassificationEndpoints.DecideProposalAsync(id, context, _store, _stateMachine);
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, await new StreamReader(context.Response.Body).ReadToEndAsync());
    }

    [Theory]
    [InlineData("""{"action":"APPROVE"}""")]
    [InlineData("""{"action":"REJECT","reason":"no"}""")]
    [InlineData("""{"action":"bogus"}""")]
    public async Task Reject_NonReviewer_Forbidden_SameAsApprove(string body)
    {
        // SEC-1621-1/2: an in-tenant non-reviewer gets 403 for every action, including an invalid one.
        var proposal = await SeedAsync(TenantA);
        var context = Context("S-1-5-21-CONSUMER", TenantA, "Consumer", body);

        var (status, _) = await DecideAsync(proposal.ProposalId, context);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        _stateMachine.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task ForeignTenantProposal_Equals_Unknown()
    {
        // SEC-1621-7
        var proposal = await SeedAsync(TenantA);
        var foreign = await DecideAsync(proposal.ProposalId, Context("S-1-5-21-ADMIN-B", TenantB, "GovernanceAdmin", """{"action":"REJECT"}"""));
        var unknown = await DecideAsync(Guid.NewGuid(), Context("S-1-5-21-ADMIN-B", TenantB, "GovernanceAdmin", """{"action":"REJECT"}"""));

        foreign.ShouldBe(unknown);
        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Theory]
    [InlineData("""{"action":"APPROVE","proposal":{"status":"CLASSIFIED"}}""")]
    [InlineData("""{"action":"APPROVE","reviewerSid":"S-1-5-21-SOMEONE-ELSE"}""")]
    [InlineData("""{"action":"APPROVE","reviewerRole":"DATA_OWNER"}""")]
    [InlineData("""{"action":"REJECT","reviewerSid":"S-1-5-21-SOMEONE-ELSE"}""")]
    public async Task ClientProposalOrReviewerSidMismatch_Returns400(string body)
    {
        var proposal = await SeedAsync(TenantA);

        var (status, _) = await DecideAsync(proposal.ProposalId, Context("S-1-5-21-ADMIN-A", TenantA, "GovernanceAdmin", body));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        (await _store.GetProposalByIdAsync(proposal.ProposalId, TenantA))!.Status.ShouldBe("PENDING_OWNER_REVIEW");
    }

    [Theory]
    [InlineData("""{"action":"approve-Sentinel-7f3a"}""")]
    [InlineData("""{"columnDecisions":[]}""")]
    [InlineData("")]
    public async Task InvalidAction_AfterGate_Returns400WithoutEcho(string body)
    {
        var proposal = await SeedAsync(TenantA);

        var (status, response) = await DecideAsync(proposal.ProposalId, Context("S-1-5-21-ADMIN-A", TenantA, "GovernanceAdmin", body));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        response.ShouldNotContain("Sentinel-7f3a");
    }

    [Theory]
    [InlineData("""{"action":"REJECT"}""")]
    [InlineData("""{"action":"REJECT","reason":"  "}""")]
    public async Task Reject_WithoutReasonOrComment_Returns400_NothingDecided(string body)
    {
        var proposal = await SeedAsync(TenantA);

        var (status, response) = await DecideAsync(proposal.ProposalId, Context("S-1-5-21-ADMIN-A", TenantA, "GovernanceAdmin", body));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        _stateMachine.Requests.ShouldBeEmpty();
        response.ShouldNotContain("  ");
    }

    [Fact]
    public async Task Reject_WhitespaceReason_WithOverallComment_UsesTheComment()
    {
        var proposal = await SeedAsync(TenantA);

        var (status, _) = await DecideAsync(proposal.ProposalId, Context("S-1-5-21-ADMIN-A", TenantA, "GovernanceAdmin", """{"action":"REJECT","reason":"  ","overallComment":"fine"}"""));

        status.ShouldBe(StatusCodes.Status200OK);
        _stateMachine.Requests.ShouldHaveSingleItem().OverallComment.ShouldBe("fine");
    }

    [Fact]
    public async Task Reject_ByGovernanceMember_SendsRejectWithReasonAsComment()
    {
        var proposal = await SeedAsync(TenantA);

        var (status, _) = await DecideAsync(proposal.ProposalId, Context("S-1-5-21-ADMIN-A", TenantA, "GovernanceAdmin", """{"action":"REJECT","reason":"no","columnDecisions":[]}"""));

        status.ShouldBe(StatusCodes.Status200OK);
        var request = _stateMachine.Requests.ShouldHaveSingleItem();
        request.Action.ShouldBe("REJECT");
        request.OverallComment.ShouldBe("no");
        request.ColumnDecisions.ShouldBeEmpty();
    }

    [Fact]
    public async Task Approve_ByGovernanceMember_SendsApproveWithComment()
    {
        var proposal = await SeedAsync(TenantA);

        var (status, _) = await DecideAsync(proposal.ProposalId, Context("S-1-5-21-ADMIN-A", TenantA, "GovernanceAdmin", """{"action":"APPROVE","overallComment":"fine"}"""));

        status.ShouldBe(StatusCodes.Status200OK);
        var request = _stateMachine.Requests.ShouldHaveSingleItem();
        request.Action.ShouldBe("APPROVE");
        request.OverallComment.ShouldBe("fine");
    }

    private sealed class RecordingStateMachine : IClassificationWorkflowStateMachine
    {
        public List<TableClassificationApprovalRequest> Requests { get; } = [];

        public bool CanZeroTouchAutoApprove(TableClassificationProposal proposal) => false;

        public ValueTask<TableClassificationApprovalResult> TransitionAsync(
            TableClassificationProposal proposal,
            TableClassificationApprovalRequest request,
            CancellationToken ct = default)
        {
            Requests.Add(request);
            return ValueTask.FromResult(new TableClassificationApprovalResult(Success: true, NewStatus: "REJECTED", Message: "ok"));
        }
    }
}
