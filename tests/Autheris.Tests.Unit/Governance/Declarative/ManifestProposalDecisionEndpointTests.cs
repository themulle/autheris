using System.Security.Claims;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Declarative;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Declarative;

/// <summary>Decision sub-resource of a manifest proposal: role gate before the body, submitter refusal on APPROVE only, audit type on REJECT.</summary>
[Trait("Category", "Security")]
public sealed class ManifestProposalDecisionEndpointTests
{
    private const string Tenant = "tenant-a";
    private static readonly DateTimeOffset ValidUntil = new(DateTimeOffset.UtcNow.AddDays(30).UtcDateTime.Date, TimeSpan.Zero);

    private readonly FakeConsentRepository _consents = new();
    private readonly InMemoryManifestProposalRepository _proposals = new();

    private static ClaimsPrincipal Principal(string sid, params string[] roles) => new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim("tenant_id", Tenant),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker(),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete),
            .. roles.Select(r => new Claim(ClaimTypes.Role, r))
        ], "Bearer"));

    private static DefaultHttpContext Context(ClaimsPrincipal principal, string body)
    {
        var context = new DefaultHttpContext
        {
            User = principal,
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
            TraceIdentifier = "fixed-trace"
        };
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Request.ContentType = "application/json";
        context.Response.Body = new MemoryStream();
        context.Features.Set(new AuditContext());
        context.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId(Tenant);
        context.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: new TenantId(Tenant));
        return context;
    }

    private ManifestProposalService Service()
    {
        var tables = new InMemoryTableMetadataRepository(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid() },
            Identifier = new TableIdentifier("default", "sales", "orders"),
            Columns = [new TableColumn { ColumnName = "id" }]
        });
        var apply = new DeclarativeConsentApplyService(tables, _consents, new InMemoryAuditLogRepository());
        return new ManifestProposalService(apply, _proposals, new InMemoryAuditWriter());
    }

    private static async Task<(int Status, string Body)> ExecuteAsync(IResult result, HttpContext context)
    {
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, await new StreamReader(context.Response.Body).ReadToEndAsync());
    }

    private static DeclarativeConsentManifest Manifest() => new("1",
        [new DeclarativeConsentPolicy("default", "sales", "orders", "Group", "S-1-5-21-GROUP-A", "Allow",
            Description: "quarterly analytics access", ValidUntil: ValidUntil)],
        Name: "analytics");

    private async Task<Guid> SubmitAsync(ManifestProposalService proposals, ClaimsPrincipal submitter) =>
        (await proposals.SubmitAsync(submitter, Manifest(), ct: CancellationToken.None)).Id;

    [Fact]
    public async Task Reject_Requires_GovernanceAdmin_ItAdminForbidden()
    {
        var proposals = Service();
        var id = await SubmitAsync(proposals, Principal("S-1-5-21-IT", "TenantAdmin"));
        var context = Context(Principal("S-1-5-21-IT-2", "TenantAdmin"), """{"action":"REJECT"}""");

        var (status, _) = await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(context, id, proposals, CancellationToken.None), context);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        _proposals.All.Single().Status.ShouldBe(ManifestProposalStatus.Pending);
        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
    }

    [Fact]
    public async Task NonDecider_InvalidAction_Returns403Not400()
    {
        // SEC-1621-1
        var proposals = Service();
        var id = await SubmitAsync(proposals, Principal("S-1-5-21-IT", "TenantAdmin"));
        var context = Context(Principal("S-1-5-21-IT-2", "TenantAdmin"), """{"action":"approve"}""");

        var (status, _) = await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(context, id, proposals, CancellationToken.None), context);

        status.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task Approve_BySubmitter_Refused_Reject_BySubmitter_Allowed()
    {
        // SEC-1621-2: the submitter refusal stays on APPROVE; withdrawing one's own proposal stays possible.
        var proposals = Service();
        var submitter = Principal("S-1-5-21-DG-SUBMIT", "GovernanceAdmin");
        var id = await SubmitAsync(proposals, submitter);

        var approve = Context(submitter, """{"action":"APPROVE"}""");
        (await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(approve, id, proposals, CancellationToken.None), approve)).Status
            .ShouldBe(StatusCodes.Status403Forbidden);
        _proposals.All.Single().Status.ShouldBe(ManifestProposalStatus.Pending);

        var reject = Context(submitter, """{"action":"REJECT","reason":"withdrawn"}""");
        (await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(reject, id, proposals, CancellationToken.None), reject)).Status
            .ShouldBe(StatusCodes.Status200OK);
        _proposals.All.Single().Status.ShouldBe(ManifestProposalStatus.Rejected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Approve_Then_Reject_Returns409_SingleTerminalStatus()
    {
        // SEC-1621-8: the first decision wins; the second one is refused and leaves no rejection audit.
        var proposals = Service();
        var id = await SubmitAsync(proposals, Principal("S-1-5-21-IT", "TenantAdmin"));
        var approver = Principal("S-1-5-21-DG", "GovernanceAdmin");

        var approve = Context(approver, """{"action":"APPROVE"}""");
        (await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(approve, id, proposals, CancellationToken.None), approve)).Status
            .ShouldBe(StatusCodes.Status200OK);

        var reject = Context(approver, """{"action":"REJECT"}""");
        var (status, body) = await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(reject, id, proposals, CancellationToken.None), reject);

        status.ShouldBe(StatusCodes.Status409Conflict);
        body.ShouldContain("MANIFEST_PROPOSAL_CLOSED");
        _proposals.All.Single().Status.ShouldBe(ManifestProposalStatus.Confirmed);
        reject.Features.Get<AuditContext>()!.EventType.ShouldNotBe(AuditEventTypes.ManifestProposalRejected);
    }

    [Fact]
    public async Task Reject_AuditManifestProposalRejected()
    {
        var proposals = Service();
        var id = await SubmitAsync(proposals, Principal("S-1-5-21-IT", "TenantAdmin"));
        var context = Context(Principal("S-1-5-21-DG", "GovernanceAdmin"), """{"action":"REJECT"}""");

        await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(context, id, proposals, CancellationToken.None), context);

        context.Features.Get<AuditContext>()!.EventType.ShouldBe(AuditEventTypes.ManifestProposalRejected);
    }

    [Theory]
    [InlineData("""{"action":"Reject"}""")]
    [InlineData("""{"reason":"x"}""")]
    [InlineData("""{"action":"REJECT","unknown":1}""")]
    [InlineData("")]
    public async Task InvalidBody_Returns400_AuditTypeUntouched(string body)
    {
        var proposals = Service();
        var id = await SubmitAsync(proposals, Principal("S-1-5-21-IT", "TenantAdmin"));
        var context = Context(Principal("S-1-5-21-DG", "GovernanceAdmin"), body);

        var (status, _) = await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(context, id, proposals, CancellationToken.None), context);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
        _proposals.All.Single().Status.ShouldBe(ManifestProposalStatus.Pending);
    }

    [Fact]
    public async Task Foreign_Unknown_Identical_404()
    {
        // SEC-1621-7: another tenant's proposal looks exactly like an unknown id.
        var proposals = Service();
        var id = await SubmitAsync(proposals, Principal("S-1-5-21-IT", "TenantAdmin"));
        _proposals.All.Single().TenantId.ShouldBe(new TenantId(Tenant));

        var foreignPrincipal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-DG-B"),
            new Claim("tenant_id", "tenant-b"),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker(),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete),
            new Claim(ClaimTypes.Role, "GovernanceAdmin")
        ], "Bearer"));
        var foreign = Context(foreignPrincipal, """{"action":"REJECT"}""");
        foreign.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId("tenant-b");
        foreign.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(foreignPrincipal, overrideTenant: new TenantId("tenant-b"));
        var unknown = Context(foreignPrincipal, """{"action":"REJECT"}""");
        unknown.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId("tenant-b");
        unknown.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(foreignPrincipal, overrideTenant: new TenantId("tenant-b"));

        var a = await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(foreign, id, proposals, CancellationToken.None), foreign);
        var b = await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(unknown, Guid.NewGuid(), proposals, CancellationToken.None), unknown);

        a.ShouldBe(b);
        a.Status.ShouldBe(StatusCodes.Status404NotFound);
    }
}
