namespace Autheris.Tests.Unit.Api.ApprovalInbox;

using System.Security.Claims;
using Autheris.Api.Endpoints.Approvals;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Governance.Declarative;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Identity;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance.Declarative;
using Autheris.Tests.Unit.Governance.Requests;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Api.ApprovalInbox.InboxTestSupport;

/// <summary>Shared builders of the per-source inbox tests.</summary>
internal static class SourceTestSupport
{
    public static DefaultHttpContext Http(IServiceCollection services, string sid, string role, string tenant = InboxTestSupport.Tenant, params Claim[] extra)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, sid),
            new(ClaimTypes.PrimarySid, sid),
            new("sub", sid),
            new("oid", sid),
            new("tenant_id", tenant),
            new(ClaimTypes.Role, role),
            new("roles", role),
        };
        claims.AddRange(extra);
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
        var ctx = new DefaultHttpContext { User = principal, RequestServices = services.AddLogging().BuildServiceProvider() };
        ctx.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal, new TenantId(tenant)) with { GroupResolutionStatus = GroupResolutionStatus.Complete };
        return ctx;
    }
}

[Trait("Category", "Security")]
public sealed class HitLInboxSourceTests
{
    private const string Sid = "S-1-5-21-STEWARD";
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private static readonly TableIdentifier Payroll = new("hr", "dbo", "payroll");

    private static HitLApprovalTicket Ticket(string id, string tenant, TableIdentifier table, int ageMinutes = 0) =>
        new(id, "query_table", tenant, "user-alice", table, null, T0.AddMinutes(-ageMinutes), T0.AddHours(1), HitLApprovalStatus.Pending);

    private static (DefaultHttpContext Context, FakeHitL Hitl, FakeOwnership Ownership) Build(string role, bool enabled = true, params string[] owned)
    {
        var hitl = new FakeHitL();
        var ownership = new FakeOwnership([.. owned]);
        var services = new ServiceCollection()
            .AddSingleton<IHitLStepUpApprovalService>(hitl)
            .AddSingleton<IContainerOwnership>(ownership)
            .AddSingleton<IOptions<GatewayOptions>>(Options.Create(new GatewayOptions { HitLStepUp = new HitLStepUpOptions { Enabled = enabled } }));
        return (SourceTestSupport.Http(services, Sid, role), hitl, ownership);
    }

    [Fact]
    public async Task NeverQueriesAllTenants_PassesOwnTenant()
    {
        // SEC-1621-10: the service treats a null or empty tenant as "all tenants"; the source must always pass the caller's own.
        var (ctx, hitl, _) = Build("GovernanceAdmin", true, "sales.dbo.orders");
        hitl.All.Add(Ticket("own", InboxTestSupport.Tenant, Orders));
        hitl.All.Add(Ticket("foreign", "tenant-b", Orders));

        var result = await new HitLInboxSource().ListAsync(ctx, 500, CancellationToken.None);

        hitl.QueriedTenants.ShouldBe([InboxTestSupport.Tenant]);
        result.Items.Select(i => i.Id).ShouldBe(["own"]);
    }

    [Fact]
    public async Task TableApprover_SeesOnlyOwnedTables_NeverForeignTenant()
    {
        var (ctx, hitl, ownership) = Build("GovernanceAdmin", true, "sales.dbo.orders");
        hitl.All.Add(Ticket("t-orders-1", InboxTestSupport.Tenant, Orders, 1));
        hitl.All.Add(Ticket("t-orders-2", InboxTestSupport.Tenant, Orders, 2));
        hitl.All.Add(Ticket("t-payroll", InboxTestSupport.Tenant, Payroll, 3));
        hitl.All.Add(Ticket("t-foreign", "tenant-b", Orders, 0));

        var result = await new HitLInboxSource().ListAsync(ctx, 500, CancellationToken.None);

        result.Items.Select(i => i.Id).ShouldBe(["t-orders-1", "t-orders-2"]);
        result.Items.ShouldAllBe(i => i.Kind == "HITL_TICKET" && i.Links.Decision.EndsWith("/decision", StringComparison.Ordinal));
        result.Truncated.ShouldBeFalse();
        // one ownership question per table, however many tickets target it
        ownership.Asked.Count(t => t == "sales.dbo.orders").ShouldBe(1);
        ownership.Asked.Count(t => t == "hr.dbo.payroll").ShouldBe(1);
    }

    [Fact]
    public async Task NonApprover_DisabledFeature_AreEmpty_WithoutQueryingTickets()
    {
        var (consumer, hitl, _) = Build("Consumer", true, "sales.dbo.orders");
        hitl.All.Add(Ticket("t-1", InboxTestSupport.Tenant, Orders));
        (await new HitLInboxSource().ListAsync(consumer, 500, CancellationToken.None)).Items.ShouldBeEmpty();
        hitl.QueriedTenants.ShouldBeEmpty();

        var (disabled, hitl2, _) = Build("GovernanceAdmin", false, "sales.dbo.orders");
        hitl2.All.Add(Ticket("t-1", InboxTestSupport.Tenant, Orders));
        (await new HitLInboxSource().ListAsync(disabled, 500, CancellationToken.None)).Items.ShouldBeEmpty();
        hitl2.QueriedTenants.ShouldBeEmpty();
    }

    [Fact]
    public async Task Cap_TruncatesAndReportsOnlyWhenAuthorizedItemsRemain()
    {
        var (ctx, hitl, _) = Build("GovernanceAdmin", true, "sales.dbo.orders");
        for (var i = 0; i < 4; i++)
        {
            hitl.All.Add(Ticket($"t-{i}", InboxTestSupport.Tenant, Orders, i));
        }

        var capped = await new HitLInboxSource().ListAsync(ctx, 3, CancellationToken.None);
        capped.Items.Count.ShouldBe(3);
        capped.Truncated.ShouldBeTrue();

        var (hidden, hiddenHitl, _) = Build("GovernanceAdmin", true);
        for (var i = 0; i < 4; i++)
        {
            hiddenHitl.All.Add(Ticket($"t-{i}", InboxTestSupport.Tenant, Payroll, i));
        }

        var none = await new HitLInboxSource().ListAsync(hidden, 3, CancellationToken.None);
        none.Items.ShouldBeEmpty();
        none.Truncated.ShouldBeFalse();
    }

    private sealed class FakeOwnership(HashSet<string> owned) : IContainerOwnership
    {
        public List<string> Asked { get; } = [];

        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default)
        {
            Asked.Add(table.ToString());
            return Task.FromResult(owned.Contains(table.ToString()));
        }
    }

    private sealed class FakeHitL : IHitLStepUpApprovalService
    {
        public List<HitLApprovalTicket> All { get; } = [];

        public List<string?> QueriedTenants { get; } = [];

        public Task<HitLApprovalResult> RequestStepUpApprovalAsync(string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? totpCode, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<HitLApprovalResult> RejectStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? reason = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<HitLApprovalTicket?> GetTicketAsync(string approvalId, CancellationToken ct = default) =>
            Task.FromResult(All.FirstOrDefault(t => t.ApprovalId == approvalId));

        // Like the real service: a null or empty tenant means every tenant.
        public IReadOnlyList<HitLApprovalTicket> GetPendingTickets(string? tenantId = null)
        {
            QueriedTenants.Add(tenantId);
            return All.Where(t => string.IsNullOrWhiteSpace(tenantId) || string.Equals(t.TenantId, tenantId, StringComparison.OrdinalIgnoreCase)).ToList();
        }
    }
}

[Trait("Category", "Security")]
public sealed class ClassificationInboxSourceTests
{
    private static readonly TenantId TenantA = new(InboxTestSupport.Tenant);
    private static readonly TenantId TenantB = new("tenant-b");

    private static TableClassificationProposal Proposal(TenantId tenant, string table, string? owner = null, int ageMinutes = 0) =>
        new(Guid.NewGuid(), new TableIdentifier("sales", "dbo", table), owner, "PENDING_OWNER_REVIEW", [], T0.AddMinutes(-ageMinutes), TenantId: tenant);

    private static (DefaultHttpContext Context, InMemoryClassificationProposalStore Store) Build(string role)
    {
        var store = new InMemoryClassificationProposalStore();
        var services = new ServiceCollection().AddSingleton<IClassificationProposalStore>(store);
        return (SourceTestSupport.Http(services, "S-1-5-21-REVIEWER", role), store);
    }

    [Fact]
    public async Task NonReviewerItems_Excluded()
    {
        var (consumer, store) = Build("Consumer");
        await store.SaveProposalAsync(Proposal(TenantA, "orders", "S-1-5-21-SOMEONE-ELSE"));

        var result = await new ClassificationInboxSource().ListAsync(consumer, 500, CancellationToken.None);

        result.Items.ShouldBeEmpty();
        result.Truncated.ShouldBeFalse();
    }

    [Fact]
    public async Task GovernanceReviewer_SeesOwnTenantNewestFirst_NeverForeign()
    {
        var (admin, store) = Build("GovernanceAdmin");
        var older = Proposal(TenantA, "orders", null, 10);
        var newer = Proposal(TenantA, "invoices", null, 1);
        await store.SaveProposalAsync(older);
        await store.SaveProposalAsync(newer);
        await store.SaveProposalAsync(Proposal(TenantB, "payroll"));

        var result = await new ClassificationInboxSource().ListAsync(admin, 500, CancellationToken.None);

        result.Items.Select(i => i.Id).ShouldBe([newer.ProposalId.ToString("D"), older.ProposalId.ToString("D")]);
        result.Items[0].Links.Decision.ShouldBe($"/api/v1/governance/classification/proposals/{newer.ProposalId:D}/decision");
        result.Items[0].Target.ShouldBe("sales.dbo.invoices");
    }
}

[Trait("Category", "Security")]
public sealed class ManifestInboxSourceTests
{
    private static readonly TenantId TenantA = new(InboxTestSupport.Tenant);
    private const string Admin = "S-1-5-21-DG-ADMIN";

    private static ManifestProposal Pending(string submitter, TenantId tenant, string scope, DateTimeOffset? submittedAt = null) => new()
    {
        Id = Guid.NewGuid(),
        TenantId = tenant,
        ScopeName = scope,
        SubmittedBy = new Sid(submitter),
        SubmittedAt = submittedAt ?? T0,
        ManifestJson = "{\"secret\":\"manifest-body\"}",
        DiffJson = "[{\"secret\":\"diff-body\"}]",
        StateHash = new string('a', 64),
        Status = ManifestProposalStatus.Pending,
        ExpiresAt = DateTimeOffset.UtcNow.AddDays(30)
    };

    private static async Task<(DefaultHttpContext Context, InMemoryManifestProposalRepository Repo)> BuildAsync(string role)
    {
        var repo = new InMemoryManifestProposalRepository();
        var service = new ManifestProposalService(new NoPlanner(), repo, new InMemoryAuditWriter());
        var ctx = SourceTestSupport.Http(new ServiceCollection().AddSingleton(service), Admin, role);
        await Task.CompletedTask;
        return (ctx, repo);
    }

    [Fact]
    public async Task NonGovernanceAdmin_Empty_OwnSubmissionsExcluded()
    {
        var (it, itRepo) = await BuildAsync("TenantAdmin");
        await itRepo.CreateAsync(Pending("S-1-5-21-IT", TenantA, "a"));
        (await new ManifestInboxSource().ListAsync(it, 500, CancellationToken.None)).Items.ShouldBeEmpty();

        var (dg, dgRepo) = await BuildAsync("GovernanceAdmin");
        var foreign = Pending("S-1-5-21-IT", TenantA, "theirs");
        await dgRepo.CreateAsync(foreign);
        await dgRepo.CreateAsync(Pending(Admin, TenantA, "mine"));
        await dgRepo.CreateAsync(Pending("S-1-5-21-IT", new TenantId("tenant-b"), "other-tenant"));

        var result = await new ManifestInboxSource().ListAsync(dg, 500, CancellationToken.None);

        var item = result.Items.ShouldHaveSingleItem();
        item.Id.ShouldBe(foreign.Id.ToString("D"));
        item.Target.ShouldBe("theirs");
        item.Links.Decision.ShouldBe($"/api/v1/governance/consent-manifests/proposals/{foreign.Id:D}/decision");
        System.Text.Json.JsonSerializer.Serialize(item).ShouldNotContain("body");
    }

    [Fact]
    public async Task FullPageWithOwnSubmission_StillReportsTruncated()
    {
        // 500 visible rows of which one is the caller's own submission, plus a 501st row: more exist, so the kind is truncated.
        var (dg, repo) = await BuildAsync("GovernanceAdmin");
        for (var i = 0; i < 500; i++)
        {
            await repo.CreateAsync(Pending(i == 0 ? Admin : "S-1-5-21-IT", TenantA, $"scope-{i}", T0.AddMinutes(-i)));
        }

        await repo.CreateAsync(Pending("S-1-5-21-IT", TenantA, "scope-extra", T0.AddDays(-1)));

        var result = await new ManifestInboxSource().ListAsync(dg, 500, CancellationToken.None);

        result.Truncated.ShouldBeTrue();
        result.Items.Count.ShouldBe(500);
    }

    private sealed class NoPlanner : IDeclarativeManifestPlanner
    {
        public Task<DeclarativeManifestPlan> ValidateAndDiffAsync(System.Security.Claims.ClaimsPrincipal caller, DeclarativeConsentManifest manifest, SecurityPrincipalContext? callerContext = null, DeclarativePruneMode pruneMode = DeclarativePruneMode.False, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<DeclarativeManifestPlan> ValidateProposalAsync(System.Security.Claims.ClaimsPrincipal caller, DeclarativeConsentManifest manifest, SecurityPrincipalContext? callerContext = null, DeclarativePruneMode pruneMode = DeclarativePruneMode.False, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<DeclarativeApplyResult> ApplyAsync(DeclarativeManifestPlan plan, System.Security.Claims.ClaimsPrincipal caller, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

[Trait("Category", "Security")]
public sealed class DbtInboxSourceTests
{
    private static DbtMetadataProposal Proposal(string table, int ageMinutes) =>
        new(Guid.NewGuid(), new TableIdentifier("sales", "dbo", table), "email", "MASK_EMAIL", "HIGH", null, "pii", DbtProposalStatus.PendingReview, T0.AddMinutes(-ageMinutes));

    private static DefaultHttpContext Build(string role, params DbtMetadataProposal[] proposals)
    {
        var repo = new Autheris.Infrastructure.Persistence.InMemoryDbtProposalRepository();
        foreach (var proposal in proposals)
        {
            repo.AddProposalAsync(proposal).GetAwaiter().GetResult();
        }

        return SourceTestSupport.Http(new ServiceCollection().AddSingleton<IDbtProposalRepository>(repo), "S-1-5-21-ROOT", role);
    }

    [Fact]
    public async Task NonClusterAdmin_Skipped()
    {
        var steward = Build("GovernanceAdmin", Proposal("orders", 1));

        var result = await new DbtInboxSource().ListAsync(steward, 500, CancellationToken.None);

        result.Items.ShouldBeEmpty();
        result.Truncated.ShouldBeFalse();
    }

    [Fact]
    public async Task ClusterAdmin_SeesPendingProposals_TableOnly()
    {
        var admin = Build("ClusterAdmin", Proposal("orders", 5), Proposal("invoices", 1));

        var result = await new DbtInboxSource().ListAsync(admin, 500, CancellationToken.None);

        result.Items.Select(i => i.Target).ShouldBe(["sales.dbo.invoices", "sales.dbo.orders"]);
        result.Items.ShouldAllBe(i => i.Kind == "DBT_PROPOSAL" && i.Links.Decision.StartsWith("/api/v1/integrations/dbt/proposals/", StringComparison.Ordinal));
        System.Text.Json.JsonSerializer.Serialize(result.Items).ShouldNotContain("email");
    }

    [Fact]
    public async Task MissingRepository_Skips()
    {
        var ctx = SourceTestSupport.Http(new ServiceCollection(), "S-1-5-21-ROOT", "ClusterAdmin");

        (await new DbtInboxSource().ListAsync(ctx, 500, CancellationToken.None)).Items.ShouldBeEmpty();
    }
}

[Trait("Category", "Security")]
public sealed class ConsentInboxSourceTests
{
    private static ConsentRequest Pending(string requester) => new()
    {
        Id = Guid.NewGuid(),
        TableId = Guid.NewGuid(),
        TableIdentifier = new TableIdentifier("sales", "dbo", "orders"),
        RequesterSid = new Sid(requester),
        RequestedGranteeType = GranteeType.User,
        RequestedGranteeRef = requester,
        BusinessJustification = "Need data access for quarterly reporting.",
        Status = "PENDING",
        RequestedAt = T0,
        RequestedValidFrom = T0,
        RequestedValidTo = T0.AddDays(30),
        TenantId = new TenantId(InboxTestSupport.Tenant),
        Version = 1,
        RequestKind = ConsentRequestKind.Data,
        GrantKind = PermissionGrantKind.Data
    };

    private static DefaultHttpContext Http(PermissionInboxService service, string sid, bool app = false, params Sid[] groups)
    {
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, sid), new("tenant_id", InboxTestSupport.Tenant) };
        if (app)
        {
            claims.Add(new Claim("idtyp", "app"));
            claims.Add(new Claim("azp", "client-1"));
        }

        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
        var ctx = new DefaultHttpContext
        {
            User = principal,
            RequestServices = new ServiceCollection().AddLogging().AddSingleton(service).BuildServiceProvider()
        };
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid(sid),
            TenantId = new TenantId(InboxTestSupport.Tenant),
            GroupSids = groups.ToHashSet(),
            GroupResolutionStatus = GroupResolutionStatus.Complete,
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
            Principal = principal
        };
        return ctx;
    }

    [Fact]
    public async Task OnlyCallerRequests()
    {
        var own = Pending("user:bob");
        var fixture = new PermissionInboxServiceTests.InboxFixture([own]);

        var owner = await new ConsentInboxSource().ListAsync(
            Http(fixture.Service, "user:owner", false, new Sid("group:S-1-5-21-SALES-OWNERS")), 500, CancellationToken.None);
        var stranger = await new ConsentInboxSource().ListAsync(Http(fixture.Service, "user:mallory"), 500, CancellationToken.None);

        owner.Items.ShouldHaveSingleItem().Id.ShouldBe(own.Id.ToString("D"));
        owner.Items[0].Links.Decision.ShouldBe($"/api/v1/consents/requests/{own.Id:D}/decision");
        stranger.Items.ShouldBeEmpty();
    }

    [Fact]
    public async Task ApplicationIdentity_HasNoInbox_WithoutQuerying()
    {
        var fixture = new PermissionInboxServiceTests.InboxFixture([Pending("user:bob")]);

        var result = await new ConsentInboxSource().ListAsync(Http(fixture.Service, "client-1", app: true), 500, CancellationToken.None);

        result.Items.ShouldBeEmpty();
        fixture.RequestPageQueries.ShouldBe(0);
    }

    [Fact]
    public async Task Cap_ReportsTruncatedWhenMoreAuthorizedRequestsExist()
    {
        var fixture = new PermissionInboxServiceTests.InboxFixture([Pending("user:a"), Pending("user:b"), Pending("user:c")]);

        var result = await new ConsentInboxSource().ListAsync(
            Http(fixture.Service, "user:owner", false, new Sid("group:S-1-5-21-SALES-OWNERS")), 2, CancellationToken.None);

        result.Items.Count.ShouldBe(2);
        result.Truncated.ShouldBeTrue();
    }
}
