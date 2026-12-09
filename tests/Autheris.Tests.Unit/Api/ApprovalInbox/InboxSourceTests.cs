namespace Autheris.Tests.Unit.Api.ApprovalInbox;

using System.Security.Claims;
using Autheris.Api.Endpoints.Approvals;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Infrastructure.Persistence;
using Autheris.Domain.Interfaces;
using NSubstitute;
using Autheris.Tests.Unit.TestSupport;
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
    public async Task OwnSubmissionsDoNotCrowdOutDecidable_TruncatedOnlyWhenMoreDecidable()
    {
        // 501 rows of which the newest is the caller's own submission: 500 decidable rows fill the page exactly, so nothing more is signalled.
        var (dg, repo) = await BuildAsync("GovernanceAdmin");
        for (var i = 0; i < 500; i++)
        {
            await repo.CreateAsync(Pending(i == 0 ? Admin : "S-1-5-21-IT", TenantA, $"scope-{i}", T0.AddMinutes(-i)));
        }

        await repo.CreateAsync(Pending("S-1-5-21-IT", TenantA, "scope-extra", T0.AddDays(-1)));

        var exact = await new ManifestInboxSource().ListAsync(dg, 500, CancellationToken.None);

        exact.Items.Count.ShouldBe(500);
        exact.Truncated.ShouldBeFalse();

        await repo.CreateAsync(Pending("S-1-5-21-IT", TenantA, "scope-more", T0.AddDays(-2)));

        var more = await new ManifestInboxSource().ListAsync(dg, 500, CancellationToken.None);

        more.Items.Count.ShouldBe(500);
        more.Truncated.ShouldBeTrue();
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

[Trait("Category", "Security")]
public sealed class ProfileAssignmentInboxSourceTests
{
    private const string Caller = "S-1-5-21-APPROVER";
    private const string Creator = "S-1-5-21-CREATOR";
    internal const string Grantee = "S-1-5-21-GRANTEE";
    internal static readonly TenantId TenantA = new(InboxTestSupport.Tenant);

    internal sealed class OwnerStub(bool isOwner) : IContainerOwnership
    {
        public int Asked { get; private set; }

        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default)
        {
            Asked++;
            return Task.FromResult(isOwner);
        }
    }

    internal static AccessProfileAssignment Pending(Guid id, string subject, AccessProfileSubjectType type = AccessProfileSubjectType.Group, string createdBy = Creator, int ageMinutes = 0) => new()
    {
        Id = id, Subject = subject, SubjectType = type, Status = AccessProfileAssignmentStatus.Pending, CreatedBy = createdBy,
        Justification = "secret justification text", AssignedAt = InboxTestSupport.T0.AddMinutes(-ageMinutes), ExpiresAt = InboxTestSupport.T0.AddDays(3)
    };

    internal static async Task<InMemoryAccessProfileRepository> SeedAsync(string profileId, TenantId tenant, string[] tables, params AccessProfileAssignment[] assignments)
    {
        var repo = new InMemoryAccessProfileRepository();
        await AddProfileAsync(repo, profileId, tenant, tables, assignments);
        return repo;
    }

    private static Task AddProfileAsync(InMemoryAccessProfileRepository repo, string profileId, TenantId tenant, string[] tables, params AccessProfileAssignment[] assignments) =>
        repo.UpsertProfileAsync(new AccessProfile
        {
            ProfileId = profileId, Name = "n", TenantId = tenant, MaskingMode = MaskingPolicyMode.Unmasked, TargetTables = [.. tables], Assignments = [.. assignments]
        });

    private static async Task<Guid> IdOfAsync(InMemoryAccessProfileRepository repo, string profileId, string subject) =>
        (await repo.GetProfileAsync(TenantA, profileId))!.Assignments.Single(a => a.Subject == subject).Id;

    private static DefaultHttpContext Build(IAccessProfileRepository repo, OwnerStub? owners = null, bool withTables = true, params Claim[] extra) =>
        BuildAs("GovernanceAdmin", repo, owners, withTables, extra);

    internal static DefaultHttpContext BuildAs(string role, IAccessProfileRepository repo, OwnerStub? owners = null, bool withTables = true, params Claim[] extra)
    {
        var services = new ServiceCollection().AddSingleton(repo);
        if (owners is not null && withTables)
        {
            var tables = Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(NSubstitute.Substitute.For<ITableMetadataRepository>());
            tables.StubAllTables([new TableMetadata
            {
                Identifier = new TableIdentifier("sales", "public", "orders"),
                Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "public", TableName = "orders" }
            }]);
            services.AddSingleton<IContainerOwnership>(owners).AddSingleton(tables);
        }

        return SourceTestSupport.Http(services, Caller, role, InboxTestSupport.Tenant, extra);
    }

    [Fact]
    public async Task ServicePrincipal_IsEmpty()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"], Pending(Guid.NewGuid(), "grp"));
        var ctx = Build(repo, null, true, new Claim("idtyp", "app"), new Claim("azp", "client-1"));

        var result = await new ProfileAssignmentInboxSource().ListAsync(ctx, 500, CancellationToken.None);

        result.Items.ShouldBeEmpty();
        result.Truncated.ShouldBeFalse();
    }

    [Fact]
    public async Task ExcludesCreatorAndGrantee()
    {
        var mine = Guid.NewGuid();
        var granted = Guid.NewGuid();
        var other = Guid.NewGuid();
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"],
            Pending(mine, "grp-a", createdBy: Caller), Pending(granted, Caller), Pending(other, "grp-b"));

        var result = await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 500, CancellationToken.None);

        result.Items.Select(i => i.Id).ShouldBe([InboxSourceLimits.Id(await IdOfAsync(repo, "p1", "grp-b"))]);
        result.Items.ShouldAllBe(i => i.Kind == "PROFILE_ASSIGNMENT");
    }

    [Fact]
    public async Task ExcludesNonOwnerForUnmaskedIndividual()
    {
        var id = Guid.NewGuid();
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"], Pending(id, Grantee, AccessProfileSubjectType.User));

        var denied = await new ProfileAssignmentInboxSource().ListAsync(Build(repo, new OwnerStub(false)), 500, CancellationToken.None);
        var allowed = await new ProfileAssignmentInboxSource().ListAsync(Build(repo, new OwnerStub(true)), 500, CancellationToken.None);

        denied.Items.ShouldBeEmpty();
        allowed.Items.Select(i => i.Id).ShouldBe([InboxSourceLimits.Id(await IdOfAsync(repo, "p1", Grantee))]);
    }

    [Fact]
    public async Task OwnershipUnavailable_ExcludesItem()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"], Pending(Guid.NewGuid(), Grantee, AccessProfileSubjectType.User), Pending(Guid.NewGuid(), "grp"));

        var result = await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 500, CancellationToken.None);

        // the unverifiable individual grant is not listed; the group mapping needs no data-owner proof
        result.Items.Count.ShouldBe(1);
    }

    [Fact]
    public async Task OwnerAnswer_IsCachedPerProfile()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"],
            Pending(Guid.NewGuid(), "u1", AccessProfileSubjectType.User), Pending(Guid.NewGuid(), "u2", AccessProfileSubjectType.User), Pending(Guid.NewGuid(), "u3", AccessProfileSubjectType.User));
        var owners = new OwnerStub(true);

        var result = await new ProfileAssignmentInboxSource().ListAsync(Build(repo, owners), 500, CancellationToken.None);

        result.Items.Count.ShouldBe(3);
        owners.Asked.ShouldBe(1);
    }

    [Fact]
    public async Task NeverCrossesTenant()
    {
        var repo = await SeedAsync("p1", new TenantId("tenant-b"), ["sales.public.orders"], Pending(Guid.NewGuid(), "grp"));

        (await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 500, CancellationToken.None)).Items.ShouldBeEmpty();
    }

    [Fact]
    public async Task StoreFailure_Propagates_503()
    {
        var repo = NSubstitute.Substitute.For<IAccessProfileRepository>();
        repo.ListPendingAssignmentsAsync(Arg.Any<TenantId>(), Arg.Any<int>(), Arg.Any<PendingAssignmentKey?>(), Arg.Any<CancellationToken>())
            .Returns<Task<PendingAccessProfileAssignmentPage>>(_ => throw new InvalidOperationException("store down"));

        await Should.ThrowAsync<InvalidOperationException>(() => new ProfileAssignmentInboxSource().ListAsync(Build(repo), 500, CancellationToken.None));
    }

    [Fact]
    public async Task CapAndHasMore()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"],
            Pending(Guid.NewGuid(), "g1", ageMinutes: 1), Pending(Guid.NewGuid(), "g2", ageMinutes: 2), Pending(Guid.NewGuid(), "g3", ageMinutes: 3));

        var capped = await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 2, CancellationToken.None);

        capped.Items.Count.ShouldBe(2);
        capped.Truncated.ShouldBeTrue();
        (await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 3, CancellationToken.None)).Truncated.ShouldBeFalse();
    }

    [Fact]
    public async Task ItemsCarryNoReasonOrFreeText()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"], Pending(Guid.NewGuid(), "grp-with-name") with { RejectReason = "private reason" });

        var result = await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 500, CancellationToken.None);

        var json = System.Text.Json.JsonSerializer.Serialize(result.Items);
        json.ShouldNotContain("secret justification text");
        json.ShouldNotContain("private reason");
        json.ShouldNotContain("grp-with-name");
        result.Items.Single().Target.ShouldBe("p1");
    }

    [Fact]
    public async Task LinksPointToDecisionRoute()
    {
        var id = Guid.NewGuid();
        var repo = await SeedAsync("p/1 x", TenantA, ["sales.public.orders"], Pending(id, "grp"));

        var item = (await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 500, CancellationToken.None)).Items.Single();

        item.Links.Decision.ShouldBe($"/api/v1/governance/access-profiles/p%2F1%20x/assignments/{InboxSourceLimits.Id(await IdOfAsync(repo, "p/1 x", "grp"))}/decision");
        item.Links.Self.ShouldBe("/api/v1/governance/access-profiles/p%2F1%20x");
    }

    private sealed class ThrowingOwner : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            throw new InvalidOperationException("ownership lookup failed");
    }

    private static AccessProfileAssignment[] Own(int count, int firstAgeMinutes) =>
        [.. Enumerable.Range(0, count).Select(i => Pending(Guid.NewGuid(), $"own-{i}", createdBy: Caller, ageMinutes: firstAgeMinutes + i))];

    private static AccessProfileAssignment[] Decidable(int count, int firstAgeMinutes) =>
        [.. Enumerable.Range(0, count).Select(i => Pending(Guid.NewGuid(), $"dec-{i}", ageMinutes: firstAgeMinutes + i))];

    private static IAccessProfileRepository Spy(InMemoryAccessProfileRepository inner)
    {
        var spy = NSubstitute.Substitute.For<IAccessProfileRepository>();
        spy.ListPendingAssignmentsAsync(Arg.Any<TenantId>(), Arg.Any<int>(), Arg.Any<PendingAssignmentKey?>(), Arg.Any<CancellationToken>())
            .Returns(ci => inner.ListPendingAssignmentsAsync(ci.ArgAt<TenantId>(0), ci.ArgAt<int>(1), ci.ArgAt<PendingAssignmentKey?>(2), ci.ArgAt<CancellationToken>(3)));
        return spy;
    }

    [Fact]
    public async Task FirstPageAllNonDecidable_DecidableRowsOnLaterPage_Appear()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"], [.. Own(500, 1), .. Decidable(3, 1000)]);

        var result = await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 500, CancellationToken.None);

        result.Items.Count.ShouldBe(3);
        result.Truncated.ShouldBeFalse();
    }

    [Fact]
    public async Task NonDecidableRows_NeverAppearInItemsOnAnyPage()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"], [.. Own(520, 1), .. Decidable(5, 1000)]);
        var ownIds = (await repo.GetProfileAsync(TenantA, "p1"))!.Assignments.Where(a => a.CreatedBy == Caller).Select(a => InboxSourceLimits.Id(a.Id)).ToHashSet(StringComparer.Ordinal);

        var result = await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 500, CancellationToken.None);

        result.Items.Count.ShouldBe(5);
        result.Items.ShouldAllBe(i => !ownIds.Contains(i.Id));
    }

    [Fact]
    public async Task AllCandidatesNonDecidable_EmptyAndNoMore()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"], Own(1200, 1));

        var result = await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 500, CancellationToken.None);

        result.Items.ShouldBeEmpty();
        result.Truncated.ShouldBeFalse();
    }

    [Fact]
    public async Task MoreDecidableThanCap_HasMoreTrue_ExactCap_HasMoreFalse()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"], [.. Own(600, 1), .. Decidable(3, 1000)]);

        var capped = await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 2, CancellationToken.None);
        var exact = await new ProfileAssignmentInboxSource().ListAsync(Build(repo), 3, CancellationToken.None);

        capped.Items.Count.ShouldBe(2);
        capped.Truncated.ShouldBeTrue();
        exact.Items.Count.ShouldBe(3);
        exact.Truncated.ShouldBeFalse();
    }

    [Fact]
    public async Task ScanCapHit_WithItems_HasMore_WithoutItems_NoMore()
    {
        var onlyOwn = await SeedAsync("p1", TenantA, ["sales.public.orders"], Own(2001, 1));
        var withItem = await SeedAsync("p1", TenantA, ["sales.public.orders"], [.. Decidable(1, 0), .. Own(2100, 1)]);

        var none = await new ProfileAssignmentInboxSource().ListAsync(Build(onlyOwn), 500, CancellationToken.None);
        var some = await new ProfileAssignmentInboxSource().ListAsync(Build(withItem), 500, CancellationToken.None);

        none.Items.ShouldBeEmpty();
        none.Truncated.ShouldBeFalse();
        some.Items.Count.ShouldBe(1);
        some.Truncated.ShouldBeTrue();
    }

    [Fact]
    public async Task PagingStopsAtScanCap_AtMostFiveStoreCalls()
    {
        var inner = await SeedAsync("p1", TenantA, ["sales.public.orders"], Own(3000, 1));
        var spy = Spy(inner);

        await new ProfileAssignmentInboxSource().ListAsync(Build(spy), 500, CancellationToken.None);

        await spy.Received(5).ListPendingAssignmentsAsync(TenantA, 500, Arg.Any<PendingAssignmentKey?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task PagesWithCursorOfLastRow_StopsWhenStoreHasNoMore()
    {
        var inner = await SeedAsync("p1", TenantA, ["sales.public.orders"], [.. Own(500, 1), .. Decidable(3, 1000)]);
        var first = await inner.ListPendingAssignmentsAsync(TenantA, 500);
        var last = first.Items[^1].Assignment;
        var seen = new List<PendingAssignmentKey?>();
        var spy = NSubstitute.Substitute.For<IAccessProfileRepository>();
        spy.ListPendingAssignmentsAsync(Arg.Any<TenantId>(), Arg.Any<int>(), Arg.Any<PendingAssignmentKey?>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                seen.Add(ci.ArgAt<PendingAssignmentKey?>(2));
                return inner.ListPendingAssignmentsAsync(ci.ArgAt<TenantId>(0), ci.ArgAt<int>(1), ci.ArgAt<PendingAssignmentKey?>(2), ci.ArgAt<CancellationToken>(3));
            });

        await new ProfileAssignmentInboxSource().ListAsync(Build(spy), 500, CancellationToken.None);

        seen.Count.ShouldBe(2);
        seen[0].ShouldBeNull();
        seen[1].ShouldBe(new PendingAssignmentKey(last.AssignedAt, last.Id));
    }

    [Fact]
    public async Task GateThrows_ItemIsNotListed()
    {
        var repo = await SeedAsync("p1", TenantA, ["sales.public.orders"], Pending(Guid.NewGuid(), Grantee, AccessProfileSubjectType.User));
        var owners = new ThrowingOwner();
        var services = new ServiceCollection().AddSingleton<IAccessProfileRepository>(repo);
        var tables = Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(NSubstitute.Substitute.For<ITableMetadataRepository>());
        tables.StubAllTables([new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "public", "orders"),
            Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "public", TableName = "orders" }
        }]);
        services.AddSingleton<IContainerOwnership>(owners).AddSingleton(tables);
        var ctx = SourceTestSupport.Http(services, Caller, "GovernanceAdmin", InboxTestSupport.Tenant);

        // The gate cannot decide: the request fails closed and no item is ever returned unchecked.
        await Should.ThrowAsync<InvalidOperationException>(() => new ProfileAssignmentInboxSource().ListAsync(ctx, 500, CancellationToken.None));
    }
}
