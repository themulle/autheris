namespace Autheris.Tests.Unit.Governance.Metadata;

using System.Security.Claims;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Common.Governance;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>The decision rules of metadata proposals: never by the submitter, bound to the state hash, expiring, first decision wins.</summary>
[Trait("Category", "Security")]
public sealed class MetadataProposalDecisionServiceTests
{
    private const string Submitter = "S-1-5-21-1000";
    private const string Approver = "S-1-5-21-2000";
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
    private static readonly string Hash = MetadataStateHash.Compute("PUBLIC", "orders");
    private static readonly string OtherHash = MetadataStateHash.Compute("INTERNAL", "orders");

    private static ClaimsPrincipal User(string sid, params string[] roles)
    {
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, sid), new("user_sid", sid) };
        claims.AddRange(roles.Select(r => new Claim(ClaimTypes.Role, r)));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    private static MetadataProposal Proposal(string id = "p1", DateTimeOffset? expires = null, string submittedBy = Submitter) =>
        new(id, null, "acme.sales.orders", "email", "PROTECTION_CLASS_LOWERED", "CONFIDENTIAL", "INTERNAL", Hash, MetadataProposalStatus.Pending, submittedBy, T0, expires ?? T0.AddDays(14));

    private static (InMemoryMetadataProposalStore Store, InMemoryAuditWriter Audit, FakeTimeProvider Time, MetadataProposalDecisionService Service) Create(Exception? auditFailure = null)
    {
        var store = new InMemoryMetadataProposalStore();
        var audit = new InMemoryAuditWriter(auditFailure);
        var time = new FakeTimeProvider(T0.AddHours(1));
        return (store, audit, time, new MetadataProposalDecisionService(store, audit, time));
    }

    [Fact]
    public async Task A_governance_admin_approves_against_the_current_state()
    {
        var (store, audit, _, service) = Create();
        await store.AddAsync(Proposal());

        var result = await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", approve: true, Hash, "reviewed");

        result.Status.ShouldBe(MetadataDecisionStatus.Decided);
        result.Proposal!.Status.ShouldBe(MetadataProposalStatus.Approved);
        result.Proposal.DecidedBy.ShouldBe(Approver);
        (await store.FindAsync("p1"))!.Status.ShouldBe(MetadataProposalStatus.Approved);
        audit.Entries.Single().EventType.ShouldBe(AuditEventTypes.MetadataProposalDecided);
    }

    [Fact]
    public async Task A_rejection_needs_no_state_hash()
    {
        var (store, _, _, service) = Create();
        await store.AddAsync(Proposal());

        var result = await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", approve: false, null, null);

        result.Status.ShouldBe(MetadataDecisionStatus.Decided);
        (await store.FindAsync("p1"))!.Status.ShouldBe(MetadataProposalStatus.Rejected);
    }

    [Theory]
    [InlineData("Consumer")]
    [InlineData("GovernanceReader")]
    [InlineData("DataSteward")]
    public async Task Only_a_governance_admin_decides(string role)
    {
        var (store, audit, _, service) = Create();
        await store.AddAsync(Proposal());

        (await service.DecideAsync(User(Approver, role), "p1", true, Hash, null)).Status.ShouldBe(MetadataDecisionStatus.Forbidden);
        (await service.DecideAsync(User(Approver), "p1", true, Hash, null)).Status.ShouldBe(MetadataDecisionStatus.Forbidden);
        (await service.DecideAsync(new ClaimsPrincipal(new ClaimsIdentity()), "p1", true, Hash, null)).Status.ShouldBe(MetadataDecisionStatus.Forbidden);

        (await store.FindAsync("p1"))!.Status.ShouldBe(MetadataProposalStatus.Pending);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task The_submitter_never_decides_even_as_governance_admin()
    {
        var (store, audit, _, service) = Create();
        await store.AddAsync(Proposal());

        (await service.DecideAsync(User(Submitter, "GovernanceAdmin"), "p1", true, Hash, null)).Status.ShouldBe(MetadataDecisionStatus.SelfDecision);
        (await service.DecideAsync(User(Submitter, "GovernanceAdmin"), "p1", false, null, null)).Status.ShouldBe(MetadataDecisionStatus.SelfDecision);

        (await store.FindAsync("p1"))!.Status.ShouldBe(MetadataProposalStatus.Pending);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task The_submitter_is_recognised_in_another_identifier_form()
    {
        var (store, _, _, service) = Create();
        await store.AddAsync(Proposal(submittedBy: "alice@example.org"));
        var alice = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, Approver), new Claim("user_sid", Approver), new Claim(ClaimTypes.Email, "ALICE@example.org"), new Claim("preferred_username", "alice@example.org"), new Claim(ClaimTypes.Role, "GovernanceAdmin")],
            "TestAuth"));

        (await service.DecideAsync(alice, "p1", true, Hash, null)).Status.ShouldBe(MetadataDecisionStatus.SelfDecision);
    }

    [Fact]
    public async Task The_store_refuses_the_submitter_even_when_the_service_does_not_recognise_them()
    {
        var store = new InMemoryMetadataProposalStore();
        await store.AddAsync(Proposal());

        (await store.TryRecordDecisionAsync("p1", MetadataProposalStatus.Approved, Submitter.ToLowerInvariant(), T0, null, Hash)).ShouldBe(MetadataTransitionOutcome.SelfDecision);
    }

    [Fact]
    public async Task An_approval_against_a_changed_state_is_refused()
    {
        var (store, audit, _, service) = Create();
        await store.AddAsync(Proposal());

        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", true, OtherHash, null)).Status.ShouldBe(MetadataDecisionStatus.StateChanged);
        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", true, null, null)).Status.ShouldBe(MetadataDecisionStatus.StateChanged);
        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", true, " ", null)).Status.ShouldBe(MetadataDecisionStatus.StateChanged);

        (await store.FindAsync("p1"))!.Status.ShouldBe(MetadataProposalStatus.Pending);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task An_expired_proposal_is_not_decided()
    {
        var (store, _, time, service) = Create();
        await store.AddAsync(Proposal(expires: T0.AddDays(1)));
        time.Advance(TimeSpan.FromDays(2));

        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", true, Hash, null)).Status.ShouldBe(MetadataDecisionStatus.Expired);
        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", false, null, null)).Status.ShouldBe(MetadataDecisionStatus.Expired);

        (await store.FindAsync("p1"))!.Status.ShouldBe(MetadataProposalStatus.Pending);
    }

    [Fact]
    public async Task A_proposal_expires_at_its_expiry_instant()
    {
        var (store, _, _, service) = Create();
        await store.AddAsync(Proposal(expires: T0.AddHours(1)));

        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", true, Hash, null)).Status.ShouldBe(MetadataDecisionStatus.Expired);
    }

    [Fact]
    public async Task The_first_decision_wins()
    {
        var (store, audit, _, service) = Create();
        await store.AddAsync(Proposal());

        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", false, null, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);

        (await service.DecideAsync(User("S-1-5-21-3000", "GovernanceAdmin"), "p1", true, Hash, null)).Status.ShouldBe(MetadataDecisionStatus.AlreadyDecided);
        (await store.FindAsync("p1"))!.Status.ShouldBe(MetadataProposalStatus.Rejected);
        audit.Entries.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Concurrent_decisions_have_exactly_one_winner()
    {
        var (store, audit, _, service) = Create();
        await store.AddAsync(Proposal());

        var results = await Task.WhenAll(Enumerable.Range(0, 24).Select(i =>
            Task.Run(() => service.DecideAsync(User($"S-1-5-21-{3000 + i}", "GovernanceAdmin"), "p1", approve: i % 2 == 0, i % 2 == 0 ? Hash : null, null))));

        results.Count(r => r.Status == MetadataDecisionStatus.Decided).ShouldBe(1);
        results.Count(r => r.Status == MetadataDecisionStatus.AlreadyDecided).ShouldBe(23);
        audit.Entries.Count.ShouldBe(1);
    }

    [Fact]
    public async Task An_unknown_proposal_is_not_found()
    {
        var (_, _, _, service) = Create();

        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "missing", true, Hash, null)).Status.ShouldBe(MetadataDecisionStatus.NotFound);
    }

    [Fact]
    public async Task A_decision_whose_audit_entry_cannot_be_written_is_taken_back()
    {
        var (store, _, _, service) = Create(auditFailure: new InvalidOperationException("audit down"));
        await store.AddAsync(Proposal());

        await Should.ThrowAsync<InvalidOperationException>(() => service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", true, Hash, null));

        var stored = (await store.FindAsync("p1"))!;
        stored.Status.ShouldBe(MetadataProposalStatus.Pending);
        stored.DecidedBy.ShouldBeNull();
    }

    [Fact]
    public async Task The_audit_entry_carries_codes_and_no_values()
    {
        var (store, audit, _, service) = Create();
        await store.AddAsync(Proposal() with { CurrentValue = "SECRETCURRENT", ProposedValue = "SECRETPROPOSED" });

        await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", true, Hash, "SECRETREASON");

        var entry = audit.Entries.Single();
        entry.Decision.ShouldBe("APPROVED");
        entry.DetailsJson.ShouldContain("PROTECTION_CLASS_LOWERED");
        entry.DetailsJson.ShouldNotContain("SECRET");
    }

    [Fact]
    public async Task A_reason_with_control_characters_is_refused()
    {
        var (store, _, _, service) = Create();
        await store.AddAsync(Proposal());

        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", true, Hash, "bad‮reason")).Status.ShouldBe(MetadataDecisionStatus.InvalidReason);
        (await service.DecideAsync(User(Approver, "GovernanceAdmin"), "p1", true, Hash, new string('x', 600))).Status.ShouldBe(MetadataDecisionStatus.InvalidReason);
    }

    [Fact]
    public void The_state_hash_separates_its_parts()
    {
        MetadataStateHash.Compute("ab", "c").ShouldNotBe(MetadataStateHash.Compute("a", "bc"));
        MetadataStateHash.Compute("a", null).ShouldNotBe(MetadataStateHash.Compute("a", string.Empty));
        MetadataStateHash.Compute("a", "b").ShouldBe(MetadataStateHash.Compute("a", "b"));
        MetadataStateHash.Compute("a").Length.ShouldBe(64);
    }

    [Fact]
    public async Task Pending_proposals_list_newest_first_without_the_expired()
    {
        var store = new InMemoryMetadataProposalStore();
        await store.AddAsync(Proposal("old") with { SubmittedAt = T0 });
        await store.AddAsync(Proposal("new") with { SubmittedAt = T0.AddHours(1) });
        await store.AddAsync(Proposal("gone", expires: T0.AddMinutes(1)));

        (await store.ListPendingAsync(T0.AddHours(2), 10)).Select(p => p.Id).ShouldBe(["new", "old"]);
        (await store.ExpireDueAsync(T0.AddHours(2))).ShouldBe(1);
        (await store.FindAsync("gone"))!.Status.ShouldBe(MetadataProposalStatus.Expired);
    }
}
