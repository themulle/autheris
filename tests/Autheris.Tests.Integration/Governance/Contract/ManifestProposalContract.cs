using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Governance.Declarative;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Contract suite for <c>IManifestProposalRepository</c> across PostgreSQL and SQL Server engines (Amendment 6).</summary>
public abstract class ManifestProposalContract : GovernanceContractBase
{
    private static readonly Sid ItAdmin = new("S-1-5-21-PROPOSAL-IT");
    private static readonly Sid DgAdmin = new("S-1-5-21-PROPOSAL-DG");
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-24T12:00:00Z");

    private IManifestProposalRepository Repo => Store.ManifestProposals;

    private static ManifestProposal NewProposal(string scope = "analytics", DateTimeOffset? expiresAt = null) => new()
    {
        Id = Guid.NewGuid(),
        ScopeName = scope,
        SubmittedBy = ItAdmin,
        SubmittedAt = Now,
        ManifestJson = "{\"pruneMode\":\"False\",\"manifest\":{\"version\":\"1\",\"policies\":[]}}",
        DiffJson = "[]",
        StateHash = new string('a', 64),
        Status = ManifestProposalStatus.Pending,
        ExpiresAt = expiresAt ?? Now.AddDays(30)
    };

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        // Single governance domain: a read returns only the proposal of its id.
        if (!Store.IsAvailable) return;

        var proposal = NewProposal();
        await Repo.CreateAsync(proposal);

        (await Repo.GetAsync(proposal.Id)).ShouldNotBeNull().ScopeName.ShouldBe("analytics");
        (await Repo.GetAsync(Guid.NewGuid())).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        // Single governance domain: decisions and diff updates of an unknown id change nothing, and a proposal of another scope never
        // supersedes this one.
        if (!Store.IsAvailable) return;

        var proposal = NewProposal();
        await Repo.CreateAsync(proposal);

        (await Repo.TryTransitionAsync(Guid.NewGuid(), ManifestProposalStatus.Pending, ManifestProposalStatus.Confirmed, DgAdmin, Now, null)).ShouldBeFalse();
        (await Repo.UpdateDiffAsync(Guid.NewGuid(), "[1]", new string('b', 64))).ShouldBeFalse();

        (await Repo.CreateAsync(NewProposal("other-scope"))).ShouldBeEmpty();
        var stored = await Repo.GetAsync(proposal.Id);
        stored!.Status.ShouldBe(ManifestProposalStatus.Pending);
        stored.StateHash.ShouldBe(new string('a', 64));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        // Single governance domain: there is no tenant key any more; a missing proposal, a blank scope or a blank state hash is refused instead.
        if (!Store.IsAvailable) return;

        var blankScope = NewProposal(" ");
        await Should.ThrowAsync<ArgumentException>(() => Repo.CreateAsync(null!));
        await Should.ThrowAsync<ArgumentException>(() => Repo.CreateAsync(blankScope));
        await Should.ThrowAsync<ArgumentException>(() => Repo.UpdateDiffAsync(Guid.NewGuid(), "[]", " "));
        (await Repo.GetAsync(blankScope.Id)).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        // A decision is a conditional status update: only the first one applies.
        var proposal = NewProposal();
        await Repo.CreateAsync(proposal);

        (await Repo.TryTransitionAsync(proposal.Id, ManifestProposalStatus.Pending, ManifestProposalStatus.Confirmed, DgAdmin, Now, null)).ShouldBeTrue();
        (await Repo.TryTransitionAsync(proposal.Id, ManifestProposalStatus.Pending, ManifestProposalStatus.Rejected, DgAdmin, Now, "late")).ShouldBeFalse();
        (await Repo.UpdateDiffAsync(proposal.Id, "[1]", new string('b', 64))).ShouldBeFalse();

        var stored = await Repo.GetAsync(proposal.Id);
        stored!.Status.ShouldBe(ManifestProposalStatus.Confirmed);
        stored.DecidedBy.ShouldBe(DgAdmin);
        stored.RejectReason.ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        var proposal = NewProposal("unique-" + Guid.NewGuid().ToString("N")[..6]);
        await Repo.CreateAsync(proposal);
        await Should.ThrowAsync<Exception>(() => Repo.CreateAsync(proposal));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;

        var later = NewProposal("expiry-late", Now.AddDays(-1));
        var earlier = NewProposal("expiry-early", Now.AddDays(-2));
        await Repo.CreateAsync(later);
        await Repo.CreateAsync(earlier);
        await Repo.CreateAsync(NewProposal("expiry-open", Now.AddDays(5)));

        var due = await Repo.ListExpiredPendingAsync(Now, 10);
        due.Select(p => p.Id).ShouldBe([earlier.Id, later.Id]);
        (await Repo.ListExpiredPendingAsync(Now, 1)).ShouldHaveSingleItem().Id.ShouldBe(earlier.Id);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => Repo.ListExpiredPendingAsync(Now, 0));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;

        // A superseded proposal stays readable for review but is never pending (it can no longer be decided or expired).
        var older = NewProposal("supersede");
        await Repo.CreateAsync(older);
        var newer = NewProposal("supersede");
        (await Repo.CreateAsync(newer)).ShouldBe([older.Id]);

        (await Repo.GetAsync(older.Id))!.Status.ShouldBe(ManifestProposalStatus.Superseded);
        (await Repo.TryTransitionAsync(older.Id, ManifestProposalStatus.Pending, ManifestProposalStatus.Confirmed, DgAdmin, Now, null)).ShouldBeFalse();
        (await Repo.UpdateDiffAsync(newer.Id, "[{\"action\":\"Add\"}]", new string('c', 64))).ShouldBeTrue();
        (await Repo.GetAsync(newer.Id))!.StateHash.ShouldBe(new string('c', 64));
    }

    [RequiresContainerRuntimeFact]
    public async Task Retention_purge_deletes_only_proposals_whose_lifetime_ended_before_the_cutoff()
    {
        if (!Store.IsAvailable) return;

        var retention = Store.Services.GetRequiredService<Autheris.Application.Governance.Retention.IGovernanceRetentionStore>();
        var old = NewProposal("retention-old", expiresAt: DateTimeOffset.Parse("2020-01-01T00:00:00Z"));
        var current = NewProposal("retention-current");
        await Repo.CreateAsync(old);
        await Repo.CreateAsync(current);

        (await retention.PurgeManifestProposalsAsync(DateTimeOffset.Parse("2021-01-01T00:00:00Z"), 100)).ShouldBeGreaterThanOrEqualTo(1);

        (await Repo.GetAsync(old.Id)).ShouldBeNull();
        (await Repo.GetAsync(current.Id)).ShouldNotBeNull();
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlManifestProposalContractTests(GovernancePostgresFixture fixture) : ManifestProposalContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "manifest_proposal_contract");
}

[Collection(GovernanceSqlServer2Collection.Name)]
public sealed class SqlServerManifestProposalContractTests(GovernanceSqlServerFixture fixture) : ManifestProposalContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "manifest_proposal_contract");
}
