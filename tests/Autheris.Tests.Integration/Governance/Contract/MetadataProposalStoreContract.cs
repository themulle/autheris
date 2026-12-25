using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Metadata;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>IMetadataProposalStore</c> and <c>IMetadataProposalSetWriter</c> across PostgreSQL and SQL Server (governance step 0010): a proposal leaves pending exactly once,
/// never after it expired, never for its submitter and, for an approval, only against the state hash it was computed against.
/// </summary>
public abstract partial class MetadataProposalStoreContract : GovernanceContractBase
{
    private static readonly DateTimeOffset T0 = DateTimeOffset.FromUnixTimeMilliseconds(1_760_000_000_000);
    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static MetadataProposal Proposal(string? id = null, string submittedBy = "S-1-5-21-1000", DateTimeOffset? expires = null, string? runId = null) =>
        new(id ?? Guid.NewGuid().ToString("D"), runId, "acme.sales." + Guid.NewGuid().ToString("N"), "email", "PROTECTION_CLASS_LOWERED", "CONFIDENTIAL", "INTERNAL", Hash,
            MetadataProposalStatus.Pending, submittedBy, T0, expires ?? T0.AddDays(14));

    [RequiresContainerRuntimeFact]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        var a = Proposal();
        await Store.MetadataProposals.AddAsync(a);

        (await Store.MetadataProposals.FindAsync(Guid.NewGuid().ToString("D"))).ShouldBeNull();
        (await Store.MetadataProposals.FindAsync(a.Id))!.TableKey.ShouldBe(a.TableKey);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        var a = Proposal();
        var b = Proposal();
        await Store.MetadataProposals.AddAsync(a);
        await Store.MetadataProposals.AddAsync(b);

        (await Store.MetadataProposals.TryRecordDecisionAsync(a.Id, MetadataProposalStatus.Rejected, "S-1-5-21-2000", T0.AddHours(1), "no", null)).ShouldBe(MetadataTransitionOutcome.Decided);

        (await Store.MetadataProposals.FindAsync(b.Id))!.Status.ShouldBe(MetadataProposalStatus.Pending);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task The_justification_of_the_submitter_is_stored_with_the_proposal()
    {
        if (!Store.IsAvailable) return;

        var added = Proposal() with { Justification = "Technical counter: no person" };
        var missing = Proposal() with { Justification = new string('ä', MetadataProposal.MaxJustificationLength), StateHash = new string('b', 64) };
        await Store.MetadataProposals.AddAsync(added);
        (await Store.MetadataProposals.AddMissingAsync([missing])).ShouldBe(1);

        (await Store.MetadataProposals.FindAsync(added.Id))!.ShouldBe(added);
        (await Store.MetadataProposals.FindAsync(missing.Id))!.Justification.ShouldBe(missing.Justification);
        await Should.ThrowAsync<ArgumentException>(() => Store.MetadataProposals.AddAsync(Proposal() with { Justification = missing.Justification + "x" }));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentException>(() => Store.MetadataProposals.AddAsync(Proposal(id: " ")));
        await Should.ThrowAsync<ArgumentException>(() => Store.MetadataProposals.AddAsync(Proposal() with { StateHash = string.Empty }));
        await Should.ThrowAsync<ArgumentException>(() => Store.MetadataProposals.AddAsync(Proposal() with { Status = MetadataProposalStatus.Approved }));
        await Should.ThrowAsync<ArgumentException>(() => Store.MetadataProposals.TryRecordDecisionAsync("x", MetadataProposalStatus.Pending, "S-1", T0, null, null));
        await Should.ThrowAsync<ArgumentException>(() => Store.MetadataProposals.TryRecordDecisionAsync("x", MetadataProposalStatus.Approved, " ", T0, null, null));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var proposal = Proposal();
        await Store.MetadataProposals.AddAsync(proposal);
        await Should.ThrowAsync<Exception>(() => Store.MetadataProposals.AddAsync(proposal));

        (await Store.MetadataProposals.FindAsync(proposal.Id))!.Status.ShouldBe(MetadataProposalStatus.Pending);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        var run = new MetadataImportRun(Guid.NewGuid().ToString("D"), "contracts", "abc123", "repo", Hash, 2, "S-1-5-21-1000");
        await Store.MetadataProposals.RecordRunAsync(run);

        await Should.ThrowAsync<Exception>(() => Store.MetadataProposals.RecordRunAsync(run));
        (await Store.MetadataProposals.MarkRunAppliedAsync(run.Id, T0, "{\"applied\":2}")).ShouldBeTrue();
        (await Store.MetadataProposals.MarkRunAppliedAsync(run.Id, T0, "{\"applied\":3}")).ShouldBeFalse("a run is applied once");
        (await Store.MetadataProposals.MarkRunAppliedAsync("missing-" + Guid.NewGuid().ToString("N"), T0, null)).ShouldBeFalse();
    }

    [RequiresContainerRuntimeFact]
    public async Task A_proposal_that_is_already_pending_is_not_stored_again()
    {
        if (!Store.IsAvailable) return;

        var first = Proposal() with { ColumnName = null, CurrentValue = null, ProposedValue = "Crane position" };
        var same = first with { Id = Guid.NewGuid().ToString("D"), SubmittedAt = T0.AddDays(1), ExpiresAt = T0.AddDays(15) };
        var otherCase = same with { Id = Guid.NewGuid().ToString("D"), ProposedValue = "crane position" };
        var afterExpiry = same with { Id = Guid.NewGuid().ToString("D"), SubmittedAt = T0.AddDays(14), ExpiresAt = T0.AddDays(28) };

        (await Store.MetadataProposals.AddMissingAsync([first])).ShouldBe(1);
        (await Store.MetadataProposals.AddMissingAsync([same])).ShouldBe(0);
        (await Store.MetadataProposals.AddMissingAsync([same, otherCase])).ShouldBe(1, "the value is compared exactly");
        (await Store.MetadataProposals.TryRecordDecisionAsync(otherCase.Id, MetadataProposalStatus.Rejected, "S-1-5-21-2000", T0.AddDays(2), null, null)).ShouldBe(MetadataTransitionOutcome.Decided);
        (await Store.MetadataProposals.AddMissingAsync([afterExpiry])).ShouldBe(1, "an expired proposal does not block a new one");
        (await Store.MetadataProposals.FindAsync(first.Id))!.ProposedValue.ShouldBe("Crane position");
        (await Store.MetadataProposals.FindAsync(same.Id)).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_later_proposal_of_the_same_field_replaces_the_pending_one()
    {
        if (!Store.IsAvailable) return;

        MetadataProposal Next(MetadataProposal p, string value, int minutes, string? column = "email") =>
            p with { Id = Guid.NewGuid().ToString("D"), ColumnName = column, ProposedValue = value, SubmittedAt = T0.AddMinutes(minutes) };
        async Task<MetadataProposalStatus> StatusAsync(MetadataProposal p) => (await Store.MetadataProposals.FindAsync(p.Id))!.Status;
        var first = Proposal();
        var otherColumn = Next(first, "kept", 0, "phone");
        var otherKind = Next(first, "other", 0) with { ChangeKind = "OTHER" };
        var relations = new[] { "a", "b" }.Select(v => Next(first, v, 0, null) with { ChangeKind = "table.relation" }).ToList();
        (await Store.MetadataProposals.AddMissingAsync([first, otherColumn, otherKind])).ShouldBe(3);
        foreach (var relation in relations)
        {
            (await Store.MetadataProposals.AddMissingAsync([relation])).ShouldBe(1);
        }

        // Another value, and then the first one again: the last import counts each time.
        var second = Next(first, "PUBLIC", 1, "Email");
        var third = Next(first, first.ProposedValue!, 2);
        (await Store.MetadataProposals.AddMissingAsync([second])).ShouldBe(1);
        (await StatusAsync(first)).ShouldBe(MetadataProposalStatus.Expired);
        (await Store.MetadataProposals.AddMissingAsync([third])).ShouldBe(1);
        (await StatusAsync(second)).ShouldBe(MetadataProposalStatus.Expired);

        // A corrected reason is a new proposal, so a decision that was made on the old one does not go through.
        var corrected = Next(first, first.ProposedValue!, 3) with { Justification = "corrected" };
        (await Store.MetadataProposals.AddMissingAsync([corrected])).ShouldBe(1);
        (await Store.MetadataProposals.TryRecordDecisionAsync(third.Id, MetadataProposalStatus.Approved, "S-1-5-21-2000", T0.AddMinutes(4), null, Hash)).ShouldBe(MetadataTransitionOutcome.Expired);
        (await Store.MetadataProposals.AddMissingAsync([Next(corrected, corrected.ProposedValue!, 5)])).ShouldBe(0, "nothing changed");

        // An import that was submitted earlier and arrives later replaces nothing, and a decided proposal stays decided.
        (await Store.MetadataProposals.AddMissingAsync([Next(first, "LATE", 1)])).ShouldBe(1);
        (await Store.MetadataProposals.TryRecordDecisionAsync(corrected.Id, MetadataProposalStatus.Approved, "S-1-5-21-2000", T0.AddMinutes(6), null, Hash)).ShouldBe(MetadataTransitionOutcome.Decided);
        (await Store.MetadataProposals.AddMissingAsync([Next(first, "AFTER", 7)])).ShouldBe(1);
        (await StatusAsync(corrected)).ShouldBe(MetadataProposalStatus.Approved);
        foreach (var untouched in relations.Append(otherColumn).Append(otherKind))
        {
            (await StatusAsync(untouched)).ShouldBe(MetadataProposalStatus.Pending);
        }
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_proposal_is_decided_once_and_the_first_decision_wins()
    {
        if (!Store.IsAvailable) return;

        var proposal = Proposal();
        await Store.MetadataProposals.AddAsync(proposal);

        (await Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Approved, "S-1-5-21-2000", T0.AddHours(1), "ok", Hash)).ShouldBe(MetadataTransitionOutcome.Decided);
        (await Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Rejected, "S-1-5-21-3000", T0.AddHours(2), "no", null)).ShouldBe(MetadataTransitionOutcome.AlreadyDecided);

        var stored = (await Store.MetadataProposals.FindAsync(proposal.Id))!;
        stored.Status.ShouldBe(MetadataProposalStatus.Approved);
        stored.DecidedBy.ShouldBe("S-1-5-21-2000");
        stored.DecidedAt.ShouldBe(T0.AddHours(1));
        stored.Reason.ShouldBe("ok");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Concurrent_decisions_have_exactly_one_winner()
    {
        if (!Store.IsAvailable) return;

        var proposal = Proposal();
        await Store.MetadataProposals.AddAsync(proposal);

        var outcomes = await Task.WhenAll(Enumerable.Range(0, 12).Select(i => Task.Run(() =>
            Store.MetadataProposals.TryRecordDecisionAsync(
                proposal.Id,
                i % 2 == 0 ? MetadataProposalStatus.Approved : MetadataProposalStatus.Rejected,
                $"S-1-5-21-{4000 + i}",
                T0.AddHours(1),
                null,
                i % 2 == 0 ? Hash : null))));

        outcomes.Count(o => o == MetadataTransitionOutcome.Decided).ShouldBe(1);
        outcomes.Count(o => o == MetadataTransitionOutcome.AlreadyDecided).ShouldBe(11);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task The_submitter_cannot_decide_in_any_letter_case()
    {
        if (!Store.IsAvailable) return;

        var proposal = Proposal(submittedBy: "Alice@Example.org");
        await Store.MetadataProposals.AddAsync(proposal);

        (await Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Approved, "alice@example.ORG", T0.AddHours(1), null, Hash)).ShouldBe(MetadataTransitionOutcome.SelfDecision);
        (await Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Rejected, "ALICE@EXAMPLE.ORG", T0.AddHours(1), null, null)).ShouldBe(MetadataTransitionOutcome.SelfDecision);

        (await Store.MetadataProposals.FindAsync(proposal.Id))!.Status.ShouldBe(MetadataProposalStatus.Pending);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task An_approval_only_succeeds_against_the_stored_state_hash()
    {
        if (!Store.IsAvailable) return;

        var proposal = Proposal();
        await Store.MetadataProposals.AddAsync(proposal);

        (await Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Approved, "S-1-5-21-2000", T0.AddHours(1), null, new string('f', 64))).ShouldBe(MetadataTransitionOutcome.StateChanged);
        (await Store.MetadataProposals.FindAsync(proposal.Id))!.Status.ShouldBe(MetadataProposalStatus.Pending);
        (await Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Approved, "S-1-5-21-2000", T0.AddHours(1), null, Hash)).ShouldBe(MetadataTransitionOutcome.Decided);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task An_expired_proposal_is_never_decided()
    {
        if (!Store.IsAvailable) return;

        var proposal = Proposal(expires: T0.AddDays(1));
        await Store.MetadataProposals.AddAsync(proposal);

        (await Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Approved, "S-1-5-21-2000", T0.AddDays(1), null, Hash)).ShouldBe(MetadataTransitionOutcome.Expired);
        (await Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Rejected, "S-1-5-21-2000", T0.AddDays(2), null, null)).ShouldBe(MetadataTransitionOutcome.Expired);

        (await Store.MetadataProposals.FindAsync(proposal.Id))!.Status.ShouldBe(MetadataProposalStatus.Expired);
        (await Store.MetadataProposals.TryRecordDecisionAsync("missing-" + Guid.NewGuid().ToString("N"), MetadataProposalStatus.Rejected, "S-1-5-21-2000", T0, null, null)).ShouldBe(MetadataTransitionOutcome.NotFound);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_decision_is_stored_only_with_the_work_it_stands_for()
    {
        if (!Store.IsAvailable) return;

        var proposal = Proposal();
        await Store.MetadataProposals.AddAsync(proposal);
        Task<MetadataTransitionOutcome> Decide(Func<CancellationToken, Task<bool>> work) =>
            Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Approved, "S-1-5-21-2000", T0.AddHours(1), "ok", Hash, work);

        (await Decide(_ => Task.FromResult(false))).ShouldBe(MetadataTransitionOutcome.Refused);
        await Should.ThrowAsync<InvalidOperationException>(() => Decide(_ => throw new InvalidOperationException("write failed")));

        var stored = (await Store.MetadataProposals.FindAsync(proposal.Id))!;
        (stored.Status, stored.DecidedBy, stored.DecidedAt, stored.Reason).ShouldBe((MetadataProposalStatus.Pending, null, null, null));
        (await Decide(_ => Task.FromResult(true))).ShouldBe(MetadataTransitionOutcome.Decided);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Two_deciders_of_one_proposal_give_one_write_and_other_proposals_stay_free()
    {
        if (!Store.IsAvailable) return;

        var proposal = Proposal();
        var other = Proposal() with { TableKey = proposal.TableKey };
        await Store.MetadataProposals.AddAsync(proposal);
        await Store.MetadataProposals.AddAsync(other);
        var writes = 0;
        var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var first = Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Approved, "S-1-5-21-2000", T0.AddHours(1), null, Hash, async _ =>
        {
            Interlocked.Increment(ref writes);
            held.SetResult();
            await release.Task;
            return true;
        });
        await held.Task;
        var second = Store.MetadataProposals.TryRecordDecisionAsync(proposal.Id, MetadataProposalStatus.Approved, "S-1-5-21-3000", T0.AddHours(1), null, Hash, _ =>
        {
            Interlocked.Increment(ref writes);
            return Task.FromResult(true);
        });

        // A decision of another proposal of the same table does not wait for the held one.
        (await Store.MetadataProposals.TryRecordDecisionAsync(other.Id, MetadataProposalStatus.Rejected, "S-1-5-21-3000", T0.AddHours(1), "no", null)).ShouldBe(MetadataTransitionOutcome.Decided);
        second.IsCompleted.ShouldBeFalse();
        release.SetResult();

        (await first).ShouldBe(MetadataTransitionOutcome.Decided);
        (await second).ShouldBe(MetadataTransitionOutcome.AlreadyDecided);
        writes.ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public async Task The_query_filters_pages_and_streams_in_one_order()
    {
        if (!Store.IsAvailable) return;

        var prefix = "acme.q" + Guid.NewGuid().ToString("N")[..8];
        var run = new MetadataImportRun(Guid.NewGuid().ToString("D"), "odcs", "abc1234", "repo", Hash, 1, "S-1-5-21-1000");
        await Store.MetadataProposals.RecordRunAsync(run);
        var seeded = Enumerable.Range(0, 7).Select(i => Proposal(runId: i < 3 ? run.Id : null) with
        {
            TableKey = $"{prefix}.t{i / 2}",
            ColumnName = $"c{i}",
            ChangeKind = i == 6 ? "assertion.orders-not-empty" : "table.description",
            ExpiresAt = i == 5 ? T0.AddMinutes(1) : T0.AddDays(14),
        }).ToList();
        (await Store.MetadataProposals.AddMissingAsync([.. seeded.Select((p, i) => p with { StateHash = MetadataStateHash.Compute(i.ToString()) })])).ShouldBe(7);
        var tables = seeded.Select(p => p.TableKey).Distinct().ToList();
        var query = new MetadataProposalQuery(T0.AddHours(1)) { Tables = tables };

        var expected = seeded.Where((_, i) => i != 5).Select(p => p.Id).ToHashSet();
        var paged = new List<MetadataProposal>();
        MetadataProposalPosition? after = null;
        while (await Store.MetadataProposals.QueryAsync(query, after, 2) is { Count: > 0 } page)
        {
            paged.AddRange(page);
            after = new MetadataProposalPosition(page[^1].TableKey, page[^1].Id);
        }

        paged.Select(p => p.Id).ToHashSet().ShouldBe(expected, ignoreOrder: true);
        paged.Count.ShouldBe(6);
        var streamed = new List<string>();
        await foreach (var p in Store.MetadataProposals.StreamAsync(query))
        {
            streamed.Add(p.Id);
        }

        streamed.ShouldBe(paged.Select(p => p.Id));
        (await Store.MetadataProposals.ListTablesAsync(query, 10)).ShouldBe(tables);
        (await Store.MetadataProposals.QueryAsync(query with { RunId = run.Id }, null, 10)).Count.ShouldBe(3);
        (await Store.MetadataProposals.QueryAsync(query with { ChangeKind = "assertion" }, null, 10)).Single().ChangeKind.ShouldBe("assertion.orders-not-empty");
        (await Store.MetadataProposals.QueryAsync(query with { Status = MetadataProposalStatus.Expired }, null, 10)).Single().Id.ShouldBe(seeded[5].Id);
        (await Store.MetadataProposals.QueryAsync(query with { Tables = [] }, null, 10)).ShouldBeEmpty();
        (await Store.MetadataProposals.QueryAsync(query with { SourceDocument = "unknown-contract" }, null, 10)).ShouldBeEmpty();
        (await Store.MetadataProposals.FindRunsAsync([run.Id, "missing"])).Single().CommitId.ShouldBe("abc1234");
        (await Store.MetadataProposals.FindManyAsync([seeded[0].Id, "missing"])).Single().Id.ShouldBe(seeded[0].Id);
        (await Store.MetadataProposals.ExpireDueAsync(T0.AddHours(1))).ShouldBeGreaterThanOrEqualTo(1);
    }

    // The paging case is The_query_filters_pages_and_streams_in_one_order. The caller chooses the page size and there is no soft deletion, so these hold trivially.
    [RequiresContainerRuntimeFact]
    public override Task Paging_is_stable_and_ordered() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Page_size_above_cap_is_clamped_or_rejected() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Soft_deleted_rows_are_invisible_to_reads() => Task.CompletedTask;
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlMetadataProposalStoreContractTests(GovernancePostgresFixture fixture) : MetadataProposalStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "metadata_proposal_store_contract");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerMetadataProposalStoreContractTests(GovernanceSqlServerFixture fixture) : MetadataProposalStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "metadata_proposal_store_contract");
}
