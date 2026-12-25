namespace Autheris.Tests.Unit.Governance.Metadata;

using System.Security.Claims;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Common.Governance;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>The list and the bulk decision: what a caller sees, what a preview covers and that a decision covers exactly the previewed set.</summary>
[Trait("Category", "Security")]
public sealed class MetadataProposalReviewTests
{
    private const string Submitter = "S-1-5-21-1000";
    private const string Admin = "S-1-5-21-2000";
    private const string Owner = "S-1-5-21-3000";
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private readonly InMemoryMetadataProposalStore _store = new();
    private readonly InMemoryAuditWriter _audit = new(null);
    private readonly InMemoryContainerOwnership _owners = new();

    private static ClaimsPrincipal User(string sid, params string[] roles) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, sid), new Claim("user_sid", sid), .. roles.Select(r => new Claim(ClaimTypes.Role, r))], "TestAuth"));

    private static readonly ClaimsPrincipal Governance = User(Admin, "GovernanceAdmin");

    private MetadataProposalDecisionService Service(FakeProposalWrites writes)
    {
        writes.Store = _store;
        return new MetadataProposalDecisionService(
            _store, writes, writes, _owners, new CatalogWriteScopeFactory(InertDependency.Of<ICatalogVersionFlusher>(), new CatalogDirtyFlag()), _audit, new FakeTimeProvider(T0.AddHours(1)));
    }

    private async Task AddAsync(string id, string table, string kind = MetadataProposalKinds.TableDescription, string value = "text", string submittedBy = Submitter, string? column = null) =>
        await _store.AddAsync(new MetadataProposal(id, null, table, column, kind, "old", value, MetadataStateHash.Compute(id), MetadataProposalStatus.Pending, submittedBy, T0, T0.AddDays(14)));

    private static async Task<List<string>> IdsAsync(MetadataProposalDecisionService service, ClaimsPrincipal user, MetadataProposalFilter filter) =>
        [.. (await service.ListAsync(user, filter, null, 100)).Items.Select(i => i.Proposal.Id)];

    [Fact]
    public async Task A_caller_sees_only_the_proposals_of_tables_it_manages()
    {
        await AddAsync("a", "erp.s.owned");
        await AddAsync("b", "erp.s.foreign");
        _owners.AssignOwner(new TableIdentifier("erp", "s", "owned"), OwnerEntry(Owner));
        var service = Service(new FakeProposalWrites());

        (await IdsAsync(service, Governance, new MetadataProposalFilter())).ShouldBe(["b", "a"]);
        (await IdsAsync(service, User(Owner), new MetadataProposalFilter())).ShouldBe(["a"]);
        (await IdsAsync(service, User("S-1-5-21-4000"), new MetadataProposalFilter())).ShouldBeEmpty();
        (await IdsAsync(service, new ClaimsPrincipal(new ClaimsIdentity()), new MetadataProposalFilter())).ShouldBeEmpty();
    }

    [Fact]
    public async Task A_foreign_table_answers_like_an_unknown_one()
    {
        await AddAsync("b", "erp.s.foreign");
        var service = Service(new FakeProposalWrites());

        var foreign = await service.ListAsync(User(Owner), new MetadataProposalFilter("erp.s.foreign"), null, 100);
        var unknown = await service.ListAsync(User(Owner), new MetadataProposalFilter("erp.s.missing"), null, 100);

        foreign.ShouldBe(unknown);
        foreign.Items.ShouldBeEmpty();
        foreign.Next.ShouldBeNull();
    }

    [Fact]
    public async Task An_owner_sees_a_relationship_only_when_it_owns_both_tables()
    {
        const string value = """{"name":"parent","parent":"erp.s.parent","child":"erp.s.child","parentColumns":["id"],"childColumns":["pid"]}""";
        await AddAsync("r", "erp.s.child", MetadataProposalKinds.TableRelation, value);
        _owners.AssignOwner(new TableIdentifier("erp", "s", "child"), OwnerEntry(Owner));
        var service = Service(new FakeProposalWrites());

        (await IdsAsync(service, User(Owner), new MetadataProposalFilter())).ShouldBeEmpty();

        _owners.AssignOwner(new TableIdentifier("erp", "s", "parent"), OwnerEntry(Owner));
        (await IdsAsync(service, User(Owner), new MetadataProposalFilter())).ShouldBe(["r"]);
    }

    [Fact]
    public async Task The_text_of_a_rule_is_listed_for_a_governance_administrator_only()
    {
        var rule = new StoredAssertion("check", AssertionType.SqlExpression, null, "{\"expression\":\"SELECT hidden_text\"}", AssertionSeverity.Critical);
        await AddAsync("a", "erp.s.owned", MetadataProposalKinds.AssertionPrefix + "check", AssertionDefinition.Serialize(rule));
        _owners.AssignOwner(new TableIdentifier("erp", "s", "owned"), OwnerEntry(Owner));
        var service = Service(new FakeProposalWrites());

        var forOwner = (await service.ListAsync(User(Owner), new MetadataProposalFilter(), null, 10)).Items.Single().Proposal;
        var forAdmin = (await service.ListAsync(Governance, new MetadataProposalFilter(), null, 10)).Items.Single().Proposal;

        (forOwner.CurrentValue, forOwner.ProposedValue).ShouldBe((null, AssertionDefinition.Summarize(rule)));
        forAdmin.ProposedValue!.ShouldContain("hidden_text");
    }

    [Fact]
    public async Task The_list_pages_in_a_stable_order_and_filters()
    {
        for (var i = 0; i < 5; i++)
        {
            await AddAsync($"p{i}", $"erp.s.t{i}", i % 2 == 0 ? MetadataProposalKinds.TableDescription : MetadataProposalKinds.TableDisplayName);
        }

        _store.SourceDocuments["erp.s.t3"] = "orders-contract";
        var service = Service(new FakeProposalWrites());
        var seen = new List<string>();
        MetadataProposalPosition? after = null;
        do
        {
            var page = await service.ListAsync(Governance, new MetadataProposalFilter(), after, 2);
            page.Items.Count.ShouldBeLessThanOrEqualTo(2);
            seen.AddRange(page.Items.Select(i => i.Proposal.Id));
            after = page.Next;
        }
        while (after is not null);

        seen.ShouldBe(["p0", "p1", "p2", "p3", "p4"]);
        (await IdsAsync(service, Governance, new MetadataProposalFilter(Table: "ERP.S.T1"))).ShouldBe(["p1"]);
        (await IdsAsync(service, Governance, new MetadataProposalFilter(SourceDocument: "orders-contract"))).ShouldBe(["p3"]);
        (await IdsAsync(service, Governance, new MetadataProposalFilter(ChangeKind: MetadataProposalKinds.TableDisplayName))).ShouldBe(["p1", "p3"]);
        (await IdsAsync(service, Governance, new MetadataProposalFilter(Status: MetadataProposalStatus.Approved))).ShouldBeEmpty();
    }

    [Fact]
    public async Task A_preview_writes_nothing_and_a_decision_needs_its_hash()
    {
        await AddAsync("a", "erp.s.t");
        var writes = new FakeProposalWrites();
        var service = Service(writes);

        var preview = await service.PreviewAsync(Governance, new MetadataProposalFilter(), approve: true);
        (preview.Status, preview.Selected, preview.Decided).ShouldBe((MetadataBulkStatus.Previewed, 1, 0));
        (await service.DecideManyAsync(Governance, new MetadataProposalFilter(), true, "other", null)).Status.ShouldBe(MetadataBulkStatus.SelectionChanged);

        // The hash of an approval does not allow a rejection.
        (await service.DecideManyAsync(Governance, new MetadataProposalFilter(), false, preview.SelectionHash!, "no")).Status.ShouldBe(MetadataBulkStatus.SelectionChanged);
        writes.Sets.ShouldBeEmpty();

        var result = await service.DecideManyAsync(Governance, new MetadataProposalFilter(), true, preview.SelectionHash!, null);
        (result.Status, result.Decided).ShouldBe((MetadataBulkStatus.Decided, 1));
        result.BulkId.ShouldNotBeNull();
        writes.Applied.ShouldBe(["a"]);
    }

    [Fact]
    public async Task A_set_that_changed_since_the_preview_is_refused()
    {
        await AddAsync("a", "erp.s.t", value: "one");
        var writes = new FakeProposalWrites();
        var service = Service(writes);
        var hash = (await service.PreviewAsync(Governance, new MetadataProposalFilter(), true)).SelectionHash!;

        await AddAsync("b", "erp.s.t2");
        (await service.DecideManyAsync(Governance, new MetadataProposalFilter(), true, hash, null)).Status.ShouldBe(MetadataBulkStatus.SelectionChanged);
        writes.Sets.ShouldBeEmpty();
    }

    [Fact]
    public async Task The_hash_binds_the_values_and_not_only_the_ids()
    {
        await AddAsync("a", "erp.s.t", value: "one");
        var first = (await Service(new FakeProposalWrites()).PreviewAsync(Governance, new MetadataProposalFilter(), true)).SelectionHash;

        var p = (await _store.FindAsync("a"))!;
        foreach (var changed in new[] { p with { ProposedValue = "two" }, p with { CurrentValue = "older" } })
        {
            var store = new InMemoryMetadataProposalStore();
            await store.AddAsync(changed);
            var writes = new FakeProposalWrites { Store = store };
            var service = new MetadataProposalDecisionService(
                store, writes, writes, _owners, new CatalogWriteScopeFactory(InertDependency.Of<ICatalogVersionFlusher>(), new CatalogDirtyFlag()), _audit, new FakeTimeProvider(T0.AddHours(1)));
            (await service.PreviewAsync(Governance, new MetadataProposalFilter(), true)).SelectionHash.ShouldNotBe(first);
        }
    }

    [Fact]
    public async Task A_bulk_approval_leaves_out_controls_and_own_proposals_and_says_so()
    {
        await AddAsync("text", "erp.s.t");
        await AddAsync("class", "erp.s.t", MetadataProposalKinds.TableProtectionClass, "INTERNAL");
        await AddAsync("contract", "erp.s.t", MetadataProposalKinds.ContractEnforcement, "WARN");
        await AddAsync("own", "erp.s.t2", submittedBy: Admin);
        var writes = new FakeProposalWrites();
        var service = Service(writes);

        var preview = await service.PreviewAsync(Governance, new MetadataProposalFilter(), approve: true);

        preview.Selected.ShouldBe(1);
        preview.OwnProposals.ShouldBe(1);
        preview.NeedSingleApproval.Keys.ShouldBe([MetadataProposalKinds.ContractEnforcement, MetadataProposalKinds.TableProtectionClass], ignoreOrder: true);
        await service.DecideManyAsync(Governance, new MetadataProposalFilter(), true, preview.SelectionHash!, null);
        writes.Applied.ShouldBe(["text"]);

        var reject = await service.PreviewAsync(Governance, new MetadataProposalFilter(), approve: false);
        reject.Selected.ShouldBe(2, "a rejection covers every kind");
    }

    [Fact]
    public async Task A_bulk_rejection_leaves_the_values_in_force_pending_and_reports_them()
    {
        await AddAsync("a", "erp.s.t");
        await AddAsync("b", "erp.s.t2", MetadataProposalKinds.TableProtectionClass, "INTERNAL");
        var service = Service(new FakeProposalWrites { InForce = { "b" } });
        var hash = (await service.PreviewAsync(Governance, new MetadataProposalFilter(), false)).SelectionHash!;

        var result = await service.DecideManyAsync(Governance, new MetadataProposalFilter(), false, hash, "no");

        (result.Decided, result.Conflicts.Single()).ShouldBe((1, new MetadataProposalConflict("b", MetadataDecisionStatus.AlreadyInForce)));
        (await _store.FindAsync("b"))!.Status.ShouldBe(MetadataProposalStatus.Pending);
    }

    [Fact]
    public async Task The_list_shows_and_filters_approved_texts_a_source_brought_differently()
    {
        await AddAsync("a", "erp.s.t");
        await AddAsync("b", "erp.s.t2");
        var writes = new FakeProposalWrites { TextStates = { ["a"] = new(true, "dbt text"), ["b"] = new(true, null) } };
        var service = Service(writes);
        var hash = (await service.PreviewAsync(Governance, new MetadataProposalFilter(), true)).SelectionHash!;
        await service.DecideManyAsync(Governance, new MetadataProposalFilter(), true, hash, null);
        var approved = new MetadataProposalFilter(Status: MetadataProposalStatus.Approved);

        (await IdsAsync(service, Governance, approved)).ShouldBe(["a", "b"]);
        (await service.ListAsync(Governance, approved with { SourceDiffers = true }, null, 10)).Items.Single().Text!.SourceText.ShouldBe("dbt text");
    }

    [Fact]
    public async Task Conflicts_are_counted_and_the_listed_ones_are_bounded()
    {
        for (var i = 0; i < 150; i++)
        {
            await AddAsync($"p{i:000}", $"erp.s.t{i:000}");
        }

        await AddAsync("ok", "erp.s.z");
        var service = Service(new FakeProposalWrites { Outcome = p => p.Id == "ok" ? MetadataDecisionStatus.Decided : MetadataDecisionStatus.StateChanged });
        var hash = (await service.PreviewAsync(Governance, new MetadataProposalFilter(), true)).SelectionHash!;

        var result = await service.DecideManyAsync(Governance, new MetadataProposalFilter(), true, hash, null);

        (result.Selected, result.Decided, result.ConflictCounts[MetadataDecisionStatus.StateChanged], result.Conflicts.Count).ShouldBe((151, 1, 150, MetadataBulkResult.MaxListedConflicts));
    }

    [Fact]
    public async Task An_interrupted_run_reports_how_far_it_came()
    {
        for (var i = 0; i < MetadataProposalLimits.ChunkSize + 1; i++)
        {
            await AddAsync($"p{i:0000}", $"erp.s.t{i:0000}");
        }

        var service = Service(new FakeProposalWrites { Outcome = p => p.Id == "p1000" ? throw new InvalidOperationException("store down") : MetadataDecisionStatus.Decided });
        var hash = (await service.PreviewAsync(Governance, new MetadataProposalFilter(), true)).SelectionHash!;

        var result = await service.DecideManyAsync(Governance, new MetadataProposalFilter(), true, hash, null);

        (result.Status, result.Selected, result.Decided).ShouldBe((MetadataBulkStatus.Interrupted, 1001, 1000));
        (await service.PreviewAsync(Governance, new MetadataProposalFilter(), true)).Selected.ShouldBe(1, "the rest is still pending");
    }

    [Fact]
    public async Task A_part_is_split_by_the_number_of_tables_a_catalog_write_takes()
    {
        for (var i = 0; i < 12; i++)
        {
            await AddAsync($"p{i:00}", $"erp.s.t{i / 2:00}", i % 2 == 0 ? MetadataProposalKinds.TableDisplayName : MetadataProposalKinds.TableDescription);
        }

        var writes = new FakeProposalWrites { MaxTablesPerSet = 4 };
        var service = Service(writes);
        var hash = (await service.PreviewAsync(Governance, new MetadataProposalFilter(), true)).SelectionHash!;

        (await service.DecideManyAsync(Governance, new MetadataProposalFilter(), true, hash, null)).Decided.ShouldBe(12);

        writes.SetTables.ShouldBe([4, 2]);
        writes.Sets.ShouldBe([8, 4]);
    }

    [Theory]
    [InlineData("old", "older")]
    [InlineData("newer", "older")]
    [InlineData("old", "newer")]
    public async Task Only_the_latest_proposal_of_a_text_reaches_the_catalog_wherever_the_older_one_stands_in_the_set(string olderExpects, string olderProposes)
    {
        // The older proposal is the first of the set and the newer one the last, more than a part apart.
        await AddAsync("p0000", "erp.s.t", column: "x", value: olderProposes);
        for (var i = 1; i <= MetadataProposalLimits.ChunkSize; i++)
        {
            await AddAsync($"p{i:0000}", "erp.s.t", column: $"c{i}");
        }

        var older = (await _store.FindAsync("p0000"))! with { Id = "p0001a", CurrentValue = olderExpects };
        await _store.AddAsync(older);
        await _store.AddAsync(older with { Id = "p9999", ColumnName = "X", CurrentValue = "old", ProposedValue = "newer", StateHash = MetadataStateHash.Compute("newer"), SubmittedAt = T0.AddMinutes(1) });

        // Compares and writes like the catalog: every column starts with "old".
        var catalog = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var writes = new FakeProposalWrites
        {
            Outcome = p =>
            {
                var current = catalog.GetValueOrDefault(p.ColumnName!, "old");
                if (current != p.CurrentValue && current != p.ProposedValue)
                {
                    return MetadataDecisionStatus.StateChanged;
                }

                catalog[p.ColumnName!] = p.ProposedValue!;
                return MetadataDecisionStatus.Decided;
            },
        };
        var service = Service(writes);
        var preview = await service.PreviewAsync(Governance, new MetadataProposalFilter(), true);
        preview.Selected.ShouldBe(MetadataProposalLimits.ChunkSize + 3);

        var result = await service.DecideManyAsync(Governance, new MetadataProposalFilter(), true, preview.SelectionHash!, null);

        catalog["x"].ShouldBe("newer");
        result.Decided.ShouldBe(MetadataProposalLimits.ChunkSize + 1);
        result.Conflicts.OrderBy(c => c.ProposalId).ShouldBe([new("p0000", MetadataDecisionStatus.StateChanged), new("p0001a", MetadataDecisionStatus.StateChanged)]);
        (await _store.FindAsync("p0000"))!.Status.ShouldBe(MetadataProposalStatus.Pending);
    }

    [Fact]
    public async Task Only_a_governance_admin_previews_or_decides_a_set_and_a_rejection_needs_a_reason()
    {
        await AddAsync("a", "erp.s.t");
        _owners.AssignOwner(new TableIdentifier("erp", "s", "t"), OwnerEntry(Owner));
        var service = Service(new FakeProposalWrites());
        var hash = (await service.PreviewAsync(Governance, new MetadataProposalFilter(), false)).SelectionHash!;

        (await service.PreviewAsync(User(Owner), new MetadataProposalFilter(), false)).Status.ShouldBe(MetadataBulkStatus.Forbidden);
        (await service.DecideManyAsync(User(Owner), new MetadataProposalFilter(), false, hash, "no")).Status.ShouldBe(MetadataBulkStatus.Forbidden);
        (await service.DecideManyAsync(Governance, new MetadataProposalFilter(), false, hash, null)).Status.ShouldBe(MetadataBulkStatus.InvalidReason);
    }

    private static ContainerOwnerEntry OwnerEntry(string sid) => new() { AdSid = new Sid(sid), IsActive = true };
}
