namespace Autheris.Modules.DataProducts.Tests.Plan;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Odcs;
using Autheris.Modules.DataProducts.Plan;
using Autheris.Modules.DataProducts.Tests.Results;
using Shouldly;

public sealed class ContractPlanApplierTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private static readonly ResolvedTable Orders = new(
        new TableIdentifier("acme", "sales", "orders"),
        [new ResolvedColumn("id", null, false, null)],
        "CONFIDENTIAL",
        5,
        false,
        ["tenant_id"]);

    private sealed class State(FakeContractStore store) : IContractPlanState
    {
        public Task<TableLookup> ResolveTableAsync(string? schemaName, string tableName, CancellationToken ct) =>
            Task.FromResult(tableName == "orders" ? new TableLookup(Orders, false) : TableLookup.NotFound);

        public Task<StoredContract?> FindContractAsync(string tableKey, CancellationToken ct) => store.FindByTableKeyAsync(tableKey, ct);
    }

    private sealed class Proposals : IMetadataProposalStore
    {
        public List<MetadataImportRun> Runs { get; } = [];

        public List<MetadataProposal> Added { get; } = [];

        public Task RecordRunAsync(MetadataImportRun run, CancellationToken ct = default)
        {
            Runs.Add(run);
            return Task.CompletedTask;
        }

        public Task<bool> MarkRunAppliedAsync(string runId, DateTimeOffset appliedAt, string? countsJson, CancellationToken ct = default)
        {
            var i = Runs.FindIndex(r => r.Id == runId);
            Runs[i] = Runs[i] with { AppliedAt = appliedAt, CountsJson = countsJson };
            return Task.FromResult(true);
        }

        public Task AddAsync(MetadataProposal proposal, CancellationToken ct = default)
        {
            Added.Add(proposal);
            return Task.CompletedTask;
        }

        public Task<MetadataProposal?> FindAsync(string id, CancellationToken ct = default) => Task.FromResult(Added.FirstOrDefault(p => p.Id == id));

        public Task<IReadOnlyList<MetadataProposal>> ListPendingAsync(DateTimeOffset now, int limit, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<MetadataProposal>>(Added);

        public Task<MetadataTransitionOutcome> TryRecordDecisionAsync(string id, MetadataProposalStatus status, string decidedBy, DateTimeOffset decidedAt, string? reason, string? expectedStateHash, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> TryRevertAsync(string id, MetadataProposalStatus from, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<int> ExpireDueAsync(DateTimeOffset now, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private static string Document(string contractBody = "", string objectBody = "", string status = "active") => $$"""
        apiVersion: v3.2.0
        kind: DataContract
        id: c-1
        version: 2.0.0
        status: {{status}}
        servers:
          - server: prod-db
            type: postgres
            environment: prod
            host: db.example.org
            database: d
            schema: sales
        {{contractBody}}
        schema:
          - name: orders
        {{Indent(objectBody)}}
        """;

    private static string Indent(string body) => string.Join('\n', body.Split('\n').Select(l => l.Length == 0 ? l : "  " + l));

    private static async Task<ContractPlan> PlanAsync(FakeContractStore store, string yaml) =>
        await new ContractPlanBuilder(new State(store)).BuildAsync([OdcsReader.Read(yaml, FixtureFiles.Options()).Contract], "prod");

    private static (ContractPlanApplier Applier, Proposals Proposals) Create(FakeContractStore store)
    {
        var proposals = new Proposals();
        return (new ContractPlanApplier(store, proposals, new Microsoft.Extensions.Time.Testing.FakeTimeProvider(T0)), proposals);
    }

    private static StoredContract Existing(ContractEnforcement enforcement, params StoredAssertion[] assertions) => new(
        "contract-orders", "acme.sales.orders", "acme", "sales", "orders", "1.0.0", DataContractStatus.Active, enforcement, assertions, "S-1", T0, T0, RowVersion: 1);

    private const string Quality = "  quality:\n    - id: no-nulls\n      type: library\n      metric: nullValues\n      mustBe: 0\n      severity: critical\n";

    [Fact]
    public async Task A_new_contract_is_created_with_its_assertions_in_warn_mode_and_the_run_is_recorded()
    {
        var store = new FakeContractStore();
        var plan = await PlanAsync(store, Document(objectBody: Quality));
        var (applier, proposals) = Create(store);

        var result = await applier.ApplyAsync(plan, null, "S-1-5-21-CI", TimeSpan.FromDays(14), "abc123", "repo");

        result.Status.ShouldBe(ContractApplyStatus.Applied);
        result.Contracts.ShouldBe(1);
        var stored = (await store.FindByTableKeyAsync("acme.sales.orders"))!;
        stored.Status.ShouldBe(DataContractStatus.Active);
        stored.Enforcement.ShouldBe(ContractEnforcement.Warn);
        stored.Version.ShouldBe("2.0.0");
        stored.SourceContractId.ShouldBe("c-1");
        stored.UpdatedBy.ShouldBe("S-1-5-21-CI");
        stored.Assertions.Single().AssertionId.ShouldBe("no-nulls");
        stored.Assertions.Single().Severity.ShouldBe(AssertionSeverity.Critical);
        var run = proposals.Runs.Single();
        run.PlanHash.ShouldBe(plan.PlanHash);
        run.AppliedAt.ShouldBe(T0);
        run.CommitId.ShouldBe("abc123");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_plan_with_a_rejection_writes_nothing()
    {
        var store = new FakeContractStore();
        var plan = await new ContractPlanBuilder(new State(store)).BuildAsync([OdcsReader.Read(Document(), FixtureFiles.Options()).Contract], "staging");
        var (applier, proposals) = Create(store);

        var result = await applier.ApplyAsync(plan, plan.PlanHash, "S-1", TimeSpan.FromDays(14));

        result.Status.ShouldBe(ContractApplyStatus.Rejected);
        store.Upserts.ShouldBe(0);
        proposals.Runs.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("0000")]
    [Trait("Category", "Security")]
    public async Task A_plan_with_a_proposal_needs_its_own_hash(string? hash)
    {
        var store = new FakeContractStore().With(Existing(ContractEnforcement.Block));
        var plan = await PlanAsync(store, Document("customProperties:\n  - property: autheris_enforcement\n    value: warn"));
        var (applier, proposals) = Create(store);

        var result = await applier.ApplyAsync(plan, hash, "S-1", TimeSpan.FromDays(14));

        result.Status.ShouldBe(ContractApplyStatus.HashRequired);
        store.Upserts.ShouldBe(0);
        proposals.Runs.ShouldBeEmpty();
        proposals.Added.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Lowering_the_enforcement_is_stored_as_a_proposal_and_leaves_the_stored_mode()
    {
        var store = new FakeContractStore().With(Existing(ContractEnforcement.Block));
        var plan = await PlanAsync(store, Document("customProperties:\n  - property: autheris_enforcement\n    value: warn"));
        var (applier, proposals) = Create(store);

        var result = await applier.ApplyAsync(plan, plan.PlanHash, "S-1", TimeSpan.FromDays(14));

        result.Status.ShouldBe(ContractApplyStatus.Applied);
        (await store.FindByTableKeyAsync("acme.sales.orders"))!.Enforcement.ShouldBe(ContractEnforcement.Block);
        var proposal = proposals.Added.Single(p => p.ChangeKind == "contract.enforcement");
        (proposal.CurrentValue, proposal.ProposedValue, proposal.Status).ShouldBe(("BLOCK", "WARN", MetadataProposalStatus.Pending));
        proposal.ExpiresAt.ShouldBe(T0.AddDays(14));
        proposal.SubmittedBy.ShouldBe("S-1");
        proposal.StateHash.ShouldBe(MetadataStateHash.Compute("acme.sales.orders", null, "contract.enforcement", "BLOCK"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Raising_the_enforcement_is_applied_directly()
    {
        var store = new FakeContractStore().With(Existing(ContractEnforcement.Warn));
        var plan = await PlanAsync(store, Document("customProperties:\n  - property: autheris_enforcement\n    value: block"));
        var (applier, _) = Create(store);

        await applier.ApplyAsync(plan, null, "S-1", TimeSpan.FromDays(14));

        (await store.FindByTableKeyAsync("acme.sales.orders"))!.Enforcement.ShouldBe(ContractEnforcement.Block);
    }

    [Fact]
    public async Task Existing_assertions_are_kept_and_new_ones_added()
    {
        var kept = new StoredAssertion("old", AssertionType.RowCount, null, "{}", AssertionSeverity.Critical);
        var store = new FakeContractStore().With(Existing(ContractEnforcement.Warn, kept));
        var plan = await PlanAsync(store, Document(objectBody: Quality));
        var (applier, _) = Create(store);

        await applier.ApplyAsync(plan, null, "S-1", TimeSpan.FromDays(14));

        (await store.FindByTableKeyAsync("acme.sales.orders"))!.Assertions.Select(a => a.AssertionId).ShouldBe(["no-nulls", "old"]);
    }

    [Fact]
    public async Task Controls_are_counted_as_not_applied_and_nothing_else_is_written_for_an_unchanged_plan()
    {
        var store = new FakeContractStore();
        var plan = await PlanAsync(store, Document(objectBody: "  customProperties:\n    - property: autheris_minGroupSize\n      value: 10\n"));
        var (applier, _) = Create(store);

        var result = await applier.ApplyAsync(plan, null, "S-1", TimeSpan.FromDays(14));

        result.NotApplied.ShouldBe(1);
        var again = await applier.ApplyAsync(await PlanAsync(store, Document()), null, "S-1", TimeSpan.FromDays(14));
        again.Contracts.ShouldBe(0, "an unchanged contract is not written again");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_contract_changed_since_the_plan_stops_the_apply_before_any_proposal()
    {
        var store = new FakeContractStore().With(Existing(ContractEnforcement.Block));
        var plan = await PlanAsync(store, Document("customProperties:\n  - property: autheris_enforcement\n    value: warn", Quality));
        store.With(Existing(ContractEnforcement.Block) with { RowVersion = 2 });
        var (applier, proposals) = Create(store);

        var result = await applier.ApplyAsync(plan, plan.PlanHash, "S-1", TimeSpan.FromDays(14));

        result.Status.ShouldBe(ContractApplyStatus.Conflict);
        proposals.Added.ShouldBeEmpty();
        proposals.Runs.Single().AppliedAt.ShouldBeNull();
    }
}
