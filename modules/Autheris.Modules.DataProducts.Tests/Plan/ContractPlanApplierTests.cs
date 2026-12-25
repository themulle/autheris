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

    private static (ContractPlanApplier Applier, FakeProposalStore Proposals) Create(FakeContractStore store)
    {
        var proposals = new FakeProposalStore();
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
    [Trait("Category", "Security")]
    public async Task A_changed_critical_rule_is_stored_as_a_proposal_with_both_definitions()
    {
        var store = new FakeContractStore();
        var (applier, proposals) = Create(store);
        await applier.ApplyAsync(await PlanAsync(store, Document(objectBody: Quality)), null, "S-1", TimeSpan.FromDays(14));
        var before = (await store.FindByTableKeyAsync("acme.sales.orders"))!.Assertions.Single();
        var plan = await PlanAsync(store, Document(objectBody: Quality.Replace("mustBe: 0", "mustBe: 100", StringComparison.Ordinal)));

        await applier.ApplyAsync(plan, plan.PlanHash, "S-1", TimeSpan.FromDays(14));

        (await store.FindByTableKeyAsync("acme.sales.orders"))!.Assertions.Single().ShouldBe(before);
        var proposal = proposals.Added.Single();
        proposal.ChangeKind.ShouldBe("assertion.no-nulls");
        proposal.CurrentValue!.ShouldContain("mustBe=0");
        proposal.ProposedValue!.ShouldContain("mustBe=100");
        proposal.ProposedValue!.ShouldContain("CRITICAL");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_result_that_arrives_between_plan_and_apply_is_kept()
    {
        var rule = new StoredAssertion("old", AssertionType.RowCount, null, "{}", AssertionSeverity.Critical, AssertionState.Pass, null, T0, T0.AddDays(1));
        var store = new FakeContractStore().With(Existing(ContractEnforcement.Block, rule));
        var plan = await PlanAsync(store, Document());
        var failed = rule with { State = AssertionState.Fail, ReasonCode = "LATE", EvaluatedAt = T0.AddHours(1), ExpiresAt = T0.AddDays(2) };
        store.With(Existing(ContractEnforcement.Block, failed));
        var (applier, _) = Create(store);

        (await applier.ApplyAsync(plan, plan.PlanHash, "S-1", TimeSpan.FromDays(14))).Contracts.ShouldBe(1);

        var stored = (await store.FindByTableKeyAsync("acme.sales.orders"))!;
        (stored.Version, stored.Assertions.Single()).ShouldBe(("2.0.0", failed));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_reason_of_non_personal_reaches_the_reviewer()
    {
        var store = new FakeContractStore();
        var plan = await PlanAsync(store, Document(objectBody: "  customProperties:\n    - property: autheris_nonPersonal\n      value: true\n      description: Technical counter\n"));
        var (applier, proposals) = Create(store);

        await applier.ApplyAsync(plan, plan.PlanHash, "S-1", TimeSpan.FromDays(14));

        var proposal = proposals.Added.Single();
        (proposal.ChangeKind, proposal.ProposedValue, proposal.Justification).ShouldBe(("table.nonPersonal", "true", "Technical counter"));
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

    [Fact]
    [Trait("Category", "Security")]
    public async Task Going_back_to_a_draft_is_stored_as_a_proposal_and_leaves_the_contract_active()
    {
        var store = new FakeContractStore().With(Existing(ContractEnforcement.Block));
        var plan = await PlanAsync(store, Document(status: "draft"));
        var (applier, proposals) = Create(store);

        await applier.ApplyAsync(plan, plan.PlanHash, "S-1", TimeSpan.FromDays(14));

        (await store.FindByTableKeyAsync("acme.sales.orders"))!.Status.ShouldBe(DataContractStatus.Active);
        proposals.Added.Single(p => p.ChangeKind == "contract.status").ProposedValue.ShouldBe("DRAFT");
    }

    [Fact]
    public async Task A_contract_that_is_taken_over_keeps_its_row_and_names_the_new_source()
    {
        var store = new FakeContractStore().With(Existing(ContractEnforcement.Block) with { Status = DataContractStatus.Deprecated, SourceContractId = "whole-schema" });
        var plan = await PlanAsync(store, Document());
        var (applier, _) = Create(store);

        await applier.ApplyAsync(plan, plan.PlanHash, "S-1", TimeSpan.FromDays(14));

        var stored = (await store.FindByTableKeyAsync("acme.sales.orders"))!;
        (stored.Id, stored.SourceContractId, stored.SourceObject, stored.Status, stored.Enforcement).ShouldBe(("contract-orders", "c-1", "orders", DataContractStatus.Active, ContractEnforcement.Block));
    }

    [Fact]
    public async Task Applying_the_same_metadata_twice_stores_each_proposal_once()
    {
        var store = new FakeContractStore();
        var yaml = Document(objectBody: "  businessName: Orders of a customer\n  dataGranularityDescription: One row per order\n");
        var (applier, proposals) = Create(store);

        var first = await PlanAsync(store, yaml);
        (await applier.ApplyAsync(first, first.PlanHash, "S-1", TimeSpan.FromDays(14))).Proposals.ShouldBe(2);
        var second = await PlanAsync(store, yaml);
        (await applier.ApplyAsync(second, second.PlanHash, "S-1", TimeSpan.FromDays(14))).Proposals.ShouldBe(0);

        proposals.Added.Select(p => p.ChangeKind).Order().ShouldBe(["table.displayName", "table.granularity"]);
    }

    [Fact]
    public void A_change_kind_fits_its_column_and_stays_distinct_for_long_assertion_ids()
    {
        var a = MetadataProposalKinds.Of("assertion." + new string('a', 100) + "1");
        var b = MetadataProposalKinds.Of("assertion." + new string('a', 100) + "2");

        a.Length.ShouldBe(MetadataProposal.MaxChangeKindLength);
        a.ShouldNotBe(b);
        MetadataProposalKinds.Of("contract.enforcement").ShouldBe("contract.enforcement");
    }

    private sealed class State(FakeContractStore store) : IContractPlanState
    {
        public Task<IReadOnlyDictionary<string, TableLookup>> ResolveTablesAsync(string? dataSource, string? schemaName, IReadOnlySet<string> tableNames, CancellationToken ct) =>
            Task.FromResult<IReadOnlyDictionary<string, TableLookup>>(tableNames.Contains("orders") ? new Dictionary<string, TableLookup> { ["orders"] = new(Orders, false) } : []);

        public async Task<IReadOnlyDictionary<string, StoredContract>> FindContractsAsync(IReadOnlyCollection<string> tableKeys, CancellationToken ct) =>
            (await store.LoadAllAsync(ct)).Contracts.Where(c => tableKeys.Contains(c.TableKey)).ToDictionary(c => c.TableKey);

        public Task<IReadOnlyList<TableRelation>> ListRelationsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<TableRelation>>([]);
    }
}
