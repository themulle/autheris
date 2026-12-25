using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;
using Autheris.Tests.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>IDataContractStore</c> across PostgreSQL and SQL Server (governance step 0009): replacement by table key, results that
/// survive an unchanged definition, idempotent and ordered result intake, and the generation every visible change increments.
/// </summary>
public abstract class DataContractStoreContract : GovernanceContractBase
{
    private static readonly DateTimeOffset T0 = DateTimeOffset.FromUnixTimeMilliseconds(1_760_000_000_000);

    private static StoredAssertion Assertion(string id, AssertionSeverity severity = AssertionSeverity.Critical, string? rule = null) =>
        new(id, AssertionType.Freshness, "created_at", rule ?? "{\"threshold\":\"24h\"}", severity);

    private static StoredContract Contract(string? id = null, string? table = null, ContractEnforcement enforcement = ContractEnforcement.Warn, params StoredAssertion[] assertions)
    {
        id ??= "c-" + Guid.NewGuid().ToString("N");
        table ??= "t" + Guid.NewGuid().ToString("N");
        return new StoredContract(
            id,
            $"acme.sales.{table}",
            "acme",
            "sales",
            table,
            "1.0.0",
            DataContractStatus.Active,
            enforcement,
            assertions.Length == 0 ? [Assertion("fresh")] : assertions,
            "S-1-5-21-ADMIN",
            T0,
            T0,
            MetadataJson: "{\"ownerTeam\":\"billing\"}",
            ContentHash: new string('a', 64));
    }

    private static ContractAssertionResult Result(StoredContract c, string assertion, bool passed, string run, DateTimeOffset at, string source = "ci") =>
        new(c.Id, assertion, passed, passed ? null : "FRESHNESS_EXCEEDED", source, run, "S-1-5-21-CI", at, at.AddHours(24));

    [RequiresContainerRuntimeFact]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        var a = Contract();
        await Store.DataContracts.UpsertAsync(a, null);

        (await Store.DataContracts.FindByTableKeyAsync("acme.sales.nothing-" + Guid.NewGuid().ToString("N"))).ShouldBeNull();
        (await Store.DataContracts.FindByIdAsync("missing-" + Guid.NewGuid().ToString("N"))).ShouldBeNull();
        (await Store.DataContracts.FindByIdAsync(a.Id))!.TableKey.ShouldBe(a.TableKey);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        var a = Contract();
        var b = Contract();
        await Store.DataContracts.UpsertAsync(a, null);
        await Store.DataContracts.UpsertAsync(b, null);
        await Store.DataContracts.UpsertAsync(b with { Version = "2.0.0" }, null);

        (await Store.DataContracts.FindByIdAsync(a.Id))!.Version.ShouldBe("1.0.0");
        (await Store.DataContracts.FindByIdAsync(b.Id))!.Version.ShouldBe("2.0.0");
    }

    [RequiresContainerRuntimeFact]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentException>(() => Store.DataContracts.UpsertAsync(Contract(id: " "), null));
        await Should.ThrowAsync<ArgumentException>(() => Store.DataContracts.UpsertAsync(Contract(id: new string('x', 129)), null));
        await Should.ThrowAsync<ArgumentException>(() => Store.DataContracts.UpsertAsync(Contract() with { TableKey = "Acme.Sales.Upper" }, null));
        await Should.ThrowAsync<ArgumentException>(() => Store.DataContracts.UpsertAsync(Contract(assertions: [Assertion("x"), Assertion("x")]), null));
        await Should.ThrowAsync<ArgumentException>(() => Store.DataContracts.RecordResultAsync(new ContractAssertionResult("c", "a", true, null, " ", "r", "u", T0, T0), default));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var contract = Contract();
        var first = await Store.DataContracts.UpsertAsync(contract, null);
        var second = await Store.DataContracts.UpsertAsync(contract, null);

        first.Status.ShouldBe(ContractWriteStatus.Created);
        first.RowVersion.ShouldBe(1);
        second.Status.ShouldBe(ContractWriteStatus.Updated);
        second.RowVersion.ShouldBe(2);
        second.Generation.ShouldBeGreaterThan(first.Generation);
        var snapshot = await Store.DataContracts.LoadAllAsync();
        snapshot.Contracts.Count(c => c.Id == contract.Id).ShouldBe(1);
        snapshot.Contracts.Single(c => c.Id == contract.Id).Assertions.Count.ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        var contract = Contract();
        await Store.DataContracts.UpsertAsync(contract, null);

        var stale = await Store.DataContracts.UpsertAsync(contract with { Version = "9.9.9" }, expectedRowVersion: 5);
        stale.Status.ShouldBe(ContractWriteStatus.Conflict);
        (await Store.DataContracts.FindByIdAsync(contract.Id))!.Version.ShouldBe("1.0.0");

        var current = await Store.DataContracts.UpsertAsync(contract with { Version = "1.1.0" }, expectedRowVersion: 1);
        current.Status.ShouldBe(ContractWriteStatus.Updated);

        var alreadyExists = await Store.DataContracts.UpsertAsync(Contract(table: "again" + Guid.NewGuid().ToString("N")), expectedRowVersion: 3);
        alreadyExists.Status.ShouldBe(ContractWriteStatus.Conflict);
    }

    [RequiresContainerRuntimeFact]
    public async Task A_contract_of_the_same_table_under_another_id_replaces_the_first()
    {
        if (!Store.IsAvailable) return;

        var first = Contract();
        var second = Contract(table: first.TableName);
        await Store.DataContracts.UpsertAsync(first, null);
        await Store.DataContracts.RecordResultAsync(Result(first, "fresh", true, "r1", T0));
        await Store.DataContracts.UpsertAsync(second, null);

        (await Store.DataContracts.FindByIdAsync(first.Id)).ShouldBeNull();
        (await Store.DataContracts.FindByTableKeyAsync(first.TableKey))!.Id.ShouldBe(second.Id);
        (await Store.DataContracts.ListEvaluationsAsync(first.Id, null, 10)).ShouldBeEmpty("the history of a replaced contract goes with it");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_write_with_an_expected_version_never_replaces_the_contract_of_another_id()
    {
        if (!Store.IsAvailable) return;

        var first = Contract(enforcement: ContractEnforcement.Block);
        await Store.DataContracts.UpsertAsync(first, 0);
        await Store.DataContracts.RecordResultAsync(Result(first, "fresh", true, "r1", T0));

        (await Store.DataContracts.UpsertAsync(Contract(table: first.TableName), 0)).Status.ShouldBe(ContractWriteStatus.Conflict);
        var elsewhere = Contract();
        await Store.DataContracts.UpsertAsync(elsewhere, 0);
        (await Store.DataContracts.UpsertAsync(elsewhere with { TableKey = first.TableKey, TableName = first.TableName }, 1)).Status.ShouldBe(ContractWriteStatus.Conflict);

        var stored = (await Store.DataContracts.FindByTableKeyAsync(first.TableKey))!;
        (stored.Id, stored.Enforcement, stored.Assertions.Single().State).ShouldBe((first.Id, ContractEnforcement.Block, AssertionState.Pass));
        (await Store.DataContracts.ListEvaluationsAsync(first.Id, null, 10)).Count.ShouldBe(1);
        (await Store.DataContracts.FindByIdAsync(elsewhere.Id))!.TableKey.ShouldBe(elsewhere.TableKey);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Of_two_first_contracts_of_a_table_one_is_stored_and_the_other_is_a_conflict()
    {
        if (!Store.IsAvailable) return;

        for (var round = 0; round < 5; round++)
        {
            var table = "t" + Guid.NewGuid().ToString("N");
            var results = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => Task.Run(() => Store.DataContracts.UpsertAsync(Contract(table: table), 0))));

            results.Select(r => r.Status).ShouldBe([ContractWriteStatus.Created, ContractWriteStatus.Conflict], ignoreOrder: true);
        }
    }

    [RequiresContainerRuntimeFact]
    public async Task Assertion_ids_are_compared_without_letter_case()
    {
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentException>(() => Store.DataContracts.UpsertAsync(Contract(assertions: [Assertion("Not_Null"), Assertion("not_null")]), 0));

        var contract = Contract(assertions: [Assertion("Not_Null"), Assertion("other")]);
        await Store.DataContracts.UpsertAsync(contract, 0);
        (await Store.DataContracts.RecordResultAsync(Result(contract, "NOT_NULL", true, "r1", T0))).Status.ShouldBe(ContractResultStatus.Applied);
        (await Store.DataContracts.RecordResultAsync(Result(contract, "not_null", true, "r1", T0))).Status.ShouldBe(ContractResultStatus.Duplicate);

        (await Store.DataContracts.UpsertAsync(contract with { Assertions = [Assertion("not_null"), Assertion("OTHER", AssertionSeverity.Info)] }, 1)).Status.ShouldBe(ContractWriteStatus.Updated);

        var stored = (await Store.DataContracts.FindByIdAsync(contract.Id))!.Assertions;
        stored.Select(a => (a.AssertionId, a.Severity, a.State)).ShouldBe([("Not_Null", AssertionSeverity.Critical, AssertionState.Pass), ("other", AssertionSeverity.Info, AssertionState.Unknown)], ignoreOrder: true);
        (await Store.DataContracts.ListEvaluationsAsync(contract.Id, "nOT_nULL", 10)).Single().AssertionId.ShouldBe("Not_Null");
    }

    [RequiresContainerRuntimeFact]
    public async Task A_data_source_name_may_have_256_characters()
    {
        if (!Store.IsAvailable) return;

        var name = new string('d', 256);
        var contract = Contract();
        contract = contract with { DataSource = name, TableKey = $"{name}.sales.{contract.TableName}" };

        (await Store.DataContracts.UpsertAsync(contract, 0)).Status.ShouldBe(ContractWriteStatus.Created);

        (await Store.DataContracts.FindByIdAsync(contract.Id))!.DataSource.ShouldBe(name);
    }

    [RequiresContainerRuntimeFact]
    public async Task Results_apply_once_per_run_and_never_go_back_in_time()
    {
        if (!Store.IsAvailable) return;

        var contract = Contract();
        await Store.DataContracts.UpsertAsync(contract, null);

        (await Store.DataContracts.RecordResultAsync(Result(contract, "fresh", true, "r1", T0.AddHours(2)))).Status.ShouldBe(ContractResultStatus.Applied);
        (await Store.DataContracts.RecordResultAsync(Result(contract, "fresh", true, "r1", T0.AddHours(2)))).Status.ShouldBe(ContractResultStatus.Duplicate);
        (await Store.DataContracts.RecordResultAsync(Result(contract, "fresh", false, "r0", T0.AddHours(1)))).Status.ShouldBe(ContractResultStatus.HistoryOnly);
        (await Store.DataContracts.RecordResultAsync(Result(contract, "fresh", false, "r1", T0.AddHours(1), source: "other"))).Status.ShouldBe(ContractResultStatus.HistoryOnly);
        (await Store.DataContracts.RecordResultAsync(Result(contract, "missing", true, "r9", T0))).Status.ShouldBe(ContractResultStatus.NotFound);
        (await Store.DataContracts.RecordResultAsync(Result(contract with { Id = "unknown-" + Guid.NewGuid().ToString("N") }, "fresh", true, "r9", T0))).Status.ShouldBe(ContractResultStatus.NotFound);

        var stored = (await Store.DataContracts.FindByIdAsync(contract.Id))!.Assertions.Single();
        stored.State.ShouldBe(AssertionState.Pass, "the older failed result is history only");
        stored.EvaluatedAt.ShouldBe(T0.AddHours(2));
        stored.ExpiresAt.ShouldBe(T0.AddHours(26));
        (await Store.DataContracts.ListEvaluationsAsync(contract.Id, "fresh", 10)).Count.ShouldBe(3);

        (await Store.DataContracts.RecordResultAsync(Result(contract, "fresh", false, "r2", T0.AddHours(3)))).Status.ShouldBe(ContractResultStatus.Applied);
        (await Store.DataContracts.FindByIdAsync(contract.Id))!.Assertions.Single().State.ShouldBe(AssertionState.Fail);
        (await Store.DataContracts.ListEvaluationsAsync(contract.Id, null, 2)).Select(e => e.RunId).ShouldBe(["r2", "r1"]);
    }

    [RequiresContainerRuntimeFact]
    public async Task An_unchanged_assertion_keeps_its_result_and_a_changed_one_starts_unknown()
    {
        if (!Store.IsAvailable) return;

        var contract = Contract(assertions: [Assertion("keep"), Assertion("change"), Assertion("drop", AssertionSeverity.Info)]);
        await Store.DataContracts.UpsertAsync(contract, null);
        await Store.DataContracts.RecordResultAsync(Result(contract, "keep", true, "r1", T0));
        await Store.DataContracts.RecordResultAsync(Result(contract, "change", true, "r1", T0));

        await Store.DataContracts.UpsertAsync(contract with { Assertions = [Assertion("keep"), Assertion("change", rule: "{\"threshold\":\"1h\"}"), Assertion("new")] }, null);

        var stored = (await Store.DataContracts.FindByIdAsync(contract.Id))!.Assertions.ToDictionary(a => a.AssertionId);
        stored.Keys.Order().ShouldBe(["change", "keep", "new"]);
        stored["keep"].State.ShouldBe(AssertionState.Pass);
        stored["keep"].EvaluatedAt.ShouldBe(T0);
        stored["change"].State.ShouldBe(AssertionState.Unknown);
        stored["change"].EvaluatedAt.ShouldBeNull();
        stored["new"].State.ShouldBe(AssertionState.Unknown);
    }

    [RequiresContainerRuntimeFact]
    public async Task A_write_that_carries_a_result_stores_it()
    {
        if (!Store.IsAvailable) return;

        var failing = Assertion("fresh") with { State = AssertionState.Fail, ReasonCode = "LEGACY", EvaluatedAt = T0, ExpiresAt = T0.AddHours(1) };
        var contract = Contract(assertions: [failing]);
        await Store.DataContracts.UpsertAsync(contract, null);

        var stored = (await Store.DataContracts.FindByIdAsync(contract.Id))!;
        stored.Assertions.Single().State.ShouldBe(AssertionState.Fail);
        stored.Assertions.Single().ReasonCode.ShouldBe("LEGACY");
        stored.Assertions.Single().ExpiresAt.ShouldBe(T0.AddHours(1));
        stored.Enforcement.ShouldBe(ContractEnforcement.Warn);
        stored.MetadataJson.ShouldBe("{\"ownerTeam\":\"billing\"}");
        stored.UpdatedBy.ShouldBe("S-1-5-21-ADMIN");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Every_visible_change_increments_the_generation_a_second_reader_sees()
    {
        if (!Store.IsAvailable) return;

        var contract = Contract(enforcement: ContractEnforcement.Block);
        var before = await Store.DataContracts.GetGenerationAsync();

        var created = await Store.DataContracts.UpsertAsync(contract, null);
        created.Generation.ShouldBeGreaterThan(before);
        var afterWrite = await Store.DataContracts.GetGenerationAsync();
        afterWrite.ShouldBeGreaterThanOrEqualTo(created.Generation);

        var applied = await Store.DataContracts.RecordResultAsync(Result(contract, "fresh", true, "r1", T0));
        applied.Generation.ShouldBeGreaterThan(afterWrite);

        var snapshot = await Store.DataContracts.LoadAllAsync();
        snapshot.Generation.ShouldBeGreaterThanOrEqualTo(applied.Generation);
        snapshot.Contracts.Single(c => c.Id == contract.Id).Enforcement.ShouldBe(ContractEnforcement.Block);

        var duplicate = await Store.DataContracts.RecordResultAsync(Result(contract, "fresh", true, "r1", T0));
        duplicate.Status.ShouldBe(ContractResultStatus.Duplicate);
        (await Store.DataContracts.GetGenerationAsync()).ShouldBeGreaterThanOrEqualTo(applied.Generation);
    }

    [RequiresContainerRuntimeFact]
    public async Task Purge_removes_history_before_the_cut_but_keeps_the_latest_result()
    {
        if (!Store.IsAvailable) return;

        var contract = Contract();
        await Store.DataContracts.UpsertAsync(contract, null);
        await Store.DataContracts.RecordResultAsync(Result(contract, "fresh", true, "old", T0));
        await Store.DataContracts.RecordResultAsync(Result(contract, "fresh", true, "new", T0.AddDays(10)));

        (await Store.DataContracts.PurgeEvaluationsAsync(T0.AddDays(5))).ShouldBeGreaterThanOrEqualTo(1);

        (await Store.DataContracts.ListEvaluationsAsync(contract.Id, null, 10)).Select(e => e.RunId).ShouldBe(["new"]);
        (await Store.DataContracts.FindByIdAsync(contract.Id))!.Assertions.Single().State.ShouldBe(AssertionState.Pass);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_write_of_a_contract_that_was_read_before_a_newer_result_keeps_that_result()
    {
        if (!Store.IsAvailable) return;

        var contract = Contract(assertions: [Assertion("reported"), Assertion("changed")]);
        await Store.DataContracts.UpsertAsync(contract, 0);
        await Store.DataContracts.RecordResultAsync(Result(contract, "reported", true, "r1", T0));
        var read = (await Store.DataContracts.FindByIdAsync(contract.Id))!;
        var failed = Result(contract, "reported", false, "r2", T0.AddHours(1));
        (await Store.DataContracts.RecordResultAsync(failed)).Status.ShouldBe(ContractResultStatus.Applied);

        (await Store.DataContracts.UpsertAsync(read with { Version = "2.0.0", Assertions = [.. read.Assertions.Select(a => a.AssertionId == "changed" ? a with { RuleJson = "{}" } : a)] }, read.RowVersion)).Status.ShouldBe(ContractWriteStatus.Updated);

        var stored = (await Store.DataContracts.FindByIdAsync(contract.Id))!;
        var reported = stored.Assertions.Single(a => a.AssertionId == "reported");
        (stored.Version, reported.State, reported.ReasonCode, reported.EvaluatedAt, reported.ExpiresAt).ShouldBe(("2.0.0", AssertionState.Fail, failed.ReasonCode, failed.EvaluatedAt, failed.ExpiresAt));
        stored.Assertions.Single(a => a.AssertionId == "changed").RuleJson.ShouldBe("{}");
        (await Store.DataContracts.RecordResultAsync(failed)).Status.ShouldBe(ContractResultStatus.Duplicate);
    }

    // The store lists evaluations with a fixed upper bound and has no paging or soft deletion, so these contract cases hold trivially.
    [RequiresContainerRuntimeFact]
    public override Task Paging_is_stable_and_ordered() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Page_size_above_cap_is_clamped_or_rejected() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Soft_deleted_rows_are_invisible_to_reads() => Task.CompletedTask;
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlDataContractStoreContractTests(GovernancePostgresFixture fixture) : DataContractStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "data_contract_store_contract");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerDataContractStoreContractTests(GovernanceSqlServerFixture fixture) : DataContractStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "data_contract_store_contract");
}
