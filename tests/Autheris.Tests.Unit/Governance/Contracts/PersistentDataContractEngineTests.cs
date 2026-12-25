namespace Autheris.Tests.Unit.Governance.Contracts;

using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Governance;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using static ContractTestSupport;

public sealed class PersistentDataContractEngineTests
{
    private static readonly TableIdentifier Orders = new("acme", "sales", "orders");

    private static DataContract Payload(
        TableIdentifier? table = null,
        string id = "contract-orders",
        DataContractStatus status = DataContractStatus.Active,
        params DataContractAssertion[] assertions) =>
        new(
            id,
            table ?? Orders,
            "1.0.0",
            status,
            ["id", "amount"],
            assertions.Length == 0 ? [new DataContractAssertion("a1", AssertionType.Freshness, "fresh", "created_at", "now() - ts < 24h", "24h")] : assertions,
            new DataContractSla(24, 0.5),
            "billing",
            T0,
            T0);

    private static (InMemoryDataContractStore Store, FakeTimeProvider Time, PersistentDataContractEngine Engine) Create()
    {
        var store = new InMemoryDataContractStore();
        var time = new FakeTimeProvider(T0);
        return (store, time, new PersistentDataContractEngine(store, new DataContractSnapshotProvider(store, time), time));
    }

    [Fact]
    public void Assertion_ids_that_differ_only_in_letter_case_and_data_source_names_above_the_limit_are_refused()
    {
        StoredContract Contract(string source, params string[] ids) => new(
            "c", "acme.sales.orders", source, "sales", "orders", "1.0.0", DataContractStatus.Active, ContractEnforcement.Warn,
            [.. ids.Select(i => new StoredAssertion(i, AssertionType.RowCount, null, null, AssertionSeverity.Info))], "S-1", T0, T0);

        Should.Throw<ArgumentException>(() => DataContractKeys.Validate(Contract("acme", "Not_Null", "not_null")));
        Should.Throw<ArgumentException>(() => DataContractKeys.Validate(Contract(new string('d', 257), "a")));
        Should.NotThrow(() => DataContractKeys.Validate(Contract(new string('d', 256), "a", "b")));
    }

    [Fact]
    public async Task The_legacy_shape_round_trips()
    {
        var (_, _, engine) = Create();

        await engine.RegisterContractAsync(Payload());
        var read = await engine.GetContractAsync(Orders);

        read.ShouldNotBeNull();
        read.Id.ShouldBe("contract-orders");
        read.Table.ShouldBe(Orders);
        read.Version.ShouldBe("1.0.0");
        read.Status.ShouldBe(DataContractStatus.Active);
        read.SchemaColumns.ShouldBe(["id", "amount"]);
        read.OwnerTeam.ShouldBe("billing");
        read.Sla.ShouldBe(new DataContractSla(24, 0.5));
        var assertion = read.Assertions.Single();
        assertion.Id.ShouldBe("a1");
        assertion.Type.ShouldBe(AssertionType.Freshness);
        assertion.Description.ShouldBe("fresh");
        assertion.Column.ShouldBe("created_at");
        assertion.Expression.ShouldBe("now() - ts < 24h");
        assertion.Threshold.ShouldBe("24h");
        assertion.IsPassing.ShouldBeTrue();
        (await engine.ListContractsAsync()).Select(c => c.Id).ShouldBe(["contract-orders"]);
    }

    [Fact]
    public async Task A_new_contract_starts_in_warn_mode()
    {
        var (store, _, engine) = Create();

        await engine.RegisterContractAsync(Payload());

        (await store.FindByIdAsync("contract-orders"))!.Enforcement.ShouldBe(ContractEnforcement.Warn);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Applying_a_contract_again_never_changes_its_enforcement_mode()
    {
        var (store, _, engine) = Create();
        await store.UpsertAsync(Contract(enforcement: ContractEnforcement.Block, assertions: [Assertion("a1")]), null);

        await engine.RegisterContractAsync(Payload());

        (await store.FindByIdAsync("contract-orders"))!.Enforcement.ShouldBe(ContractEnforcement.Block);
    }

    [Fact]
    public async Task The_writer_is_recorded()
    {
        var (store, _, engine) = Create();

        await engine.RegisterContractAsync(Payload(), "S-1-5-21-ADMIN");

        (await store.FindByIdAsync("contract-orders"))!.UpdatedBy.ShouldBe("S-1-5-21-ADMIN");
    }

    [Fact]
    public async Task A_result_is_kept_when_the_contract_is_applied_again_without_one()
    {
        var (_, _, engine) = Create();
        await engine.RegisterContractAsync(Payload());
        await engine.UpdateAssertionResultAsync("contract-orders", "a1", false, "late");

        await engine.RegisterContractAsync(Payload());

        var read = (await engine.GetContractAsync(Orders))!;
        read.Status.ShouldBe(DataContractStatus.Broken);
        read.Assertions.Single().FailureReason.ShouldBe("late");
    }

    [Fact]
    public async Task A_payload_with_a_failed_result_is_stored_with_it()
    {
        var (_, _, engine) = Create();
        var failing = new DataContractAssertion("a1", AssertionType.RowCount, "rows", Threshold: "1", IsPassing: false, FailureReason: "EMPTY", LastEvaluated: T0.AddHours(-1));

        await engine.RegisterContractAsync(Payload(assertions: failing));

        var read = (await engine.GetContractAsync(Orders))!;
        read.IsHealthy.ShouldBeFalse();
        read.Assertions.Single().FailureReason.ShouldBe("EMPTY");
        read.Assertions.Single().LastEvaluated.ShouldBe(T0.AddHours(-1));
        (await engine.IsTableHealthyAsync(Orders)).ShouldBeFalse();
    }

    [Fact]
    public async Task A_failed_result_breaks_the_contract_and_a_passing_one_repairs_it()
    {
        var (_, time, engine) = Create();
        await engine.RegisterContractAsync(Payload());

        (await engine.UpdateAssertionResultAsync("contract-orders", "a1", false, "48 hours old")).ShouldBeTrue();
        (await engine.GetContractAsync(Orders))!.Status.ShouldBe(DataContractStatus.Broken);

        time.Advance(TimeSpan.FromMinutes(5));
        (await engine.UpdateAssertionResultAsync("contract-orders", "a1", true)).ShouldBeTrue();

        (await engine.GetContractAsync(Orders))!.Status.ShouldBe(DataContractStatus.Active);
        (await engine.IsTableHealthyAsync(Orders)).ShouldBeTrue();
    }

    [Fact]
    public async Task An_unknown_contract_or_assertion_is_not_updated()
    {
        var (_, _, engine) = Create();
        await engine.RegisterContractAsync(Payload());

        (await engine.UpdateAssertionResultAsync("nope", "a1", false)).ShouldBeFalse();
        (await engine.UpdateAssertionResultAsync("contract-orders", "nope", false)).ShouldBeFalse();
        await Should.ThrowAsync<ArgumentException>(() => engine.UpdateAssertionResultAsync(" ", "a1", false));
    }

    [Fact]
    public async Task A_table_without_a_contract_is_healthy_and_has_none()
    {
        var (_, _, engine) = Create();

        (await engine.IsTableHealthyAsync(Orders)).ShouldBeTrue();
        (await engine.GetContractAsync(Orders)).ShouldBeNull();
        (await engine.ListContractsAsync()).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task An_unreadable_state_never_reports_a_table_healthy()
    {
        var (store, _, engine) = Create();
        store.FailReads = true;

        (await engine.IsTableHealthyAsync(Orders)).ShouldBeFalse();
        await Should.ThrowAsync<InvalidOperationException>(() => engine.ListContractsAsync());
    }

    [Fact]
    public async Task A_contract_of_the_same_table_under_another_id_replaces_the_first()
    {
        var (_, _, engine) = Create();
        await engine.RegisterContractAsync(Payload());

        await engine.RegisterContractAsync(Payload(id: "contract-orders-2"));

        (await engine.ListContractsAsync()).Select(c => c.Id).ShouldBe(["contract-orders-2"]);
    }

    [Fact]
    public async Task The_table_key_ignores_case()
    {
        var (_, _, engine) = Create();
        await engine.RegisterContractAsync(Payload());

        (await engine.GetContractAsync(new TableIdentifier("ACME", "Sales", "ORDERS")))!.Id.ShouldBe("contract-orders");
    }

    [Fact]
    public async Task Over_long_fields_are_refused_as_invalid_input()
    {
        var (_, _, engine) = Create();

        await Should.ThrowAsync<ArgumentException>(() => engine.RegisterContractAsync(Payload(id: new string('x', 200))));
        await Should.ThrowAsync<ArgumentNullException>(() => engine.RegisterContractAsync(null!));
    }

    [Fact]
    public async Task Two_engines_over_one_store_see_each_others_contracts()
    {
        var store = new InMemoryDataContractStore();
        var time = new FakeTimeProvider(T0);
        var a = new PersistentDataContractEngine(store, new DataContractSnapshotProvider(store, time), time);
        var b = new PersistentDataContractEngine(store, new DataContractSnapshotProvider(store, time), time);
        (await b.ListContractsAsync()).ShouldBeEmpty();

        await a.RegisterContractAsync(Payload());
        time.Advance(DataContractSnapshotProvider.DefaultPollInterval + TimeSpan.FromMilliseconds(1));

        (await b.GetContractAsync(Orders)).ShouldNotBeNull();
    }
}
