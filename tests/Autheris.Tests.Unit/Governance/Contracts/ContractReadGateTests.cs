namespace Autheris.Tests.Unit.Governance.Contracts;

using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Governance;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using static ContractTestSupport;

/// <summary>The state matrix of the contract read gate: OFF, WARN and BLOCK, arming, expiry and unreadable state.</summary>
[Trait("Category", "Security")]
public sealed class ContractReadGateTests
{
    private static readonly TableIdentifier Orders = new("acme", "sales", "orders");
    private static readonly DateTimeOffset Fresh = T0.AddMinutes(-10);
    private static readonly DateTimeOffset Later = T0.AddHours(1);

    private static StoredAssertion Pass(string id, AssertionSeverity severity = AssertionSeverity.Critical, DateTimeOffset? expires = null) =>
        Assertion(id, severity, state: AssertionState.Pass, at: Fresh, expires: expires ?? T0.AddHours(1));

    private static StoredAssertion Fail(string id, AssertionSeverity severity = AssertionSeverity.Critical) =>
        Assertion(id, severity, state: AssertionState.Fail, at: Fresh, expires: T0.AddHours(1));

    private static (InMemoryDataContractStore Store, FakeTimeProvider Time, ContractReadGate Gate) Create(params StoredContract[] contracts)
    {
        var store = new InMemoryDataContractStore();
        foreach (var contract in contracts)
        {
            store.Seed(contract);
        }

        var time = new FakeTimeProvider(T0);
        return (store, time, new ContractReadGate(new DataContractSnapshotProvider(store, time, TimeSpan.FromSeconds(5)), time));
    }

    private static async Task<ContractGateDecision> Decide(ContractEnforcement enforcement, DataContractStatus status = DataContractStatus.Active, params StoredAssertion[] assertions)
    {
        var (_, _, gate) = Create(Contract(enforcement: enforcement, status: status, assertions: assertions));
        return await gate.EvaluateAsync(Orders);
    }

    [Fact]
    public async Task A_table_without_a_contract_is_allowed()
    {
        var (_, _, gate) = Create(Contract("other", assertions: [Fail("fresh")]));

        (await gate.EvaluateAsync(Orders)).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task The_table_key_ignores_case()
    {
        var (_, _, gate) = Create(Contract(assertions: [Fail("fresh")]));

        (await gate.EvaluateAsync(new TableIdentifier("ACME", "Sales", "ORDERS"))).Outcome.ShouldBe(ContractGateOutcome.Deny);
    }

    [Fact]
    public async Task Off_never_restricts()
    {
        (await Decide(ContractEnforcement.Off, assertions: [Fail("fresh")])).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task A_draft_contract_never_restricts()
    {
        (await Decide(ContractEnforcement.Block, DataContractStatus.Draft, [Fail("fresh")])).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task Warn_warns_while_a_critical_assertion_is_broken()
    {
        var decision = await Decide(ContractEnforcement.Warn, assertions: [Fail("fresh")]);

        decision.Outcome.ShouldBe(ContractGateOutcome.Warn);
        decision.ReasonCode.ShouldBe(ContractGateReasons.Broken);
        decision.EvaluatedAt.ShouldBe(Fresh);
    }

    [Fact]
    public async Task Warn_allows_a_healthy_contract_and_a_failing_assertion_that_is_not_critical()
    {
        (await Decide(ContractEnforcement.Warn, assertions: [Pass("fresh")])).ShouldBe(ContractGateDecision.Allow);
        (await Decide(ContractEnforcement.Warn, assertions: [Pass("fresh"), Fail("info", AssertionSeverity.Info)])).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task Warn_does_not_warn_about_an_assertion_that_was_never_evaluated()
    {
        (await Decide(ContractEnforcement.Warn, assertions: [Assertion("fresh")])).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task Block_allows_when_every_critical_assertion_passes()
    {
        (await Decide(ContractEnforcement.Block, assertions: [Pass("a"), Pass("b")])).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task Block_denies_a_failed_critical_assertion_once_every_critical_assertion_has_a_result()
    {
        var decision = await Decide(ContractEnforcement.Block, assertions: [Pass("a"), Fail("b")]);

        decision.Outcome.ShouldBe(ContractGateOutcome.Deny);
        decision.IsDenied.ShouldBeTrue();
        decision.ReasonCode.ShouldBe(ContractGateReasons.Broken);
        decision.EvaluatedAt.ShouldBe(Fresh);
    }

    [Fact]
    public async Task Block_denies_an_expired_critical_result()
    {
        var decision = await Decide(ContractEnforcement.Block, assertions: [Pass("a", expires: T0.AddMinutes(-1))]);

        decision.Outcome.ShouldBe(ContractGateOutcome.Deny);
        decision.ReasonCode.ShouldBe(ContractGateReasons.Broken);
    }

    [Fact]
    public async Task A_result_expires_at_its_expiry_instant()
    {
        (await Decide(ContractEnforcement.Block, assertions: [Pass("a", expires: T0)])).Outcome.ShouldBe(ContractGateOutcome.Deny);
        (await Decide(ContractEnforcement.Block, assertions: [Pass("a", expires: T0.AddTicks(1))])).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task A_passing_result_without_an_expiry_counts_as_expired()
    {
        var noExpiry = Assertion("a", state: AssertionState.Pass, at: Fresh, expires: null);

        (await Decide(ContractEnforcement.Block, assertions: [noExpiry])).Outcome.ShouldBe(ContractGateOutcome.Deny);
    }

    [Fact]
    public async Task Stopping_the_feed_never_opens_a_table()
    {
        var (_, time, gate) = Create(Contract(assertions: [Pass("a", expires: T0.AddHours(1))]));
        (await gate.EvaluateAsync(Orders)).ShouldBe(ContractGateDecision.Allow);

        time.Advance(TimeSpan.FromHours(2));

        (await gate.EvaluateAsync(Orders)).Outcome.ShouldBe(ContractGateOutcome.Deny);
    }

    [Fact]
    public async Task Block_warns_until_every_critical_assertion_has_a_result()
    {
        var decision = await Decide(ContractEnforcement.Block, assertions: [Pass("a"), Assertion("b")]);

        decision.Outcome.ShouldBe(ContractGateOutcome.Warn);
        decision.ReasonCode.ShouldBe(ContractGateReasons.NotEvaluated);
    }

    [Fact]
    public async Task An_unarmed_block_contract_warns_about_a_failure_and_does_not_deny()
    {
        var decision = await Decide(ContractEnforcement.Block, assertions: [Fail("a"), Assertion("b")]);

        decision.Outcome.ShouldBe(ContractGateOutcome.Warn);
        decision.ReasonCode.ShouldBe(ContractGateReasons.Broken);
    }

    [Fact]
    public async Task The_first_result_of_the_last_critical_assertion_arms_the_contract()
    {
        var contract = Contract(assertions: [Pass("a"), Assertion("b")]);
        var (store, time, gate) = Create(contract);
        (await gate.EvaluateAsync(Orders)).Outcome.ShouldBe(ContractGateOutcome.Warn);

        await store.RecordResultAsync(new ContractAssertionResult(contract.Id, "b", false, "LATE", "ci", "r1", "S-1-5-21-CI", T0, T0.AddHours(1)));
        time.Advance(TimeSpan.FromSeconds(6));

        (await gate.EvaluateAsync(Orders)).Outcome.ShouldBe(ContractGateOutcome.Deny);
    }

    [Fact]
    public async Task Assertions_that_are_not_critical_never_decide_enforcement()
    {
        (await Decide(ContractEnforcement.Block, assertions: [Pass("a"), Fail("w", AssertionSeverity.Warning), Assertion("i", AssertionSeverity.Info)])).ShouldBe(ContractGateDecision.Allow);
        (await Decide(ContractEnforcement.Block, assertions: [Fail("w", AssertionSeverity.Warning)])).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task A_block_contract_without_critical_assertions_allows()
    {
        (await Decide(ContractEnforcement.Block, assertions: [Assertion("i", AssertionSeverity.Info)])).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task Without_any_loaded_state_every_read_is_denied_as_unavailable()
    {
        var (store, _, gate) = Create();
        store.FailReads = true;

        var decision = await gate.EvaluateAsync(Orders);

        decision.Outcome.ShouldBe(ContractGateOutcome.Deny);
        decision.ReasonCode.ShouldBe(ContractGateReasons.StateUnavailable);
    }

    [Fact]
    public async Task Unreadable_state_denies_a_table_whose_last_known_contract_blocks_even_when_it_was_healthy()
    {
        var (store, time, gate) = Create(Contract(assertions: [Pass("a", expires: T0.AddDays(1))]));
        (await gate.EvaluateAsync(Orders)).ShouldBe(ContractGateDecision.Allow);

        store.FailReads = true;
        time.Advance(TimeSpan.FromSeconds(6));

        var decision = await gate.EvaluateAsync(Orders);
        decision.Outcome.ShouldBe(ContractGateOutcome.Deny);
        decision.ReasonCode.ShouldBe(ContractGateReasons.StateUnavailable);
    }

    [Fact]
    public async Task Unreadable_state_keeps_serving_tables_without_a_blocking_contract()
    {
        var (store, time, gate) = Create(
            Contract("warned", ContractEnforcement.Warn, assertions: [Pass("a")]),
            Contract("off", ContractEnforcement.Off, assertions: [Fail("a")]));
        await gate.EvaluateAsync(new TableIdentifier("acme", "sales", "warned"));

        store.FailReads = true;
        time.Advance(TimeSpan.FromSeconds(6));

        (await gate.EvaluateAsync(new TableIdentifier("acme", "sales", "warned"))).ShouldBe(ContractGateDecision.Allow);
        (await gate.EvaluateAsync(new TableIdentifier("acme", "sales", "off"))).ShouldBe(ContractGateDecision.Allow);
        (await gate.EvaluateAsync(new TableIdentifier("acme", "sales", "unknown"))).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task Unreadable_state_still_lets_results_expire()
    {
        var (store, time, gate) = Create(Contract("warned", ContractEnforcement.Warn, assertions: [Pass("a", expires: T0.AddMinutes(30))]));
        (await gate.EvaluateAsync(new TableIdentifier("acme", "sales", "warned"))).ShouldBe(ContractGateDecision.Allow);

        store.FailReads = true;
        time.Advance(TimeSpan.FromHours(1));

        (await gate.EvaluateAsync(new TableIdentifier("acme", "sales", "warned"))).Outcome.ShouldBe(ContractGateOutcome.Warn);
    }

    [Fact]
    public async Task The_gate_recovers_when_the_state_is_readable_again()
    {
        var (store, time, gate) = Create(Contract(assertions: [Pass("a", expires: T0.AddDays(1))]));
        await gate.EvaluateAsync(Orders);
        store.FailReads = true;
        time.Advance(TimeSpan.FromSeconds(6));
        (await gate.EvaluateAsync(Orders)).Outcome.ShouldBe(ContractGateOutcome.Deny);

        store.FailReads = false;
        time.Advance(DataContractSnapshotProvider.RetryInterval + TimeSpan.FromMilliseconds(1));

        (await gate.EvaluateAsync(Orders)).ShouldBe(ContractGateDecision.Allow);
    }

    [Fact]
    public async Task An_unexpected_failure_of_the_provider_denies()
    {
        var gate = new ContractReadGate(new ThrowingProvider());

        var decision = await gate.EvaluateAsync(Orders);

        decision.Outcome.ShouldBe(ContractGateOutcome.Deny);
        decision.ReasonCode.ShouldBe(ContractGateReasons.StateUnavailable);
    }

    [Fact]
    public async Task Cancellation_is_not_turned_into_a_decision()
    {
        var gate = new ContractReadGate(new ThrowingProvider(new OperationCanceledException()));
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Should.ThrowAsync<OperationCanceledException>(async () => await gate.EvaluateAsync(Orders, cts.Token));
    }

    [Fact]
    public async Task A_decision_carries_a_code_and_a_time_and_nothing_of_the_rule()
    {
        var rule = "{\"expression\":\"SELECT secret_column FROM payroll\"}";
        var (_, _, gate) = Create(Contract(assertions: [Assertion("fresh", rule: rule, state: AssertionState.Fail, at: Fresh, expires: T0.AddHours(1)) with { Column = "secret_column", ReasonCode = "internal detail" }]));

        var decision = await gate.EvaluateAsync(Orders);

        decision.Outcome.ShouldBe(ContractGateOutcome.Deny);
        var text = decision.ToString();
        text.ShouldNotContain("secret_column");
        text.ShouldNotContain("payroll");
        text.ShouldNotContain("internal detail");
        typeof(ContractGateDecision).GetProperties(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance).Select(p => p.Name).Order().ShouldBe(["EvaluatedAt", "IsDenied", "Outcome", "ReasonCode"]);
    }

    private sealed class ThrowingProvider(Exception? failure = null) : IDataContractSnapshotProvider
    {
        public ValueTask<ContractStateView> GetAsync(CancellationToken ct = default) => throw (failure ?? new InvalidOperationException("boom"));

        public void Invalidate()
        {
        }
    }
}
