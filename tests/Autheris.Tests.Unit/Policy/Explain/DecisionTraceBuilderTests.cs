namespace Autheris.Tests.Unit.Policy.Explain;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Explain;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DecisionTraceBuilderTests
{
    [Fact]
    public async Task Build_OrdersEntriesByEnforcementOrder_WhenThreeMechanismsOverlap()
    {
        var set = TraceFixtures.FullSet(m =>
            m is DecisionTraceMechanism.CostQuota or DecisionTraceMechanism.RowFilter or DecisionTraceMechanism.ColumnMasking
                ? FakeTraceContributor.DefaultEntry(m)
                : null);
        set.Reverse();

        var trace = await TraceFixtures.Builder(set).BuildAsync(TraceFixtures.Context(DecisionTraceAudience.Administrator), CancellationToken.None);

        trace.Select(e => e.Mechanism).ShouldBe([DecisionTraceMechanism.RowFilter, DecisionTraceMechanism.ColumnMasking, DecisionTraceMechanism.CostQuota]);
        trace.Select(e => e.Order).ShouldBe([1, 2, 3]);
    }

    [Fact]
    public async Task Build_Throws_WhenAContributorThrows()
    {
        var set = TraceFixtures.FullSet();
        set[3] = new FakeTraceContributor(set[3].Mechanism, _ => throw new InvalidOperationException("secret detail"));

        var ex = await Should.ThrowAsync<DecisionTraceUnavailableException>(
            async () => await TraceFixtures.Builder(set).BuildAsync(TraceFixtures.Context(DecisionTraceAudience.Administrator), CancellationToken.None));
        ex.Mechanism.ShouldBe(set[3].Mechanism);
    }

    [Fact]
    public async Task Build_Throws_WhenAMechanismHasNoContributor()
    {
        var set = TraceFixtures.FullSet();
        set.RemoveAt(0);
        await Should.ThrowAsync<DecisionTraceUnavailableException>(
            async () => await TraceFixtures.Builder(set).BuildAsync(TraceFixtures.Context(DecisionTraceAudience.Self), CancellationToken.None));
    }

    [Fact]
    public async Task Build_Throws_WhenTwoContributorsClaimOneMechanism()
    {
        var set = TraceFixtures.FullSet();
        set.Add(new FakeTraceContributor(DecisionTraceMechanism.RowFilter));
        await Should.ThrowAsync<DecisionTraceUnavailableException>(
            async () => await TraceFixtures.Builder(set).BuildAsync(TraceFixtures.Context(DecisionTraceAudience.Self), CancellationToken.None));
    }

    [Fact]
    public async Task Build_NullsSourceIds_ForSelfAudience()
    {
        var set = TraceFixtures.FullSet(m => m == DecisionTraceMechanism.RowFilter ? FakeTraceContributor.DefaultEntry(m, "consent-1") : null);
        var trace = await TraceFixtures.Builder(set).BuildAsync(TraceFixtures.Context(DecisionTraceAudience.Self), CancellationToken.None);
        trace.ShouldHaveSingleItem().SourceId.ShouldBeNull();
    }

    [Fact]
    public async Task Build_HidesPolicyInternals_ForSelfAudience()
    {
        var set = TraceFixtures.FullSet();
        var trace = await TraceFixtures.Builder(set).BuildAsync(TraceFixtures.Context(DecisionTraceAudience.Self), CancellationToken.None);
        trace.Select(e => e.Mechanism).ShouldNotContain(DecisionTraceMechanism.VirtualFilter);
        trace.Select(e => e.Mechanism).ShouldNotContain(DecisionTraceMechanism.FederatedVirtualFilter);
        trace.Select(e => e.Mechanism).ShouldNotContain(DecisionTraceMechanism.AuthorizationHook);
        trace.Count.ShouldBe(TraceFixtures.All.Length - 3);
    }

    [Fact]
    public async Task Build_PropagatesCancellation()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Should.ThrowAsync<OperationCanceledException>(
            async () => await TraceFixtures.Builder(TraceFixtures.FullSet()).BuildAsync(TraceFixtures.Context(DecisionTraceAudience.Administrator), cts.Token));
    }

    [Fact]
    public async Task Build_CapsColumnsAtOneHundred_InOrdinalOrder()
    {
        var names = Enumerable.Range(0, 150).Select(i => $"c{i:D3}").ToArray();
        var set = TraceFixtures.FullSet(m =>
            m == DecisionTraceMechanism.ColumnMasking ? FakeTraceContributor.DefaultEntry(m, null, names.Reverse().ToArray()) : null);
        var context = TraceFixtures.Context(DecisionTraceAudience.Administrator, table: TraceFixtures.Table(names));

        var trace = await TraceFixtures.Builder(set).BuildAsync(context, CancellationToken.None);

        var columns = trace.ShouldHaveSingleItem().Columns!;
        columns.Count.ShouldBe(DecisionTraceBuilder.MaxColumns);
        columns.ShouldBe(names.Take(100));
    }
}
