namespace Autheris.Tests.Unit.Policy.Explain;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Explain;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DecisionTraceBuilderFailClosedTests
{
    private static Task<System.Collections.Generic.IReadOnlyList<DecisionTraceEntry>> Run(
        System.Collections.Generic.IEnumerable<IDecisionTraceContributor> set, CancellationToken ct = default) =>
        TraceFixtures.Builder(set).BuildAsync(TraceFixtures.Context(DecisionTraceAudience.Administrator), ct).AsTask();

    [Fact]
    public async Task Build_Throws_WhenContributorThrows()
    {
        var set = TraceFixtures.FullSet();
        set[5] = new FakeTraceContributor(set[5].Mechanism, _ => throw new InvalidOperationException("boom"));
        await Should.ThrowAsync<DecisionTraceUnavailableException>(() => Run(set));
    }

    [Fact]
    public async Task Build_Throws_WhenMechanismMissing()
    {
        var set = TraceFixtures.FullSet();
        set.RemoveAt(set.Count - 1);
        await Should.ThrowAsync<DecisionTraceUnavailableException>(() => Run(set));
    }

    [Fact]
    public async Task Build_Throws_WhenDuplicateContributor()
    {
        var set = TraceFixtures.FullSet();
        set.Add(new FakeTraceContributor(DecisionTraceMechanism.WriteBudget));
        await Should.ThrowAsync<DecisionTraceUnavailableException>(() => Run(set));
    }

    [Fact]
    public async Task Build_PropagatesCancellation()
    {
        var set = TraceFixtures.FullSet();
        set[2] = new FakeTraceContributor(set[2].Mechanism, _ => throw new OperationCanceledException());
        await Should.ThrowAsync<OperationCanceledException>(() => Run(set));
    }

    [Fact]
    public async Task Unavailable_MessageHasNoMechanismOrObjectName()
    {
        var set = TraceFixtures.FullSet();
        set[0] = new FakeTraceContributor(set[0].Mechanism, _ => throw new InvalidOperationException("dbo.orders RowFilter"));
        var ex = await Should.ThrowAsync<DecisionTraceUnavailableException>(() => Run(set));
        ex.Message.ShouldBe(DecisionTraceUnavailableException.FixedMessage);
        foreach (var m in Enum.GetNames<DecisionTraceMechanism>())
        {
            ex.Message.ShouldNotContain(m);
        }

        ex.Message.ShouldNotContain("orders");
    }
}
