namespace Autheris.Tests.Unit.Policy.Explain;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Services;
using Autheris.Application.Policy.Explain;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DecisionTraceDisclosureTests
{
    private static readonly DecisionTraceMechanism[] Hidden =
        [DecisionTraceMechanism.VirtualFilter, DecisionTraceMechanism.FederatedVirtualFilter, DecisionTraceMechanism.AuthorizationHook];

    private static Task<IReadOnlyList<DecisionTraceEntry>> Build(
        List<FakeTraceContributor> set, DecisionTraceContext context) =>
        TraceFixtures.Builder(set).BuildAsync(context, CancellationToken.None).AsTask();

    [Fact]
    public async Task Self_NeverSeesVirtualFilterFederatedOrHookEntries()
    {
        var trace = await Build(TraceFixtures.FullSet(), TraceFixtures.Context(DecisionTraceAudience.Self));
        trace.Select(e => e.Mechanism).Intersect(Hidden).ShouldBeEmpty();
    }

    [Fact]
    public async Task Self_OrdinalsAreContiguous_WhenHiddenMechanismsApply()
    {
        var trace = await Build(TraceFixtures.FullSet(), TraceFixtures.Context(DecisionTraceAudience.Self));
        trace.Select(e => e.Order).ShouldBe(Enumerable.Range(1, trace.Count));
        trace.Count.ShouldBe(TraceFixtures.All.Length - Hidden.Length);
    }

    [Fact]
    public async Task Self_HiddenContributors_AreNotExecuted()
    {
        var set = TraceFixtures.FullSet(m => Hidden.Contains(m) ? throw new InvalidOperationException("must not run") : null);
        var trace = await Build(set, TraceFixtures.Context(DecisionTraceAudience.Self));
        trace.ShouldBeEmpty();
        set.Where(c => Hidden.Contains(c.Mechanism)).ShouldAllBe(c => c.Calls == 0);
        set.Where(c => !Hidden.Contains(c.Mechanism)).ShouldAllBe(c => c.Calls == 1);
    }

    [Fact]
    public async Task Owner_SeesEntriesWithoutSourceId()
    {
        var trace = await Build(TraceFixtures.FullSet(), TraceFixtures.Context(DecisionTraceAudience.Privileged));
        trace.Count.ShouldBe(TraceFixtures.All.Length);
        trace.ShouldAllBe(e => e.SourceId == null);
    }

    [Fact]
    public async Task AdminOrAuditor_SeesSourceId()
    {
        var trace = await Build(TraceFixtures.FullSet(), TraceFixtures.Context(DecisionTraceAudience.Administrator));
        trace.Count.ShouldBe(TraceFixtures.All.Length);
        trace.ShouldAllBe(e => e.SourceId == "src-1");
    }

    [Fact]
    public void SummaryConstants_ContainNoPredicateDigitsOrQuotes()
    {
        var constants = typeof(DecisionTraceBuilder).Assembly.GetType("Autheris.Application.Policy.Explain.DecisionTraceSummaries")!
            .GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string))
            .Select(f => (string)f.GetRawConstantValue()!)
            .Append(EffectiveAccessExplanationService.RowFilterDescription)
            .Append(EffectiveAccessExplanationService.AttributeRowFilterDescription)
            .ToList();

        constants.Count.ShouldBeGreaterThanOrEqualTo(Enum.GetValues<DecisionTraceMechanism>().Length - 1);
        foreach (var text in constants)
        {
            text.ShouldNotContain("=");
            text.ShouldNotContain("'");
            text.ShouldNotContain("\"");
            text.Any(char.IsDigit).ShouldBeFalse(text);
        }
    }

    [Fact]
    public async Task DeniedDecision_ReturnsEmptyTrace()
    {
        var denied = TableAccessDecision.Denied(TraceFixtures.Orders, "no grant");
        var trace = await Build(TraceFixtures.FullSet(), TraceFixtures.Context(DecisionTraceAudience.Administrator, denied));
        trace.ShouldBeEmpty();
    }

    [Fact]
    public async Task Columns_ExcludeDeniedColumns()
    {
        var decision = TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear), ("ssn", ColumnAccessLevel.Deny), ("name", ColumnAccessLevel.Mask));
        var table = TraceFixtures.Table("id", "ssn", "name");
        var set = TraceFixtures.FullSet(m =>
            m == DecisionTraceMechanism.ColumnMasking ? FakeTraceContributor.DefaultEntry(m, null, ["name", "ssn", "hidden_not_in_table"]) : null);

        var trace = await Build(set, TraceFixtures.Context(DecisionTraceAudience.Self, decision, table));

        trace.ShouldHaveSingleItem().Columns.ShouldBe(["name"]);
    }
}
