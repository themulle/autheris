namespace Autheris.Tests.Unit.Policy.Explain;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Services;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.Explain.Contributors;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class DecisionPhaseTraceContributorTests
{
    private const string Predicate = "region = 'EU' AND secret_col = 42";

    private static Task<DecisionTraceEntry?> Run(IDecisionTraceContributor contributor, TableAccessDecision? decision = null) =>
        contributor.ContributeAsync(TraceFixtures.Context(DecisionTraceAudience.Administrator, decision), CancellationToken.None).AsTask();

    private static TableAccessDecision Plain() => TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear), ("name", ColumnAccessLevel.Clear));

    private static TableAccessDecision WithReason(string code, string? sourceId) =>
        Plain() with { Reasons = [new DecisionReason(DecisionStep.Narrowing, code, "Test", sourceId)] };

    [Fact]
    public async Task RowFilter_Present_UsesDisclosureConstantAndReasonSourceId()
    {
        var decision = Plain() with
        {
            CombinedRowFilterSql = Predicate,
            Reasons = [new DecisionReason(DecisionStep.Narrowing, "ROW_FILTER", "RowFilter", "rf-1", "region")]
        };

        var entry = await Run(new RowFilterTraceContributor(), decision);

        entry.ShouldNotBeNull();
        entry.Mechanism.ShouldBe(DecisionTraceMechanism.RowFilter);
        entry.Effect.ShouldBe(DecisionTraceEffect.RestrictsRows);
        entry.Summary.ShouldBe(RowFilterDisclosure.Describe(decision)[0]);
        entry.Summary.ShouldNotContain("region");
        entry.SourceId.ShouldBe("rf-1");
    }

    [Fact]
    public async Task RowFilter_CallerAttribute_UsesAttributeConstantOnly()
    {
        var decision = Plain() with
        {
            CombinedRowFilterSql = "cost_center IN (:p)",
            ConsentFilterRecipe = new ConsentRowFilterRecipe(
                [[new ConsentRowFilter { ColumnName = "cost_center", Operator = "IN", ValueSource = "USER_ATTRIBUTE", UserAttribute = "secret_attribute_name" }]], [])
        };

        var entry = await Run(new RowFilterTraceContributor(), decision);

        entry.ShouldNotBeNull();
        entry.Summary.ShouldBe(EffectiveAccessExplanationService.AttributeRowFilterDescription);
        entry.Summary.ShouldNotContain("secret_attribute_name");
    }

    [Fact]
    public async Task RowFilter_Absent_ReturnsNull() => (await Run(new RowFilterTraceContributor())).ShouldBeNull();

    [Fact]
    public async Task GrantRowScope_AccessProfileReason_ReportsWithProfileId()
    {
        var entry = await Run(new GrantRowScopeTraceContributor(), WithReason(TraceReasonCodes.AccessProfileRowScope, "prof-1"));

        entry.ShouldNotBeNull();
        entry.Mechanism.ShouldBe(DecisionTraceMechanism.GrantRowScope);
        entry.Summary.ShouldBe(DecisionTraceSummaries.GrantRowScope);
        entry.SourceId.ShouldBe("prof-1");
    }

    [Fact]
    public async Task GrantRowScope_Absent_ReturnsNull() => (await Run(new GrantRowScopeTraceContributor())).ShouldBeNull();

    [Fact]
    public async Task ColumnMasking_MaskedColumn_ListsOnlyMaskedColumns()
    {
        var decision = TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear), ("name", ColumnAccessLevel.Mask));

        var entry = await Run(new ColumnMaskingTraceContributor(), decision);

        entry.ShouldNotBeNull();
        entry.Effect.ShouldBe(DecisionTraceEffect.MasksColumns);
        entry.Summary.ShouldBe(DecisionTraceSummaries.ColumnMasking);
        entry.Columns.ShouldBe(["name"]);
    }

    [Fact]
    public async Task ColumnMasking_NothingMasked_ReturnsNull() => (await Run(new ColumnMaskingTraceContributor())).ShouldBeNull();

    [Fact]
    public async Task VirtualFilter_MandatoryPredicate_ReportsWithoutPredicate()
    {
        var entry = await Run(new VirtualFilterTraceContributor(), Plain() with { MandatoryRowPredicateSql = Predicate });

        entry.ShouldNotBeNull();
        entry.Mechanism.ShouldBe(DecisionTraceMechanism.VirtualFilter);
        entry.Summary.ShouldBe(DecisionTraceSummaries.VirtualFilter);
        entry.Summary.ShouldNotContain("region");
    }

    [Fact]
    public async Task VirtualFilter_Absent_ReturnsNull() => (await Run(new VirtualFilterTraceContributor())).ShouldBeNull();

    [Fact]
    public async Task AuthorizationHook_Reason_ReportsWithoutPluginName()
    {
        var entry = await Run(new AuthorizationHookTraceContributor(), WithReason(TraceReasonCodes.AuthorizationHook, null));

        entry.ShouldNotBeNull();
        entry.Mechanism.ShouldBe(DecisionTraceMechanism.AuthorizationHook);
        entry.Summary.ShouldBe(DecisionTraceSummaries.AuthorizationHook);
        entry.SourceId.ShouldBeNull();
    }

    [Fact]
    public async Task AuthorizationHook_Absent_ReturnsNull() => (await Run(new AuthorizationHookTraceContributor())).ShouldBeNull();

    [Fact]
    public void EveryContributor_DeclaresItsMechanism()
    {
        IDecisionTraceContributor[] all =
        [
            new RowFilterTraceContributor(), new GrantRowScopeTraceContributor(), new ColumnMaskingTraceContributor(),
            new VirtualFilterTraceContributor(), new AuthorizationHookTraceContributor()
        ];

        foreach (var contributor in all)
        {
            var attribute = (TracesMechanismAttribute?)System.Attribute.GetCustomAttribute(contributor.GetType(), typeof(TracesMechanismAttribute));
            attribute.ShouldNotBeNull();
            attribute.Mechanism.ShouldBe(contributor.Mechanism);
        }
    }
}
