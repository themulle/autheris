namespace Autheris.Tests.Unit.Policy.Explain;

using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Services;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.Explain.Contributors;
using Autheris.Application.Security;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>Explaining never changes what enforcement does: the contributors only read the decision.</summary>
[Trait("Category", "Security")]
public sealed class DecisionTraceEnforcementUnchangedTests
{
    private static TableAccessDecision RichDecision() =>
        TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear), ("name", ColumnAccessLevel.Mask)) with
        {
            CombinedRowFilterSql = "region = 'EU'",
            MandatoryRowPredicateSql = "tenant = 'a'",
            Reasons =
            [
                new DecisionReason(DecisionStep.Narrowing, TraceReasonCodes.RowFilter, "RowFilter", "rf-1", "region"),
                new DecisionReason(DecisionStep.Narrowing, TraceReasonCodes.AccessProfileRowScope, "AccessProfile", "prof-1"),
                new DecisionReason(DecisionStep.Narrowing, TraceReasonCodes.AuthorizationHook, "Plugin", null)
            ]
        };

    [Fact]
    public async Task TableAccessPolicy_Decision_Unchanged_WithAndWithoutTrace()
    {
        var decision = RichDecision();
        var columnAccess = decision.ColumnAccess.ToDictionary(p => p.Key, p => p.Value);
        var reasons = decision.Reasons.ToList();
        IDecisionTraceContributor[] contributors =
        [
            new RowFilterTraceContributor(), new GrantRowScopeTraceContributor(), new ColumnMaskingTraceContributor(),
            new VirtualFilterTraceContributor(), new AuthorizationHookTraceContributor(), new RequiredFilterColumnsTraceContributor(),
            new FederatedVirtualFilterTraceContributor(), new MinimumGroupSizeTraceContributor()
        ];
        var context = TraceFixtures.Context(DecisionTraceAudience.Administrator, decision);

        foreach (var contributor in contributors)
        {
            await contributor.ContributeAsync(context, CancellationToken.None);
        }

        context.Decision.ShouldBeSameAs(decision);
        decision.IsAllowed.ShouldBeTrue();
        decision.CombinedRowFilterSql.ShouldBe("region = 'EU'");
        decision.MandatoryRowPredicateSql.ShouldBe("tenant = 'a'");
        decision.Reasons.ShouldBe(reasons);
        decision.ColumnAccess.OrderBy(p => p.Key).ShouldBe(columnAccess.OrderBy(p => p.Key));
    }

    [Fact]
    public void RowFilterDisclosure_Describe_Unchanged()
    {
        var plain = TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear));
        RowFilterDisclosure.Describe(plain).ShouldBeEmpty();
        RowFilterDisclosure.Describe(plain with { CombinedRowFilterSql = "x = 1" })
            .ShouldBe([EffectiveAccessExplanationService.RowFilterDescription]);

        // A virtual filter alone is never reported as a row filter; the trace reports it under its own mechanism.
        RowFilterDisclosure.Describe(plain with { MandatoryRowPredicateSql = "x = 1", CombinedRowFilterSql = "x = 1" }).ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("http:sql", "none")]
    [InlineData("http:sql", "restricted")]
    [InlineData("http:sql", "plain")]
    [InlineData("query_sql", "none")]
    [InlineData("query_sql", "restricted")]
    [InlineData("query_sql", "plain")]
    public async Task HitLEnforceAsync_Matches_Applicability_ForRestrictedScopeMatrix(string surface, string caller)
    {
        System.Security.Claims.ClaimsPrincipal? principal = caller switch
        {
            "restricted" => StepUpFixture.Principal("Agent.Read"),
            "plain" => StepUpFixture.Principal("Apps.Read"),
            _ => null
        };
        var target = StepUpFixture.Target(StepUpFixture.Sensitive());
        var applicable = new StepUpFixture();
        var enforcing = new StepUpFixture();

        var applies = await applicable.Enforcer.AppliesAsync(target, principal, "tenant-a", CancellationToken.None);
        var outcome = await enforcing.Enforcer.EnforceAsync(
            new HitLStepUpRequest(surface, principal, "tenant-a", "sid-1", [target], ThrowOnDeny: false),
            CancellationToken.None);

        applies.ShouldBeTrue();
        outcome.Allowed.ShouldBeFalse();
    }

    [Fact]
    public async Task RestTrace_SourceIds_StillNullForNonPrivilegedSelf()
    {
        var fixture = new TraceChannelFixture();

        var result = await fixture.Rest(new DecisionTraceBuilder()).ExplainAsync(fixture.Caller(), TraceChannelFixture.RestRequest());

        result.Outcome.ShouldBe(Autheris.Application.Policy.Pdp.ExplainOutcome.Ok);
        result.Explanation!.Trace.ShouldNotBeEmpty();
        result.Explanation.Trace.ShouldAllBe(r => r.SourceId == null);
        result.Explanation.DecisionTrace.ShouldAllBe(e => e.SourceId == null);
    }
}
