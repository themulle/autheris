using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Policy;

/// <summary>
/// Issue #1726: a consent stored before declarative row filters were validated can carry a value the row filter builder does not render
/// (an array for a scalar operator, invalid JSON). The decision is denied with a stable reason code (fail closed): no row filter SQL is
/// produced, so no query runs, and nothing is thrown that would surface as an internal error.
/// </summary>
[Trait("Category", "Security")]
public sealed class ConsentResolutionInvalidRowFilterTests
{
    private static readonly TableIdentifier Table = new("finance", "dbo", "invoices");
    private static readonly Sid User = new("S-1-5-21-1726");
    private readonly ConsentResolutionService _service = new();

    private static Consent Consent(ConsentEffect effect, params ConsentRowFilter[] filters) => new()
    {
        Id = Guid.NewGuid(),
        TenantId = Autheris.Tests.Common.TestTenants.Default,
        TableIdentifier = Table,
        Effect = effect,
        GranteeType = GranteeType.User,
        GranteeSid = User,
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        RowFilters = filters,
    };

    private static ConsentRowFilter Filter(string op, string valueJson) =>
        new() { ColumnName = "region", Operator = op, ValueType = "string", ValueJson = valueJson, ValueSource = "LITERAL" };

    private TableAccessDecision Resolve(params Consent[] consents) =>
        _service.ResolveAccess(User, new HashSet<Sid>(), new HashSet<string>(), Table, consents);

    private static void ShouldBeDeniedWithStableCode(TableAccessDecision decision)
    {
        decision.IsAllowed.ShouldBeFalse();
        decision.DenialKind.ShouldBe(TableAccessDenialKind.Policy);
        decision.CombinedRowFilterSql.ShouldBeNull();
        decision.ConsentFilterRecipe.ShouldBeNull();
        decision.IsTransientFailure.ShouldBeFalse();
        decision.Reasons.ShouldContain(r => r.Code == ConsentResolutionService.RowFilterNotEvaluableCode && r.Step == DecisionStep.DefaultDeny);
        string.Join(" ", decision.DeniedReasons).ShouldNotContain("EU");
    }

    [Theory]
    [InlineData("EQ", "[\"EU\"]")]
    [InlineData("IN", "\"EU\"")]
    [InlineData("EQ", "{\"EU\"")]
    [InlineData("=", "\"EU\"")]
    public void StoredAllowWithUnrenderableFilter_DeniesWithStableCode_AndProducesNoFilter(string op, string valueJson)
    {
        ShouldBeDeniedWithStableCode(Resolve(Consent(ConsentEffect.Allow, Filter(op, valueJson))));
    }

    [Fact]
    public void StoredDenyWithUnrenderableFilter_NextToAnUnconstrainedAllow_Denies()
    {
        // The deny filter must never be dropped: dropping it would release exactly the rows it excludes.
        ShouldBeDeniedWithStableCode(Resolve(Consent(ConsentEffect.Allow), Consent(ConsentEffect.Deny, Filter("EQ", "[\"EU\"]"))));
    }

    [Fact]
    public void StoredDenyWithUnrenderableFilter_WithoutAllow_Denies()
    {
        ShouldBeDeniedWithStableCode(Resolve(Consent(ConsentEffect.Deny, Filter("EQ", "[\"EU\"]"))));
    }

    [Fact]
    public void ValidFilter_StillAllowsWithTheFilter()
    {
        var decision = Resolve(Consent(ConsentEffect.Allow, Filter("EQ", "\"EU\"")));

        decision.IsAllowed.ShouldBeTrue();
        decision.CombinedRowFilterSql.ShouldNotBeNull().ShouldContain("'EU'");
    }
}
