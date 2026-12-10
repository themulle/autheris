using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

/// <summary>The frozen fixture of the retired v1 chain (base plus steps 0002 to 0060) used by the legacy-rejection tests.</summary>
public sealed class GovernanceRebaselineEquivalenceTests
{
    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void LegacyFixture_ContainsSteps0002To0060_AndEveryStepPassesLint(string engine)
    {
        // Loading parses every step with the step lint (fail closed), so a successful load proves the lint.
        var steps = LegacyGovernanceFixture.LoadSteps(engine);

        steps.Select(s => s.Version).ShouldBe(Enumerable.Range(2, 59));
        steps.Select(s => (s.Version, s.Name)).ToHashSet().SetEquals(GovernanceBaseStep.LegacyStepNames).ShouldBeTrue();
        steps.ShouldAllBe(s => StepSqlLint.Validate(s.Sql, s.GuardSql, s.Phase3Marker).Count == 0);
    }
}
