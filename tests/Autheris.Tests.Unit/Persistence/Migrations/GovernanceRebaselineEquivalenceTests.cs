using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

public sealed class GovernanceRebaselineEquivalenceTests
{
    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void NewV0001Shape_EqualsLegacyBaseFoldedWithAllLegacySteps(string engine)
    {
        var expected = GovernanceSchemaShapeLoader.Serialize(LegacyGovernanceFixture.FoldAll(engine));

        if (Environment.GetEnvironmentVariable("AUTHERIS_UPDATE_BASELINES") == "1")
        {
            var path = Path.Combine(
                LegacyGovernanceFixture.RepoRoot(), "src", "Autheris.Infrastructure", "Persistence", "Migrations", "Shape", $"governance-shape.{engine}.v0001.json");
            File.WriteAllText(path, expected, new System.Text.UTF8Encoding(false));
            return;
        }

        // Table and index order are not part of the schema: the embedded snapshot is written from the catalog reader (integration test), the fold
        // appends tables and indexes in step order. Compare with tables and indexes ordered by name; column and key order stay significant.
        Canonical(GovernanceSchemaShapeLoader.LoadEmbedded(engine)).ShouldBe(Canonical(LegacyGovernanceFixture.FoldAll(engine)));
    }

    private static string Canonical(GovernanceSchemaShape shape) => GovernanceSchemaShapeLoader.Serialize(shape with
    {
        Tables = shape.Tables
            .Select(t => t with { Indexes = t.Indexes.OrderBy(i => i.Name, StringComparer.Ordinal).ToArray() })
            .OrderBy(t => t.Name, StringComparer.Ordinal)
            .ToArray()
    });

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
