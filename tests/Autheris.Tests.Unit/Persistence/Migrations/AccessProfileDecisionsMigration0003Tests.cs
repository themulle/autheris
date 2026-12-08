using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

/// <summary>Step 0003: access profile assignments get an id, a decision state and the reject columns, without touching the approver columns.</summary>
[Trait("Category", "Security")]
public sealed class AccessProfileDecisionsMigration0003Tests
{
    private static readonly string[] Engines = ["postgresql", "sqlserver"];

    private static SqlMigrationStep Step(string engine) =>
        SqlMigrationStep.LoadEmbedded(engine).Single(s => s.Version == 3 && s.Name == "access_profile_assignment_decisions");

    [Fact]
    public void Step_PassesStepSqlLint_BothEngines()
    {
        foreach (var engine in Engines)
        {
            var step = Step(engine);
            step.Name.ShouldBe("access_profile_assignment_decisions");
            step.Batches.ShouldNotBeEmpty();
        }
    }

    [Fact]
    public void Step_HasGuardAndShapeDelta()
    {
        foreach (var engine in Engines)
        {
            var step = Step(engine);
            step.GuardSql.ShouldNotBeNull();
            step.GuardSql!.ShouldContain("access_profile_assignments", Case.Insensitive);
            step.ShapeDelta.Ops.Count(o => o.Op == "addColumn").ShouldBe(5);
            step.ShapeDelta.Ops.Count(o => o.Op == "addIndex").ShouldBe(2);
            step.ShapeDelta.Ops.Single(o => o.Op == "addIndex" && o.Unique).Columns.ShouldBe(["tenant_id", "assignment_id"]);
        }
    }

    [Fact]
    public void Step_DoesNotTouchApprovedBy()
    {
        foreach (var engine in Engines)
        {
            var sql = Step(engine).Sql;
            // The backfill derives the state from the approver columns but never writes them (an unapproved Unmasked row must not become effective).
            sql.ShouldNotContain("SET approved_by", Case.Insensitive);
            sql.ShouldNotContain("approved_at =", Case.Insensitive);
            sql.ShouldNotContain("approved_by =", Case.Insensitive);
            sql.ShouldContain("CHECK (status IN", Case.Insensitive);
        }
    }

    [Fact]
    public void Step_NonIdempotentDdl_IsGuarded()
    {
        Step("postgresql").Sql.ShouldContain("DROP CONSTRAINT IF EXISTS ck_access_profile_assignments_status", Case.Insensitive);
        var ss = Step("sqlserver").Sql;
        ss.ShouldContain("sys.check_constraints", Case.Insensitive);
        ss.Split('\n').Where(l => l.Contains("CREATE ", StringComparison.OrdinalIgnoreCase) && l.Contains("INDEX", StringComparison.OrdinalIgnoreCase))
            .ShouldAllBe(l => l.StartsWith("IF NOT EXISTS", StringComparison.OrdinalIgnoreCase));
    }
}
