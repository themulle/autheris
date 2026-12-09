using System.Text.RegularExpressions;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

[Trait("Category", "Security")]
public sealed class ClassificationProvenanceMigration0002Tests
{
    public static TheoryData<string> Engines() => new() { "postgresql", "sqlserver" };

    private static SqlMigrationStep Step(string engine) =>
        SqlMigrationStep.LoadEmbedded(engine).Single(s => s.Version == 2 && s.Name == "classification_source_provenance");

    [Theory]
    [MemberData(nameof(Engines))]
    public void Step_BackfillsProtectionAsAdmin(string engine)
    {
        var step = Step(engine);
        var n = engine == "sqlserver" ? "N" : string.Empty;

        step.Sql.ShouldContain($"ADD {(engine == "sqlserver" ? string.Empty : "COLUMN IF NOT EXISTS ")}source {(engine == "sqlserver" ? "NVARCHAR" : "VARCHAR")}(16) NOT NULL");
        step.Sql.ShouldContain($"DEFAULT {n}'ADMIN'", Case.Sensitive);
        step.Sql.ShouldContain($"UPDATE {(engine == "sqlserver" ? "dbo." : string.Empty)}OBJECT_PROTECTION SET source = {n}'ADMIN' WHERE source NOT IN ({n}'ADMIN', {n}'OWNER', {n}'PROPOSAL', {n}'INGESTION')");
        step.ShapeDelta.Ops.Count.ShouldBe(1);
        step.ShapeDelta.Ops[0].Op.ShouldBe("addColumn");
        step.ShapeDelta.Ops[0].Table.ShouldBe(engine == "sqlserver" ? "OBJECT_PROTECTION" : "object_protection", StringCompareShould.IgnoreCase);
        step.ShapeDelta.Ops[0].Column!.Name.ShouldBe("source");
        step.ShapeDelta.Ops[0].Column!.Nullable.ShouldBeFalse();
    }

    [Theory]
    [MemberData(nameof(Engines))]
    public void Step_NormalizesProductToOwner(string engine)
    {
        var step = Step(engine);
        var n = engine == "sqlserver" ? "N" : string.Empty;
        var dbo = engine == "sqlserver" ? "dbo." : string.Empty;

        var productToOwner = step.Sql.IndexOf($"UPDATE {dbo}COLUMN_CLASSIFICATIONS SET source = {n}'OWNER' WHERE source = {n}'product'", StringComparison.Ordinal);
        var unknownToAdmin = step.Sql.IndexOf($"UPDATE {dbo}COLUMN_CLASSIFICATIONS SET source = {n}'ADMIN' WHERE source NOT IN", StringComparison.Ordinal);
        var firstCheck = step.Sql.IndexOf("ADD CONSTRAINT", StringComparison.OrdinalIgnoreCase);

        productToOwner.ShouldBeGreaterThanOrEqualTo(0);
        unknownToAdmin.ShouldBeGreaterThan(productToOwner);
        firstCheck.ShouldBeGreaterThan(unknownToAdmin, "normalisation runs before the CHECK constraints are added");
        step.Sql.ShouldContain($"{(engine == "sqlserver" ? "CK_COLUMN_CLASSIFICATIONS_SOURCE" : "ck_column_classifications_source")} CHECK (source IN ({n}'ADMIN', {n}'OWNER', {n}'PROPOSAL', {n}'INGESTION'))");
        step.Sql.ShouldContain($"{(engine == "sqlserver" ? "CK_OBJECT_PROTECTION_SOURCE" : "ck_object_protection_source")} CHECK (source IN ({n}'ADMIN', {n}'OWNER', {n}'PROPOSAL', {n}'INGESTION'))");
        step.GuardSql.ShouldNotBeNull("a re-run of the step is a no-op");
        step.GuardSql!.ShouldContain(engine == "sqlserver" ? "CK_COLUMN_CLASSIFICATIONS_SOURCE" : "ck_column_classifications_source");
    }

    [Theory]
    [MemberData(nameof(Engines))]
    public void Step_PassesStepSqlLint(string engine)
    {
        var step = Step(engine);

        StepSqlLint.Validate(step.Sql, step.GuardSql, step.Phase3Marker).ShouldBeEmpty();
        step.Batches.Count.ShouldBe(engine == "sqlserver" ? 2 : 1, "SQL Server adds the column in its own batch before the CHECK constraint references it");
    }

    [Theory]
    [MemberData(nameof(Engines))]
    public void Backfill_StampsOnlyExactIngestionActors(string engine)
    {
        var step = Step(engine);
        var n = engine == "sqlserver" ? "N" : string.Empty;
        var dbo = engine == "sqlserver" ? "dbo." : string.Empty;
        var statement = $"UPDATE {dbo}OBJECT_PROTECTION SET source = {n}'INGESTION' WHERE updated_by IN ({n}'system:dbt-sync', {n}'system:openmetadata-sync');";

        var at = step.Sql.IndexOf(statement, StringComparison.Ordinal);
        at.ShouldBeGreaterThanOrEqualTo(0, "the backfill names exactly the two known ingestion actors");
        step.Sql.IndexOf(statement, at + 1, StringComparison.Ordinal).ShouldBe(-1, "one statement only");
        at.ShouldBeGreaterThan(step.Sql.IndexOf($"UPDATE {dbo}OBJECT_PROTECTION SET source = {n}'ADMIN' WHERE source NOT IN", StringComparison.Ordinal));
        at.ShouldBeLessThan(step.Sql.IndexOf("ADD CONSTRAINT", StringComparison.OrdinalIgnoreCase), "the re-stamp runs before the CHECK constraints");
        if (engine == "sqlserver")
        {
            step.Batches.Count.ShouldBe(2);
            step.Batches[1].ShouldContain(statement, Case.Sensitive);
        }

        step.GuardSql.ShouldNotBeNull("a re-run of the step is a no-op, so the re-stamp runs once");
    }

    [Theory]
    [MemberData(nameof(Engines))]
    public void Backfill_DoesNotTouchUserSidRows(string engine)
    {
        var step = Step(engine);

        foreach (Match update in Regex.Matches(step.Sql, @"UPDATE [^;]*OBJECT_PROTECTION SET source = N?'INGESTION'[^;]*;", RegexOptions.IgnoreCase))
        {
            update.Value.ShouldNotContain("LIKE", Case.Insensitive);
            update.Value.ShouldNotContain("%");
            update.Value.ShouldNotContain("system:%");
            Regex.Matches(update.Value, @"'([^']*)'").Select(m => m.Groups[1].Value)
                .Where(v => v != "INGESTION")
                .ShouldBe(["system:dbt-sync", "system:openmetadata-sync"], "only the two exact ingestion actors, never a prefix or a user Sid");
        }

        step.Sql.ShouldNotContain("S-1-5", Case.Sensitive);
    }

    [Fact]
    public void Source_NeverDerivedFromUpdatedBy()
    {
        // The migration is the only place that reads updated_by to decide a source. No runtime statement may use updated_by as a predicate.
        var statements = GovernanceDomainStore.ColumnClassificationSql.AllWriteStatements(false)
            .Concat(GovernanceDomainStore.ColumnClassificationSql.AllWriteStatements(true))
            .Concat(GovernanceDomainStore.ColumnClassificationSql.AllTableWriteStatements(false))
            .Concat(GovernanceDomainStore.ColumnClassificationSql.AllTableWriteStatements(true))
            .Concat(GovernanceDomainStore.AllSqlTemplates)
            .Append(GovernanceDomainStore.ColumnClassificationSql.Blocker);
        foreach (var statement in statements)
        {
            // Assignments (SET updated_by = @by / EXCLUDED.updated_by) are fine; a comparison is a predicate.
            var withoutAssignments = Regex.Replace(statement, @"updated_by\s*=\s*(EXCLUDED\.updated_by|@\w+)", string.Empty, RegexOptions.IgnoreCase);
            Regex.IsMatch(withoutAssignments, @"updated_by\s*(=|<>|!=|IN\b|LIKE\b)", RegexOptions.IgnoreCase).ShouldBeFalse(statement);
        }

        var root = FindRepoRoot();
        var files = new[] { "src", "modules" }
            .Select(d => Path.Combine(root, d))
            .SelectMany(d => Directory.EnumerateFiles(d, "*.cs", SearchOption.AllDirectories))
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal));
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            if (!text.Contains("OBJECT_PROTECTION", StringComparison.Ordinal) && !text.Contains("COLUMN_CLASSIFICATIONS", StringComparison.Ordinal))
            {
                continue;
            }

            var withoutAssignments = Regex.Replace(text, @"updated_by\s*=\s*(EXCLUDED\.updated_by|@\w+)", string.Empty, RegexOptions.IgnoreCase);
            Regex.IsMatch(withoutAssignments, @"updated_by\s*(=|<>|!=|IN\b|LIKE\b)", RegexOptions.IgnoreCase)
                .ShouldBeFalse($"{file}: updated_by must never decide a source");
        }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Autheris.sln was not found above the test output directory.");
    }
}
