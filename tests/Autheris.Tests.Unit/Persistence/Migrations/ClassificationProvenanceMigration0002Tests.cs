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
}
