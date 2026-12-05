using System;
using System.IO;
using System.Linq;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

public sealed class DatasourceSecretsMigration0060Tests
{
    [Fact]
    public void Migration0060_ExistsPassesStepSqlLintAndCreatesTable()
    {
        Enum.GetValues<GovernanceTable>().Select(static t => t.ToSqlName()).ShouldContain("DATASOURCE_SECRETS");
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var steps = SqlMigrationStep.LoadEmbedded(engine);
            var step = steps.Single(static s => s.Version == 60 && s.Name == "datasource_secrets");
            StepSqlLint.Validate(step.Sql, step.GuardSql, step.Phase3Marker).ShouldBeEmpty();
            step.Sql.ShouldContain("ciphertext");

            var shape = GovernanceSchemaShapeLoader.LoadAt(engine, 60, steps.ToDictionary(static s => s.Version, static s => s.ShapeDelta));
            var table = shape.Tables.Single(static t => string.Equals(t.Name, "datasource_secrets", StringComparison.OrdinalIgnoreCase));
            table.Columns.Select(static c => c.Name).ShouldBe(["secret_ref", "domain", "kek_id", "ciphertext", "created_at"]);
            table.Columns.Single(static c => c.Name == "ciphertext").Nullable.ShouldBeFalse();
        }
    }

    [Fact]
    public void Migration0060_ChecksumMatchesGoldenFile()
    {
        var repoRoot = FindRepoRoot();
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var step = SqlMigrationStep.LoadEmbedded(engine).Single(static s => s.Version == 60 && s.Name == "datasource_secrets");
            var checksumsPath = Path.Combine(repoRoot, "tests", "Autheris.Tests.Architecture", "Golden", "GovernanceSteps", $"checksums.{engine}.txt");
            var line = File.ReadAllLines(checksumsPath).Single(static l => l.StartsWith("0060 datasource_secrets ", StringComparison.Ordinal));
            step.Checksum.ShouldBe(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)[2]);
        }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Repository root not found.");
    }
}
