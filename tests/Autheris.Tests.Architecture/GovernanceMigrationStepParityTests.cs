using System.IO;
using System.Linq;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

public sealed class GovernanceMigrationStepParityTests
{
    private static readonly string[] Engines = ["postgresql", "sqlserver"];

    [Fact]
    [Trait("Category", "Security")]
    public void Both_engines_ship_a_base_file()
    {
        var migrations = Path.Combine(RepositoryScan.RepoRoot, "src", "Autheris.Infrastructure", "Persistence", "Migrations");

        foreach (var engine in Engines)
        {
            var baseFile = Path.Combine(migrations, "Base", $"governance-base-v3.{engine}.sql");
            File.Exists(baseFile).ShouldBeTrue($"The governance base SQL of {engine} must exist.");
            new FileInfo(baseFile).Length.ShouldBeGreaterThan(0, $"The governance base SQL of {engine} must not be empty.");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Every_step_exists_for_both_engines()
    {
        // Zero steps is valid: the base (governance_base_v3) is step 0001 and later forward-only steps are optional.
        var stepsRoot = Path.Combine(RepositoryScan.RepoRoot, "src", "Autheris.Infrastructure", "Persistence", "Migrations", "Steps");
        var files = Engines.ToDictionary(e => e, e =>
        {
            var dir = Path.Combine(stepsRoot, e);
            return Directory.Exists(dir)
                ? Directory.GetFiles(dir).Select(f => Path.GetFileName(f)!).Where(f => f != ".gitkeep").OrderBy(x => x, StringComparer.Ordinal).ToList()
                : [];
        });

        files["postgresql"].ShouldBe(files["sqlserver"], "Every migration step and shape snapshot in Steps/postgresql must match Steps/sqlserver.");

        foreach (var sqlStep in files["postgresql"].Where(f => f.EndsWith(".sql", StringComparison.OrdinalIgnoreCase)))
        {
            var shapeFile = Path.ChangeExtension(sqlStep, null) + ".shape.json";
            foreach (var engine in Engines)
            {
                files[engine].ShouldContain(shapeFile, $"Missing shape file for step {sqlStep} in {engine}.");
            }
        }
    }
}
