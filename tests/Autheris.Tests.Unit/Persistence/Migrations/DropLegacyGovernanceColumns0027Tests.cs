using System.Text.RegularExpressions;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

[Trait("Category", "Security")]
public sealed class DropLegacyGovernanceColumns0027Tests
{
    private const string StepName = "drop_legacy_governance_columns";

    [Fact]
    public void LegacyGovernanceColumns_AreNotReferenced()
    {
        var srcRoot = Path.Combine(FindRepoRoot(), "src");
        var migrations = Path.DirectorySeparatorChar + "Migrations" + Path.DirectorySeparatorChar;
        var ticket = new Regex(@"itsm_ticket_id", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        // Any non-comment line naming the bare word "visibility" in a file that touches the settings table (CatalogVisibility and
        // similar identifiers do not match the word boundary).
        var visibilityColumn = new Regex(@"^(?!\s*//).*\bvisibility\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline);

        var offenders = new List<string>();
        foreach (var file in Directory.EnumerateFiles(srcRoot, "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar) || file.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar))
            {
                continue;
            }

            // Frozen baseline text and historical steps legitimately name the columns.
            var inMigrations = file.Contains(migrations, StringComparison.Ordinal);
            var text = File.ReadAllText(file);
            if (!inMigrations && ticket.IsMatch(text))
            {
                offenders.Add(Path.GetRelativePath(srcRoot, file) + " (itsm_ticket_id)");
            }

            var touchesSettings = text.Contains("TABLE_CATALOG_SETTINGS", StringComparison.Ordinal) || text.Contains("SettingsTable", StringComparison.Ordinal);
            if (!inMigrations && touchesSettings && visibilityColumn.IsMatch(text))
            {
                offenders.Add(Path.GetRelativePath(srcRoot, file) + " (TABLE_CATALOG_SETTINGS.visibility)");
            }
        }

        offenders.ShouldBeEmpty("The columns were dropped by step 0027; no SQL may select, insert or update them again.");
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln"))) dir = dir.Parent;
        dir.ShouldNotBeNull("Autheris.sln was not found above test output directory.");
        return dir.FullName;
    }
}
