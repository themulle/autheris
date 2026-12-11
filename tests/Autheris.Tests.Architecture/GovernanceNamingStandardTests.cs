using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #1794: the naming standard of the governance schema (documented in <c>docs/operations/migration-simplification.md</c>, section 4a)
/// holds for every object of the base and the steps of both engines. Names that predate the standard are listed in
/// <c>Baselines/governance-naming-legacy.txt</c>; the list only shrinks (a stale entry fails as well). Regenerate it with
/// <c>AUTHERIS_UPDATE_BASELINES=1</c> only when a legacy object is removed or renamed.
/// </summary>
public sealed partial class GovernanceNamingStandardTests
{
    private const string LegacyFile = "governance-naming-legacy.txt";

    /// <summary>Column names of concepts that have one standard name: the tenant (<c>tenant_id</c>) and the data source (<c>data_source</c>).</summary>
    private static readonly HashSet<string> DiscouragedColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        "scope", "domain", "domain_name", "source_name", "target_domain",
    };

    internal static List<string> Violations()
    {
        var violations = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var engine in GovernanceDdlScan.Engines)
        {
            foreach (var table in GovernanceDdlScan.Tables(engine).Values)
            {
                if (!SnakeCase().IsMatch(table.Name))
                {
                    violations.Add($"table {table.Name}");
                }

                foreach (var column in table.Columns.Where(c => !SnakeCase().IsMatch(c) || DiscouragedColumns.Contains(c)))
                {
                    violations.Add($"column {table.Key}.{column}");
                }
            }

            foreach (var obj in GovernanceDdlScan.Objects(engine))
            {
                var pattern = obj.Kind == "index" ? (obj.Unique ? UniqueIndexName() : IndexName()) : ConstraintName();
                if (!pattern.IsMatch(obj.Name))
                {
                    violations.Add($"{obj.Kind} {obj.Name}");
                }
            }
        }

        return [.. violations];
    }

    [Fact]
    public void New_governance_objects_follow_the_naming_standard()
    {
        var actual = Violations();
        actual.Count.ShouldBeGreaterThan(0, "the scan must find the legacy names (negative control)");

        var path = Path.Combine(RepositoryScan.RepoRoot, "tests", "Autheris.Tests.Architecture", "Baselines", LegacyFile);
        if (Environment.GetEnvironmentVariable("AUTHERIS_UPDATE_BASELINES") == "1")
        {
            const string header =
                "# Governance schema names that predate the naming standard (issue #1794). Format: <kind> <name>. This list only shrinks.\n" +
                "# Regenerate with AUTHERIS_UPDATE_BASELINES=1 after removing or renaming a legacy object; never to admit a new object.\n";
            File.WriteAllText(path, header + string.Join("\n", actual) + "\n");
        }

        var legacy = RepositoryScan.ReadBaseline(LegacyFile);
        var added = actual.Except(legacy, StringComparer.Ordinal).ToList();
        var stale = legacy.Except(actual, StringComparer.Ordinal).ToList();
        added.ShouldBeEmpty(
            "Governance objects violate the naming standard (lower snake_case tables and columns, tenant_id, data_source, " +
            "pk_/fk_/ux_/ix_/ck_/df_ prefixes): " + string.Join(", ", added));
        stale.ShouldBeEmpty($"Baselines/{LegacyFile} lists names that no longer exist; regenerate it: " + string.Join(", ", stale));
    }

    [Theory]
    [InlineData("index", "ix_consents_tenant", false, true)]
    [InlineData("index", "ux_consents_tenant", true, true)]
    [InlineData("index", "ix_consents_tenant", true, false)]
    [InlineData("index", "IX_CONSENTS_TENANT", false, false)]
    [InlineData("index", "idx_consents_tenant", false, false)]
    [InlineData("constraint", "ck_consents_status", false, true)]
    [InlineData("constraint", "df_consents_status", false, true)]
    [InlineData("constraint", "uq_consents_status", false, false)]
    [InlineData("constraint", "PK_CONSENTS", false, false)]
    public void Object_name_rules(string kind, string name, bool unique, bool valid)
    {
        var pattern = kind == "index" ? (unique ? UniqueIndexName() : IndexName()) : ConstraintName();
        pattern.IsMatch(name).ShouldBe(valid);
    }

    [GeneratedRegex("^[a-z][a-z0-9]*(_[a-z0-9]+)*$")]
    private static partial Regex SnakeCase();

    [GeneratedRegex("^ix_[a-z0-9]+(_[a-z0-9]+)*$")]
    private static partial Regex IndexName();

    [GeneratedRegex("^ux_[a-z0-9]+(_[a-z0-9]+)*$")]
    private static partial Regex UniqueIndexName();

    [GeneratedRegex("^(pk|fk|ux|ck|df)_[a-z0-9]+(_[a-z0-9]+)*$")]
    private static partial Regex ConstraintName();
}
