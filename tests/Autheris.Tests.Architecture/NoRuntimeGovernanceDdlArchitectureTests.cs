using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #286 (SEC-286-1): the governance runtime role holds no DDL right, so Infrastructure persistence and observability code never
/// creates, alters or drops schema objects. Schema belongs exclusively to the baseline migrations (<c>Persistence/Migrations/</c>).
/// </summary>
[Trait("Category", "Security")]
public sealed class NoRuntimeGovernanceDdlArchitectureTests
{
    private static readonly Regex Ddl = new(
        @"\b(CREATE\s+(OR\s+(REPLACE|ALTER)\s+)?(UNIQUE\s+)?(CLUSTERED\s+|NONCLUSTERED\s+)?(TABLE|INDEX|TRIGGER|VIEW|SEQUENCE|FUNCTION|PROCEDURE)"
        + @"|ALTER\s+(TABLE|INDEX|VIEW|TRIGGER)|DROP\s+(TABLE|INDEX|VIEW|TRIGGER|SEQUENCE)|TRUNCATE\s+TABLE"
        + @"|SELECT\s[^;""]*?\sINTO\s+(#|\[|dbo\.|public\.)[\w\.\[\]#]*\s+FROM)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // Exact relative path -> exact number of expected hits. Empty: no runtime DDL is allowed. A new hit in a listed file still fails.
    private static readonly Dictionary<string, int> Allowlist = new(StringComparer.Ordinal);

    private static readonly string[] ScannedFolders =
    [
        "src/Autheris.Infrastructure/Persistence",
        "src/Autheris.Infrastructure/Observability"
    ];

    private static string RepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln"))) dir = dir.Parent;
        dir.ShouldNotBeNull("Autheris.sln was not found above the test output directory.");
        return dir.FullName;
    }

    private static string StripComments(string text)
    {
        text = Regex.Replace(text, @"/\*.*?\*/", " ", RegexOptions.Singleline);
        return Regex.Replace(text, @"(?m)^\s*//.*$", string.Empty);
    }

    private static IEnumerable<(string Relative, string Text)> SourceFiles(string folder)
    {
        string root = RepositoryRoot();
        string full = Path.Combine(root, folder);
        if (!Directory.Exists(full))
        {
            return [];
        }

        string sep = Path.DirectorySeparatorChar.ToString();
        return Directory.EnumerateFiles(full, "*.cs", SearchOption.AllDirectories)
            .Where(p => !p.Contains($"{sep}obj{sep}") && !p.Contains($"{sep}bin{sep}"))
            .Select(p => (Relative: Path.GetRelativePath(root, p).Replace('\\', '/'), Path: p))
            .Select(x => (x.Relative, StripComments(File.ReadAllText(x.Path))));
    }

    private static Dictionary<string, int> Hits(string text, string relative) =>
        relative.Contains("/Persistence/Migrations/", StringComparison.Ordinal) || Ddl.Count(text) == 0
            ? []
            : new Dictionary<string, int> { [relative] = Ddl.Count(text) };

    [Fact]
    public void AllPersistenceAndObservability_ContainNoDdl_ExceptAllowlistedExactPaths()
    {
        var offenders = new List<string>();
        foreach (var folder in ScannedFolders)
        {
            foreach (var (relative, text) in SourceFiles(folder))
            {
                foreach (var (path, count) in Hits(text, relative))
                {
                    if (!Allowlist.TryGetValue(path, out int expected) || expected != count)
                    {
                        offenders.Add($"{path} ({count} DDL statement(s))");
                    }
                }
            }
        }

        offenders.ShouldBeEmpty("Runtime code must not run DDL; add the object to the baseline migrations instead: " + string.Join(", ", offenders));
    }

    [Fact]
    public void BaseSql_RunsOnlyUnderTheMigrationLogin_AndRuntimeCodeNeverEmbedsIt()
    {
        // SEC-RB-14: the base SQL files are the only DDL carriers; no runtime code path outside Persistence/Migrations may reference them.
        var root = RepositoryRoot();
        var baseFiles = Directory.GetFiles(Path.Combine(root, "src/Autheris.Infrastructure/Persistence/Migrations/Base"), "*.sql");
        baseFiles.Length.ShouldBe(2);

        var offenders = SourceFiles("src/Autheris.Infrastructure")
            .Where(f => !f.Relative.Contains("/Persistence/Migrations/", StringComparison.Ordinal))
            .Where(f => f.Text.Contains("governance-base.", StringComparison.Ordinal) || f.Text.Contains("GovernanceBaseStep", StringComparison.Ordinal))
            .Select(f => f.Relative)
            .ToList();

        offenders.ShouldBeEmpty("Only the migration runner may load the base SQL: " + string.Join(", ", offenders));

        foreach (var file in baseFiles)
        {
            var text = StripSqlComments(File.ReadAllText(file));
            Regex.IsMatch(text, @"\b(GRANT|REVOKE|CREATE\s+(ROLE|USER|LOGIN)|ALTER\s+(ROLE|USER|LOGIN))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
                .ShouldBeFalse($"{Path.GetFileName(file)} must not manage roles or grants: the runtime login stays unprivileged");
        }
    }

    private static string StripSqlComments(string text) => Regex.Replace(text, @"(?m)--.*$", string.Empty);

    [Fact]
    public void DdlScan_DetectsKnownBaselineDdl_PositiveControl()
    {
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var baseSql = File.ReadAllText(Path.Combine(RepositoryRoot(), "src/Autheris.Infrastructure/Persistence/Migrations/Base", $"governance-base-v3.{engine}.sql"));
            Ddl.IsMatch(baseSql).ShouldBeTrue($"the {engine} base SQL holds DDL, so the scan would flag it outside Persistence/Migrations");
        }

        Ddl.IsMatch("IF OBJECT_ID(N'dbo.X', N'U') IS NULL CREATE TABLE dbo.X (a INT)").ShouldBeTrue();
        Ddl.IsMatch("DROP TABLE X").ShouldBeTrue();
        Ddl.IsMatch("SELECT a INTO #t FROM b").ShouldBeTrue();
        Ddl.IsMatch("INSERT INTO CONSUMER_APP_DAILY (a) VALUES (@a)").ShouldBeFalse();
    }

    [Fact]
    public void EnsureTablesCreatedAsync_DoesNotExist()
    {
        var offenders = SourceFiles("src/Autheris.Infrastructure")
            .Where(f => f.Text.Contains("EnsureTablesCreatedAsync", StringComparison.Ordinal))
            .Select(f => f.Relative)
            .ToList();

        offenders.ShouldBeEmpty("Lazy runtime table creation is forbidden (Issue #286): " + string.Join(", ", offenders));
    }
}
