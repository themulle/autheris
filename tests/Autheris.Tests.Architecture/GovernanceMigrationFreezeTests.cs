using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;
using Xunit.Abstractions;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #388 (WP-388-2, plan D-1 and D-9): the governance base (governance_base_v3, issue #1785) is frozen, released steps keep their
/// checksum, and every step exists for all engines. Changing the schema needs a new step, never an edit of a released artefact.
/// <c>AUTHERIS_UPDATE_GOVERNANCE_GOLDENS=1</c> rewrites the base golden and the step checksum goldens from the sources (for the re-baseline
/// branch only; on main the immutability script rejects any change of a released golden line).
/// </summary>
[Trait("Category", "Security")]
public sealed partial class GovernanceMigrationFreezeTests(ITestOutputHelper output)
{
    private static readonly string[] Engines = ["postgresql", "sqlserver"];
    private const string Migrations = "src/Autheris.Infrastructure/Persistence/Migrations/";
    private const string BaselineGolden = "tests/Autheris.Tests.Architecture/Golden/GovernanceBaseline/base-v3.sha256";
    private const string BaseName = "governance_base_v3";
    private const string UpdateVariable = "AUTHERIS_UPDATE_GOVERNANCE_GOLDENS";

    private static bool Updating => Environment.GetEnvironmentVariable(UpdateVariable) == "1";
    private const string ImmutabilityScript = ".github/scripts/check-governance-immutability.sh";

    private static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        dir.ShouldNotBeNull("Autheris.sln was not found above the test output directory.");
        return dir.FullName;
    }

    private static string Read(string relative) => File.ReadAllText(Path.Combine(Root(), relative));

    private static string Sha256Lf(string text) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text.TrimStart('﻿').ReplaceLineEndings("\n"))));

    private static Dictionary<string, string> ReadHashGolden() =>
        Read(BaselineGolden).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => !l.StartsWith('#'))
            .Select(l => l.Split("  ", 2))
            .ToDictionary(p => p[1], p => p[0], StringComparer.Ordinal);

    private static string[] FrozenPaths() =>
    [
        .. Engines.Select(e => $"{Migrations}Base/governance-base-v3.{e}.sql"),
        .. Engines.Select(e => $"{Migrations}Shape/governance-shape.{e}.v0001.json")
    ];

    [Fact]
    public void BaseV3_SourcesAndSnapshotsAreByteIdentical()
    {
        if (Updating)
        {
            var lines = FrozenPaths().Select(p => Sha256Lf(Read(p)) + "  " + p);
            Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(Root(), BaselineGolden))!);
            File.WriteAllText(Path.Combine(Root(), BaselineGolden), string.Join("\n", lines) + "\n", new UTF8Encoding(false));
            foreach (var engine in Engines)
            {
                var steps = Catalogue(engine).Select(c => $"{c.Version} {c.Name} {c.Checksum}");
                File.WriteAllText(
                    Path.Combine(Root(), $"tests/Autheris.Tests.Architecture/Golden/GovernanceSteps/checksums.{engine}.txt"),
                    "# version name checksum - append only (issue #388); released lines are immutable\n" + string.Join("\n", steps) + "\n",
                    new UTF8Encoding(false));
            }

            output.WriteLine($"{UpdateVariable}=1: rewrote {BaselineGolden} and the step checksum goldens.");
        }

        var golden = ReadHashGolden();

        golden.Count.ShouldBe(4, "two base SQL files and two v0001 shape snapshots are frozen");
        foreach (var (path, expected) in golden)
        {
            Sha256Lf(Read(path)).ShouldBe(expected, $"{path} is frozen ({BaseName}); a schema change needs a new migration step, not an edit.");
        }

        golden.Keys.Order(StringComparer.Ordinal).ShouldBe(FrozenPaths().Order(StringComparer.Ordinal));
    }

    [Fact]
    public void BaseGolden_DetectsSingleByteChange()
    {
        // SEC-RB-13: the hash is a content hash over normalised text; one changed byte must break it, a line-ending change must not.
        foreach (var (path, expected) in ReadHashGolden())
        {
            var text = Read(path);
            Sha256Lf(text).ShouldBe(expected);
            Sha256Lf(text.ReplaceLineEndings("\r\n")).ShouldBe(expected, $"{path}: CRLF equals LF");
            Sha256Lf("\uFEFF" + text).ShouldBe(expected, $"{path}: a leading BOM is ignored");

            var middle = text.Length / 2;
            var flipped = text[..middle] + (text[middle] == 'x' ? 'y' : 'x') + text[(middle + 1)..];
            Sha256Lf(flipped).ShouldNotBe(expected, $"{path}: a single changed character changes the golden hash");
            Sha256Lf(text + " ").ShouldNotBe(expected, $"{path}: an appended byte changes the golden hash");
        }
    }

    [Fact]
    public void BaseFiles_ExistForBothEngines_AndAreEmbeddedByTheInfrastructureProject()
    {
        var project = Read("src/Autheris.Infrastructure/Autheris.Infrastructure.csproj");
        foreach (var engine in Engines)
        {
            File.Exists(Path.Combine(Root(), Migrations, "Base", $"governance-base-v3.{engine}.sql")).ShouldBeTrue($"{engine} base SQL must exist");
        }

        Directory.EnumerateFiles(Path.Combine(Root(), Migrations, "Base")).Select(Path.GetFileName)
            .ShouldBe(Engines.Select(e => $"governance-base-v3.{e}.sql"), ignoreOrder: true, "the retired base files are removed");
        project.ShouldContain("Persistence\\Migrations\\Base\\governance-base-v3.*.sql");
    }

    [Fact]
    public void FutureStepNames_DoNotCollideWithLegacyStepNames()
    {
        // The retired steps 0002 to 0060 (v1) and 0002/0003 (v2) are recorded in old databases; a new step must never reuse one of their (version, name) pairs.
        var legacy = new HashSet<string>(StringComparer.Ordinal);
        foreach (var engine in Engines)
        {
            var dir = Path.Combine(Root(), "tests/Autheris.Tests.Unit/Persistence/Migrations/LegacyBase", engine);
            Directory.Exists(dir).ShouldBeTrue($"the frozen legacy step fixtures of {engine} must exist");
            foreach (var file in Directory.EnumerateFiles(dir, "*.sql"))
            {
                legacy.Add(Path.GetFileNameWithoutExtension(file));
            }
        }

        legacy.Count.ShouldBeGreaterThan(0);
        legacy.Add("0002_classification_source_provenance"); // the forward steps of the retired v2 base (issue #1785)
        legacy.Add("0003_access_profile_assignment_decisions");
        foreach (var engine in Engines)
        {
            StepFiles(engine).Where(f => f.EndsWith(".sql", StringComparison.Ordinal)).Select(f => f[..^4])
                .ShouldAllBe(name => !legacy.Contains(name), $"{engine}: a new step must not reuse a retired legacy step name");
        }
    }

    [Fact]
    public void ReleasedStepChecksums_AreUnchanged()
    {
        foreach (var engine in Engines)
        {
            var golden = Read($"tests/Autheris.Tests.Architecture/Golden/GovernanceSteps/checksums.{engine}.txt")
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(l => !l.StartsWith('#'))
                .Select(l => l.Split(' '))
                .ToList();
            golden.ShouldAllBe(p => p.Length == 3, "each golden line is 'version name checksum'");

            var catalogue = Catalogue(engine);
            golden.Select(p => p[0]).ShouldBe(catalogue.Select(c => c.Version), $"{engine}: released steps are neither removed nor reordered and every catalogue step is listed");
            foreach (var (line, step) in golden.Zip(catalogue))
            {
                line[1].ShouldBe(step.Name);
                line[2].ShouldBe(step.Checksum, $"{engine} step {step.Version}: a released step is immutable; add a new step instead");
            }
        }
    }

    [Fact]
    public void EveryStep_HasSqlAndShapeDeltaForAllEngines()
    {
        foreach (var engine in Engines)
        {
            var files = StepFiles(engine);
            var sql = files.Where(f => f.EndsWith(".sql", StringComparison.Ordinal)).Select(f => f[..^4]).ToHashSet();
            var delta = files.Where(f => f.EndsWith(".shape.json", StringComparison.Ordinal)).Select(f => f[..^11]).ToHashSet();
            sql.SetEquals(delta).ShouldBeTrue($"{engine}: every step needs NNNN_name.sql and NNNN_name.shape.json");
            files.ShouldAllBe(f => StepFile().IsMatch(f), $"{engine}: unexpected file in the Steps folder");
        }
    }

    [Fact]
    public void Catalogues_HaveTheSameStepsForAllProviders()
    {
        var byEngine = Engines.ToDictionary(e => e, e => StepFiles(e).Where(f => f.EndsWith(".sql", StringComparison.Ordinal)).Select(f => f[..^4]).Order().ToArray());

        byEngine["sqlserver"].ShouldBe(byEngine["postgresql"], "step numbers and names must be equal in all dialects");
        byEngine["postgresql"].Select((s, i) => int.Parse(s[..4])).ShouldBe(Enumerable.Range(2, byEngine["postgresql"].Length), "file steps are gap-free from 0002");
    }

    [Fact]
    public void NoGovernanceDdl_OutsideMigrations()
    {
        var ddl = DdlLiteral();
        var allowlist = new HashSet<string>(StringComparer.Ordinal)
        {
            "src/Autheris.Infrastructure/Caching/TableCache/InMemoryTableCacheStore.cs",
            "src/Autheris.Infrastructure/Caching/TableCache/DuckDbPersistentTableCacheStore.cs",
            "src/Autheris.Infrastructure/Caching/TableCache/Storage/TableCacheMutationHelper.cs"
        };
        var root = Root();
        var hits = Directory.EnumerateFiles(Path.Combine(root, "src/Autheris.Infrastructure"), "*.cs", SearchOption.AllDirectories)
            .Select(p => Path.GetRelativePath(root, p).Replace('\\', '/'))
            .Where(p => !p.Contains("/obj/", StringComparison.Ordinal) && !p.Contains("/bin/", StringComparison.Ordinal))
            .Where(p => !p.StartsWith(Migrations, StringComparison.Ordinal))
            .Where(p => ddl.IsMatch(StripComments(File.ReadAllText(Path.Combine(root, p)))))
            .ToArray();

        hits.Except(allowlist).ShouldBeEmpty("governance DDL belongs to Persistence/Migrations steps only (issue #388); a new allowlist entry needs an owner decision");
        allowlist.ShouldAllBe(a => File.Exists(Path.Combine(root, a)), "the allowlist lists existing files only");
    }

    [Fact]
    public void GoldenAppendOnly_AgainstBaseBranch_FailsOnModifiedOrDeletedLines()
    {
        // I388-SC-02, script test on a temporary git repository.
        var repo = Path.Combine(Path.GetTempPath(), "i388-immutability-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(repo);
        try
        {
            string[] golden = ["tests/Autheris.Tests.Architecture/Golden/GovernanceSteps/checksums.postgresql.txt"];
            const string step = "src/Autheris.Infrastructure/Persistence/Migrations/Steps/postgresql/0002_a.sql";
            const string baseline = "src/Autheris.Infrastructure/Persistence/Migrations/Base/governance-base.postgresql.sql";
            Run(repo, "init", "-q", "-b", "main");
            Run(repo, "config", "user.email", "t@example.org");
            Run(repo, "config", "user.name", "t");
            Write(repo, golden[0], "0001 baseline AAA\n0002 a BBB\n");
            Write(repo, step, "CREATE TABLE A (x INT);\n");
            Write(repo, baseline, "-- base\n");
            Run(repo, "add", "-A");
            Run(repo, "commit", "-q", "-m", "base");

            Scenario("append a golden line and add a new step", () =>
            {
                Write(repo, golden[0], "0001 baseline AAA\n0002 a BBB\n0003 b CCC\n");
                Write(repo, "src/Autheris.Infrastructure/Persistence/Migrations/Steps/postgresql/0003_b.sql", "CREATE TABLE B (x INT);\n");
            }, expectedExit: 0);
            Scenario("modify a golden line", () => Write(repo, golden[0], "0001 baseline XXX\n0002 a BBB\n"), expectedExit: 1);
            Scenario("delete a golden line", () => Write(repo, golden[0], "0001 baseline AAA\n"), expectedExit: 1);
            Scenario("delete the golden", () => File.Delete(Path.Combine(repo, golden[0])), expectedExit: 1);
            Scenario("modify a released step", () => Write(repo, step, "CREATE TABLE A (x TEXT);\n"), expectedExit: 1);
            Scenario("delete a released step", () => File.Delete(Path.Combine(repo, step)), expectedExit: 1);
            Scenario("modify the base source", () => Write(repo, baseline, "-- edited\n"), expectedExit: 1);

            void Scenario(string name, Action change, int expectedExit)
            {
                Run(repo, "checkout", "-q", "-B", "pr", "main");
                change();
                Run(repo, "add", "-A");
                Run(repo, "commit", "-q", "--allow-empty", "-m", name);
                var result = RunScript(repo, "main", "pr");
                result.ExitCode.ShouldBe(expectedExit, $"scenario '{name}': {result.Output}");
                Run(repo, "checkout", "-q", "main");
            }
        }
        finally
        {
            ForceDelete(repo);
        }
    }

    private const string Mig = "src/Autheris.Infrastructure/Persistence/Migrations/";
    private const string GoldenDir = "tests/Autheris.Tests.Architecture/Golden/";
    private const string BaseV2Golden = GoldenDir + "GovernanceBaseline/base-v2.sha256";
    private const string BaseV3Golden = GoldenDir + "GovernanceBaseline/base-v3.sha256";

    /// <summary>The artefacts of the v2 base that the v3 re-baseline removes: forward steps, the v2 base files and the v2 golden.</summary>
    private static readonly string[] RetiredV2Paths =
    [
        Mig + "Steps/postgresql/0002_a.sql", Mig + "Steps/postgresql/0002_a.shape.json",
        Mig + "Steps/sqlserver/0002_a.sql", Mig + "Steps/sqlserver/0002_a.shape.json",
        Mig + "Base/governance-base.postgresql.sql", Mig + "Base/governance-base.sqlserver.sql",
        BaseV2Golden
    ];

    private static readonly string[] ShapePaths = [Mig + "Shape/governance-shape.postgresql.v0001.json", Mig + "Shape/governance-shape.sqlserver.v0001.json"];
    private static readonly string[] ChecksumPaths = [GoldenDir + "GovernanceSteps/checksums.postgresql.txt", GoldenDir + "GovernanceSteps/checksums.sqlserver.txt"];
    private static readonly string[] BaseV3Paths = [Mig + "Base/governance-base-v3.postgresql.sql", Mig + "Base/governance-base-v3.sqlserver.sql"];

    /// <summary>Seeds the repository as main looked before the v3 re-baseline: v2 base, its forward steps, shapes and goldens.</summary>
    private static void SeedV2(string repo)
    {
        foreach (var path in RetiredV2Paths.Concat(ShapePaths))
        {
            Write(repo, path, "v2 " + path + "\n");
        }

        foreach (var path in ChecksumPaths)
        {
            Write(repo, path, "0001 governance_base_v2 AAA\n0002 a BBB\n");
        }
    }

    /// <summary>The fold as the v3 re-baseline performs it.</summary>
    private static void ApplyFold(string repo)
    {
        foreach (var path in RetiredV2Paths)
        {
            File.Delete(Path.Combine(repo, path));
        }

        foreach (var path in ShapePaths)
        {
            Write(repo, path, "new shape " + path + "\n");
        }

        foreach (var path in ChecksumPaths)
        {
            Write(repo, path, "0001 governance_base_v3 CCC\n");
        }

        foreach (var path in BaseV3Paths)
        {
            Write(repo, path, "-- base v3\n");
        }

        Write(repo, BaseV3Golden, "hash  base\n");
    }

    private (string Repo, Func<string, Action, (int ExitCode, string Output)> Scenario) NewScenarioRepo(Action<string> seedMain)
    {
        var repo = Path.Combine(Path.GetTempPath(), "i1785-immutability-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(repo);
        Run(repo, "init", "-q", "-b", "main");
        Run(repo, "config", "user.email", "t@example.org");
        Run(repo, "config", "user.name", "t");
        seedMain(repo);
        Run(repo, "add", "-A");
        Run(repo, "commit", "-q", "--allow-empty", "-m", "base");
        return (repo, (name, change) =>
        {
            Run(repo, "checkout", "-q", "-B", "pr", "main");
            change();
            Run(repo, "add", "-A");
            Run(repo, "commit", "-q", "--allow-empty", "-m", name);
            var result = RunScript(repo, "main", "pr");
            Run(repo, "checkout", "-q", "main");
            return result;
        });
    }

    [Fact]
    public void RebaselineV3Epoch_AllowsTheFoldOnce_AndExpires()
    {
        var (repo, scenario) = NewScenarioRepo(SeedV2);
        try
        {
            var fold = scenario("the fold", () => ApplyFold(repo));
            fold.ExitCode.ShouldBe(0, $"the fold is allowed while base-v3.sha256 is absent at the merge base: {fold.Output}");

            // The fold merges into main: the golden now exists at the merge base and the epoch is over.
            Run(repo, "checkout", "-q", "-B", "main", "pr");
            Run(repo, "checkout", "-q", "main");

            scenario("shape edit after the fold", () => Write(repo, ShapePaths[0], "edited\n")).ExitCode.ShouldBe(1, "shape snapshots are immutable again");
            scenario("base edit after the fold", () => Write(repo, BaseV3Paths[0], "-- edited\n")).ExitCode.ShouldBe(1, "base SQL is immutable");
            scenario("base delete after the fold", () => File.Delete(Path.Combine(repo, BaseV3Paths[1]))).ExitCode.ShouldBe(1, "base SQL cannot be deleted");
            scenario("golden edit after the fold", () => Write(repo, BaseV3Golden, "other  base\n")).ExitCode.ShouldBe(1, "the base golden is append-only");
            scenario("checksum golden edit after the fold", () => Write(repo, ChecksumPaths[0], "0001 governance_base_v3 ZZZ\n")).ExitCode.ShouldBe(1, "released checksum lines are immutable");
            scenario("a new step after the fold", () =>
            {
                Write(repo, Mig + "Steps/postgresql/0002_x.sql", "CREATE TABLE X (a INT);\n");
                Write(repo, ChecksumPaths[0], "0001 governance_base_v3 CCC\n0002 x DDD\n");
            }).ExitCode.ShouldBe(0, "a forward step is still allowed");
        }
        finally
        {
            ForceDelete(repo);
        }
    }

    [Fact]
    public void RebaselineV3Epoch_RejectsModifyOfBaseAndOtherFiles()
    {
        var (repo, scenario) = NewScenarioRepo(r =>
        {
            SeedV2(r);
            Write(r, Mig + "Steps/postgresql/0003_keep.sql", "CREATE TABLE K (a INT);\n");
        });
        try
        {
            scenario("fold plus a kept, modified v2 base file", () =>
            {
                ApplyFold(repo);
                File.Delete(Path.Combine(repo, Mig + "Steps/postgresql/0003_keep.sql"));
                Write(repo, Mig + "Base/governance-base.sqlserver.sql", "-- modified\n");
            }).ExitCode.ShouldBe(1, "a v2 base file may only be deleted, never modified");

            scenario("fold plus a modified (not deleted) v2 step", () =>
            {
                ApplyFold(repo);
                File.Delete(Path.Combine(repo, Mig + "Steps/postgresql/0003_keep.sql"));
                Write(repo, Mig + "Steps/sqlserver/0002_a.sql", "tampered\n");
            }).ExitCode.ShouldBe(1, "v2 steps may only be deleted, never modified");

            scenario("fold plus a deleted shape snapshot", () =>
            {
                ApplyFold(repo);
                File.Delete(Path.Combine(repo, ShapePaths[0]));
            }).ExitCode.ShouldBe(1, "shape snapshots may only be modified");

            scenario("fold plus a modified (not deleted) v2 golden", () =>
            {
                ApplyFold(repo);
                Write(repo, BaseV2Golden, "tampered\n");
            }).ExitCode.ShouldBe(1, "the base-v2 golden may only be deleted");
        }
        finally
        {
            ForceDelete(repo);
        }
    }

    [Fact]
    public void RebaselineV3Epoch_RequiresGoldenAbsentAtMergeBase()
    {
        // The golden already exists at the merge base: deleting v2 artefacts and editing shapes is a violation.
        var (repo, scenario) = NewScenarioRepo(r =>
        {
            SeedV2(r);
            Write(r, BaseV3Golden, "hash  base\n");
        });
        try
        {
            scenario("fold with the golden present at the merge base", () => ApplyFold(repo)).ExitCode.ShouldBe(1, "the epoch is inert once the golden exists at the merge base");
            scenario("golden deleted and re-added", () =>
            {
                File.Delete(Path.Combine(repo, BaseV3Golden));
                Write(repo, BaseV3Golden, "hash  base\n");
                Write(repo, ShapePaths[0], "edited\n");
            }).ExitCode.ShouldBe(1, "re-adding or modifying the golden does not open the epoch");
            scenario("no golden added", () => File.Delete(Path.Combine(repo, RetiredV2Paths[0]))).ExitCode.ShouldBe(1, "deleting a v2 step without the epoch is a violation");
        }
        finally
        {
            ForceDelete(repo);
        }

        // The golden is absent at the merge base but the diff does not add it: no epoch either.
        var (repo2, scenario2) = NewScenarioRepo(SeedV2);
        try
        {
            scenario2("delete without adding the golden", () => File.Delete(Path.Combine(repo2, RetiredV2Paths[4]))).ExitCode.ShouldBe(1, "no golden added, no epoch");
            scenario2("modify a shape without adding the golden", () => Write(repo2, ShapePaths[0], "edited\n")).ExitCode.ShouldBe(1, "no golden added, no epoch");
        }
        finally
        {
            ForceDelete(repo2);
        }
    }

    [Fact]
    public void BaseFiles_AreInImmutableList()
    {
        var script = Read(ImmutabilityScript);
        var immutable = script[script.IndexOf("immutable=(", StringComparison.Ordinal)..];
        immutable = immutable[..immutable.IndexOf(')', StringComparison.Ordinal)];

        immutable.ShouldContain("Persistence/Migrations/Base/");
        immutable.ShouldContain("Persistence/Migrations/Steps/");
        immutable.ShouldContain("governance-shape.postgresql.v0001.json");
        immutable.ShouldContain("governance-shape.sqlserver.v0001.json");
        script.ShouldContain("append_only=(");
        script.ShouldContain("Golden/GovernanceBaseline/");
    }

    [Fact]
    public void GoldenAndStepsAreAppendOnly_AgainstTheBaseBranchOfThisCheckout()
    {
        var root = Root();
        var baseRef = Git(root, "rev-parse", "--verify", "--quiet", "origin/main");
        if (baseRef.ExitCode != 0 || Git(root, "merge-base", "HEAD", "origin/main").ExitCode != 0)
        {
            output.WriteLine("SKIPPED (limitation): origin/main or the merge base is not available in this checkout (shallow clone); the base-branch immutability check is not enforced here and needs a CI job with full history that runs " + ImmutabilityScript + " origin/<base>.");
            return;
        }

        var result = RunScript(root, "origin/main", "HEAD");
        result.ExitCode.ShouldBe(0, result.Output);
    }

    [Fact]
    public void ShapeReadRetry_IsUsedOnlyByTheSqlServerSchemaCatalogReader()
    {
        const string allowedCaller = "src/Autheris.Infrastructure/Persistence/Migrations/Shape/SqlServerSchemaCatalogReader.cs";
        const string policyFile = "src/Autheris.Infrastructure/Persistence/Migrations/Shape/ShapeReadRetryPolicy.cs";
        string[] forbiddenFiles =
        [
            "src/Autheris.Infrastructure/Persistence/Migrations/SqlMigrationStep.cs",
            "src/Autheris.Infrastructure/Persistence/Migrations/GovernanceMigrationRunnerBase.cs",
            "src/Autheris.Infrastructure/Persistence/Migrations/SqlServerGovernanceMigrationRunner.cs"
        ];

        var policyReference = ShapeReadRetryPolicyReference();
        var hits = RepositoryScan.ProductionFiles
            .Where(f => !string.Equals(f.RelativePath, policyFile, StringComparison.Ordinal))
            .Where(f => policyReference.IsMatch(StripComments(f.Text)))
            .Select(f => f.RelativePath)
            .ToArray();

        hits.ShouldBe([allowedCaller], "ShapeReadRetryPolicy is scoped exclusively to SqlServerSchemaCatalogReader and must never retry DDL or runner statements.");
        foreach (var forbidden in forbiddenFiles)
        {
            policyReference.IsMatch(Read(forbidden)).ShouldBeFalse($"{forbidden} must never reference ShapeReadRetryPolicy.");
        }
    }

    private static IReadOnlyList<(string Version, string Name, string Checksum)> Catalogue(string engine)
    {
        var steps = new List<(string, string, string)>
        {
            ("0001", BaseName, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
                $"{engine}:0001:{BaseName}:" + Read($"{Migrations}Base/governance-base-v3.{engine}.sql").TrimStart('\uFEFF').ReplaceLineEndings("\n")))))
        };
        foreach (var file in StepFiles(engine).Where(f => f.EndsWith(".sql", StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            var match = StepFile().Match(file);
            var text = Read($"{Migrations}Steps/{engine}/{file}").TrimStart('﻿').ReplaceLineEndings("\n");
            steps.Add((match.Groups[1].Value, match.Groups[2].Value,
                Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{engine}:{match.Groups[1].Value}:{match.Groups[2].Value}:" + text)))));
        }

        return steps;
    }

    private static string[] StepFiles(string engine)
    {
        var dir = Path.Combine(Root(), Migrations, "Steps", engine);
        return Directory.Exists(dir)
            ? Directory.EnumerateFiles(dir).Select(Path.GetFileName).Where(f => f != ".gitkeep").Select(f => f!).Order(StringComparer.Ordinal).ToArray()
            : [];
    }

    private static void Write(string repo, string relative, string content)
    {
        var path = Path.Combine(repo, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content, new UTF8Encoding(false));
    }

    private static void Run(string dir, params string[] args) => Git(dir, args).ExitCode.ShouldBe(0, $"git {string.Join(' ', args)}");

    private static (int ExitCode, string Output) Git(string dir, params string[] args)
    {
        var info = new ProcessStartInfo("git") { WorkingDirectory = dir, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args)
        {
            info.ArgumentList.Add(a);
        }

        using var process = Process.Start(info)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        return (process.ExitCode, stdout.Result + stderr.Result);
    }

    private (int ExitCode, string Output) RunScript(string repo, string baseRef, string headRef)
    {
        var info = new ProcessStartInfo("bash") { WorkingDirectory = repo, RedirectStandardOutput = true, RedirectStandardError = true };
        info.ArgumentList.Add(Path.Combine(Root(), ImmutabilityScript));
        info.ArgumentList.Add(baseRef);
        info.ArgumentList.Add(headRef);
        using var process = Process.Start(info)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        return (process.ExitCode, stdout.Result + stderr.Result);
    }

    private static void ForceDelete(string path)
    {
        foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
        {
            File.SetAttributes(file, FileAttributes.Normal);
        }

        Directory.Delete(path, recursive: true);
    }

    [GeneratedRegex(@"^(\d{4})_([a-z0-9_]+)\.(sql|shape\.json)$|^\.gitkeep$")]
    private static partial Regex StepFile();

    private static string StripComments(string text) =>
        Regex.Replace(Regex.Replace(text, @"/\*.*?\*/", " ", RegexOptions.Singleline), @"(?m)^\s*//.*$", string.Empty);

    [GeneratedRegex(@"\b(CREATE\s+(UNIQUE\s+)?(TABLE|INDEX)|ALTER\s+TABLE|DROP\s+TABLE)\b", RegexOptions.IgnoreCase)]
    private static partial Regex DdlLiteral();

    [GeneratedRegex(@"\bShapeReadRetryPolicy\b", RegexOptions.CultureInvariant)]
    private static partial Regex ShapeReadRetryPolicyReference();
}
