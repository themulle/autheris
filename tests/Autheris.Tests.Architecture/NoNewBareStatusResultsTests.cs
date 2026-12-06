using System.Text.RegularExpressions;
using Shouldly;
using Xunit.Abstractions;

namespace Autheris.Tests.Architecture;

/// <summary>
/// A bare 4xx result (<c>Results.StatusCode(StatusCodes.Status4xx)</c>, parameterless <c>Results.Unauthorized/Forbid/NotFound/BadRequest/Conflict()</c>)
/// or a code-less <c>Results.Problem(</c> has no governed problem body; <c>ApiProblems</c> replaces them. The existing sites are a
/// shrink-only baseline (Baselines/bare-status-result-counts.txt, one <c>path|count</c> line per file, no wildcards) over
/// src/Autheris.Api/Endpoints and modules/*/Endpoints. A new site, an unlisted file with a site or a grown count fails; a lower count
/// yields a hint; a baseline entry without any site left fails (remove it). SCIM protocol errors are excluded only by the explicit,
/// reasoned <see cref="ProtocolAllowlist"/>. The scan throws instead of passing when nothing is scanned.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class NoNewBareStatusResultsTests(ITestOutputHelper output)
{
    private const string BaselineFile = "bare-status-result-counts.txt";

    /// <summary>Protocol-mandated files whose error shape is dictated by an external spec. Key: path; value: spec.</summary>
    internal static readonly IReadOnlyDictionary<string, string> ProtocolAllowlist = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["src/Autheris.Api/Endpoints/ScimUsersEndpoints.cs"] = "RFC 7644 SCIM protocol: resource errors follow the SCIM error schema, not problem+json",
        ["src/Autheris.Api/Endpoints/ScimGroupsEndpoints.cs"] = "RFC 7644 SCIM protocol: resource errors follow the SCIM error schema, not problem+json"
    };

    [GeneratedRegex(@"(?<!\w)Results\.StatusCode\(\s*(?:StatusCodes\.Status4\d\d\w*|4\d\d)\s*\)")]
    private static partial Regex BareStatusCode();

    [GeneratedRegex(@"(?<!\w)Results\.(?:Unauthorized|Forbid|NotFound|BadRequest|Conflict)\(\s*\)")]
    private static partial Regex BareParameterless();

    [GeneratedRegex(@"(?<!\w)Results\.Problem\(")]
    private static partial Regex CodelessProblem();

    private static IEnumerable<(string Path, string Text)> EndpointFiles()
    {
        var paths = RepositoryScan.EnumerateFiles("src/Autheris.Api/Endpoints", "*.cs").ToList();
        var modules = Path.Combine(RepositoryScan.RepoRoot, "modules");
        if (Directory.Exists(modules))
        {
            foreach (var module in Directory.EnumerateDirectories(modules))
            {
                var rel = RepositoryScan.ToRelativePath(Path.Combine(module, "Endpoints"));
                if (Directory.Exists(Path.Combine(RepositoryScan.RepoRoot, rel)))
                {
                    paths.AddRange(RepositoryScan.EnumerateFiles(rel, "*.cs"));
                }
            }
        }

        return paths.Select(p => (p, RepositoryScan.ReadText(p)));
    }

    [Fact]
    public void No_New_Bare_Status_Results()
    {
        var files = EndpointFiles().ToList();
        var measured = Measure(files);
        files.Count.ShouldBeGreaterThan(50);
        ProtocolAllowlist.Count.ShouldBeGreaterThan(0);

        if (Environment.GetEnvironmentVariable("AUTHERIS_UPDATE_BASELINES") == "1")
        {
            var path = Path.Combine(RepositoryScan.RepoRoot, "tests", "Autheris.Tests.Architecture", "Baselines", BaselineFile);
            var header = "# Bare 4xx results and code-less Results.Problem( per endpoint file. Format: path|count. Counts may only fall; no wildcards.\n";
            File.WriteAllText(path, header + string.Join("\n", measured.OrderBy(m => m.Key, StringComparer.Ordinal).Select(m => $"{m.Key}|{m.Value}")) + "\n");
        }

        var baseline = RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(BaselineFile));
        var (problems, hints) = Evaluate(measured, baseline);
        foreach (var hint in hints)
        {
            output.WriteLine("HINT (not a failure): " + hint);
        }

        problems.ShouldBeEmpty("Do not add bare status results or code-less Results.Problem(; return ApiProblems (problem+json with a governed code) instead. The baseline may only shrink.");
    }

    [Fact]
    public void Baseline_Has_No_Wildcards_And_Only_Endpoint_Paths()
    {
        foreach (var line in RepositoryScan.ReadBaseline(BaselineFile))
        {
            var key = line[..line.LastIndexOf('|')];
            key.ShouldEndWith(".cs");
            key.ShouldNotContain("*");
            key.ShouldNotContain("?");
            (key.StartsWith("src/Autheris.Api/Endpoints/", StringComparison.Ordinal) || key.Contains("/Endpoints/", StringComparison.Ordinal)).ShouldBeTrue(key);
            ProtocolAllowlist.ContainsKey(key).ShouldBeFalse("A protocol-allowlisted file must not also be baselined: " + key);
        }

        RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(BaselineFile)).Values.ShouldAllBe(v => v > 0);
    }

    [Fact]
    public void Ratchet_Fails_For_A_Synthetic_New_Site_Grown_Count_And_Stale_Entry()
    {
        var measured = Measure([("src/Autheris.Api/Endpoints/New.cs", "return Results.StatusCode(StatusCodes.Status403Forbidden);")]);
        measured["src/Autheris.Api/Endpoints/New.cs"].ShouldBe(1);

        Evaluate(measured, new Dictionary<string, int>()).Problems.ShouldHaveSingleItem().ShouldContain("NEW ");
        Evaluate(measured, new Dictionary<string, int> { ["src/Autheris.Api/Endpoints/New.cs"] = 1 }).Problems.ShouldBeEmpty();
        Evaluate(measured, new Dictionary<string, int> { ["src/Autheris.Api/Endpoints/New.cs"] = 1, ["src/X/Gone.cs"] = 2 }).Problems.ShouldHaveSingleItem().ShouldContain("STALE src/X/Gone.cs");

        var grown = Measure([("src/Autheris.Api/Endpoints/New.cs", "a(Results.NotFound()); b(Results.Unauthorized());")]);
        Evaluate(grown, new Dictionary<string, int> { ["src/Autheris.Api/Endpoints/New.cs"] = 1 }).Problems.ShouldHaveSingleItem().ShouldContain("GROWN");

        var shrunk = Evaluate(measured, new Dictionary<string, int> { ["src/Autheris.Api/Endpoints/New.cs"] = 3 });
        shrunk.Problems.ShouldBeEmpty();
        shrunk.Hints.ShouldNotBeEmpty();
    }

    [Fact]
    public void Ratchet_Detects_The_Bare_Shapes_And_Ignores_Governed_Results()
    {
        Measure([("a.cs", "x = Results.Forbid(); y = Results.Conflict( ); z = Results.BadRequest();")]).ShouldContainKeyAndValue("a.cs", 3);
        Measure([("a.cs", "return Results.StatusCode(404);")]).ShouldContainKeyAndValue("a.cs", 1);
        Measure([("a.cs", "return Results.Problem(statusCode: 409, title: \"t\");")]).ShouldContainKeyAndValue("a.cs", 1);

        // governed or non-4xx results and look-alikes do not count
        Measure([("a.cs", "return SafeErrorResults.Problem(409, code, detail, ctx);")]).ShouldBeEmpty();
        Measure([("a.cs", "return ApiProblems.NotFound(); return Results.NotFound(body); return Results.BadRequest(new { a = 1 });")]).ShouldBeEmpty();
        Measure([("a.cs", "return Results.StatusCode(StatusCodes.Status204NoContent); return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);")]).ShouldBeEmpty();
        Measure([("a.cs", "// return Results.NotFound();")]).ShouldBeEmpty();
    }

    [Fact]
    public void Protocol_Allowlist_Entries_Are_Live_And_Have_A_Reason()
    {
        var paths = EndpointFiles().Select(f => f.Path).ToHashSet(StringComparer.Ordinal);
        foreach (var (path, spec) in ProtocolAllowlist)
        {
            paths.ShouldContain(path, "Stale allowlist entry; remove it.");
            spec.ShouldNotBeNullOrWhiteSpace();
        }
    }

    [Fact]
    public void Scanner_Is_Fail_Closed_When_Nothing_Is_Scanned()
    {
        Should.Throw<InvalidOperationException>(() => Measure([])).Message.ShouldContain("nothing");
    }

    private static Dictionary<string, int> Measure(IEnumerable<(string Path, string Text)> files)
    {
        var result = new Dictionary<string, int>(StringComparer.Ordinal);
        var scanned = 0;
        foreach (var (path, text) in files)
        {
            scanned++;
            if (ProtocolAllowlist.ContainsKey(path))
            {
                continue;
            }

            var count = 0;
            foreach (var line in RepositoryScan.CodeLines(text))
            {
                count += BareStatusCode().Count(line) + BareParameterless().Count(line) + CodelessProblem().Count(line);
            }

            if (count > 0)
            {
                result[path] = count;
            }
        }

        if (scanned == 0)
        {
            throw new InvalidOperationException("The bare status result scan covered nothing; refusing to pass vacuously.");
        }

        return result;
    }

    private static (List<string> Problems, List<string> Hints) Evaluate(IReadOnlyDictionary<string, int> measured, IReadOnlyDictionary<string, int> baseline)
    {
        var problems = new List<string>();
        var hints = new List<string>();
        foreach (var (path, count) in measured.OrderBy(m => m.Key, StringComparer.Ordinal))
        {
            if (!baseline.TryGetValue(path, out var ceiling))
            {
                problems.Add($"NEW {path}: {count} bare status result(s)");
            }
            else if (count > ceiling)
            {
                problems.Add($"GROWN {path}: {count} > {ceiling}");
            }
            else if (count < ceiling)
            {
                hints.Add($"{path}: {count} < {ceiling}; lower the baseline entry");
            }
        }

        foreach (var (path, _) in baseline.Where(b => !measured.ContainsKey(b.Key)).OrderBy(b => b.Key, StringComparer.Ordinal))
        {
            problems.Add($"STALE {path}: no bare status result left; remove the baseline entry");
        }

        return (problems, hints);
    }
}
