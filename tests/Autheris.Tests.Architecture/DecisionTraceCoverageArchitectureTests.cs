using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using Autheris.Application.Policy.Explain;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Keeps the effective decision trace complete: every mechanism has exactly one contributor, every call site of an enforcement
/// primitive is listed in <c>decision-trace-enforcement-sites.txt</c> (path|Mechanism), every mechanism has a listed site that
/// carries <c>[TracesMechanism]</c>, and the row members of the decision record change only through listed primitives.
/// Regenerate the baseline with <c>AUTHERIS_UPDATE_BASELINES=1</c> (never edit it by hand).
/// </summary>
[Trait("Category", "Security")]
public sealed partial class DecisionTraceCoverageArchitectureTests
{
    private const string BaselineFile = "decision-trace-enforcement-sites.txt";
    private const string ContributorFolder = "src/Autheris.Application/Policy/Explain/Contributors/";

    private static readonly (Regex Pattern, DecisionTraceMechanism Mechanism)[] Primitives =
    [
        (new(@"\.WithMandatoryPredicate\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.VirtualFilter),
        (new(@"\.WithAdditionalRowPolicy\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.GrantRowScope),
        (new(@"\.WithAdditionalRowFilter\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.RowFilter),
        (new(@"RequireTenantColumnOrThrow\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.TenantColumn),
        (new(@"TenantColumnScope\.Resolve\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.TenantColumn),
        (new(@"new HitLStepUpRequiredException\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.HitLStepUp),
        (new(@"MetricViewStatementGuard\.Enforce\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.MinimumGroupSize),
        (new(@"EnsureRequiredFilterColumnsSatisfied\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.RequiredFilterColumns),
        (new(@"VirtualFilterEnforcement\.Create\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.FederatedVirtualFilter),
        (new(@"\.AdmitAsync\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.CostQuota),
        (new(@"TryAcquireStatementAsync\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.WriteBudget),
        (new(@"ApplyAuthorizationHooksAsync\(", RegexOptions.CultureInvariant), DecisionTraceMechanism.AuthorizationHook),
    ];

    /// <summary>Row-restricting methods of the decision record that are covered by a primitive pattern above (or only remove filters the gateway enforces itself).</summary>
    private static readonly string[] RowMutatorNames =
        ["WithAdditionalRowPolicy", "WithAdditionalRowFilter", "WithMandatoryPredicate", "WithoutEnforcedVirtualFilters"];

    [GeneratedRegex(@"TracesMechanism\(\s*(?:[\w.]+\.)?DecisionTraceMechanism\.(\w+)\s*\)")]
    private static partial Regex MarkerRegex();

    [GeneratedRegex(@"\bwith\s*\{[^}]*\b(?:RowPolicy|CombinedRowFilterSql|RowFilterParameters|MandatoryRowPredicateSql)\s*=(?!=)")]
    private static partial Regex RowMemberWithRegex();

    [Fact]
    public void EveryMechanism_HasExactlyOneContributor()
    {
        var found = typeof(IDecisionTraceContributor).Assembly.GetTypes()
            .Where(t => t is { IsAbstract: false, IsInterface: false } && typeof(IDecisionTraceContributor).IsAssignableFrom(t))
            .SelectMany(t => t.GetCustomAttributes<TracesMechanismAttribute>(inherit: false).Select(a => a.Mechanism))
            .ToList();

        found.GroupBy(m => m).Where(g => g.Count() > 1).Select(g => g.Key).ShouldBeEmpty("a mechanism has more than one contributor");
        Enum.GetValues<DecisionTraceMechanism>().Except(found).ShouldBeEmpty("a mechanism has no contributor");
    }

    [Fact]
    public void EveryEnforcementPrimitiveCallSite_IsListed()
    {
        var baseline = ReadBaselineSet();
        var missing = Missing(ScanSources(), baseline);
        missing.ShouldBeEmpty(
            "new enforcement site without trace mapping; add a contributor/marker and regenerate with AUTHERIS_UPDATE_BASELINES=1: "
            + string.Join(", ", missing));
    }

    [Fact]
    public void EveryMechanism_HasAnEnforcementSite()
    {
        var lines = ReadBaselineSet();
        var mechanisms = new HashSet<DecisionTraceMechanism>();
        foreach (var line in lines)
        {
            var parts = line.Split('|');
            parts.Length.ShouldBe(2, line);
            Enum.TryParse<DecisionTraceMechanism>(parts[1], out var mechanism).ShouldBeTrue("unknown mechanism in baseline: " + line);
            if (parts[0].StartsWith(ContributorFolder, StringComparison.Ordinal))
            {
                continue;
            }

            var marked = MarkerRegex().Matches(RepositoryScan.ReadText(parts[0])).Select(m => m.Groups[1].Value);
            if (marked.Contains(parts[1], StringComparer.Ordinal))
            {
                mechanisms.Add(mechanism);
            }
        }

        Enum.GetValues<DecisionTraceMechanism>().Except(mechanisms)
            .ShouldBeEmpty("mechanism without a listed enforcement site carrying [TracesMechanism]");
    }

    [Fact]
    public void EveryRowPolicyMutatorOnTableAccessDecision_IsAPrimitive()
    {
        var mutators = typeof(TableAccessDecision).GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.DeclaredOnly)
            .Where(m => m.ReturnType == typeof(TableAccessDecision) && MutatorNameRegex().IsMatch(m.Name))
            .Select(m => m.Name)
            .Distinct()
            .ToList();
        mutators.Except(RowMutatorNames).ShouldBeEmpty("new row mutator on TableAccessDecision needs a trace decision and a primitive pattern");

        var baselinePaths = ReadBaselineSet().Select(l => l.Split('|')[0]).ToHashSet(StringComparer.Ordinal);
        var unlisted = SourceFiles()
            .Where(f => !f.Path.EndsWith("Interfaces/TableAccessDecision.cs", StringComparison.Ordinal))
            .Where(f => RowMemberWithRegex().IsMatch(StripComments(f.Text)) && !baselinePaths.Contains(f.Path))
            .Select(f => f.Path)
            .ToList();
        unlisted.ShouldBeEmpty("row members of the decision record are set outside a listed enforcement file");
    }

    [Fact]
    public void Scanner_FlagsAnUnlistedSite_AndIgnoresComments()
    {
        var files = new (string Path, string Text)[]
        {
            ("src/Autheris.Application/New/Listed.cs", "var d = decision.WithMandatoryPredicate(p, f);"),
            ("src/Autheris.Application/New/Unlisted.cs", "// decision.WithAdditionalRowFilter(x)\nvar d = decision.WithAdditionalRowFilter(x);"),
            ("src/Autheris.Application/New/CommentOnly.cs", "// decision.WithAdditionalRowFilter(x)"),
        };
        var baseline = new HashSet<string>(["src/Autheris.Application/New/Listed.cs|VirtualFilter"], StringComparer.Ordinal);

        Missing(Scan(files), baseline).ShouldBe(["src/Autheris.Application/New/Unlisted.cs|RowFilter"]);
        RowMemberWithRegex().IsMatch("return d with { RowPolicy = null };").ShouldBeTrue();
        RowMemberWithRegex().IsMatch("return d with { Other = 1 };").ShouldBeFalse();
    }

    [Fact]
    public void Baseline_MatchesScan_OrRegenerates()
    {
        var generated = Generate();
        var path = Path.Combine(RepositoryScan.RepoRoot, "tests", "Autheris.Tests.Architecture", "Baselines", BaselineFile);
        if (Environment.GetEnvironmentVariable("AUTHERIS_UPDATE_BASELINES") == "1")
        {
            File.WriteAllText(path, generated);
            return;
        }

        generated.ReplaceLineEndings("\n").ShouldBe(File.ReadAllText(path).ReplaceLineEndings("\n"),
            "enforcement baseline is stale; regenerate with AUTHERIS_UPDATE_BASELINES=1");
    }

    [GeneratedRegex(@"^With.*(Row|Predicate|Filter)")]
    private static partial Regex MutatorNameRegex();

    private static HashSet<string> ReadBaselineSet() => new(RepositoryScan.ReadBaseline(BaselineFile), StringComparer.Ordinal);

    private static List<string> Missing(IEnumerable<string> scanned, HashSet<string> baseline) =>
        scanned.Where(l => !baseline.Contains(l)).ToList();

    private static List<(string Path, string Text)> SourceFiles() =>
        RepositoryScan.EnumerateFiles("src", "*.cs").Select(p => (p, RepositoryScan.ReadText(p))).ToList();

    private static IEnumerable<string> ScanSources() => Scan(SourceFiles());

    private static string StripComments(string text) => string.Join('\n', RepositoryScan.CodeLines(text));

    private static List<string> Scan(IEnumerable<(string Path, string Text)> files)
    {
        var result = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var (path, text) in files)
        {
            var code = RepositoryScan.CodeLines(text).ToList();
            foreach (var (pattern, mechanism) in Primitives)
            {
                if (code.Any(pattern.IsMatch))
                {
                    result.Add($"{path}|{mechanism}");
                }
            }
        }

        return [.. result];
    }

    private static string Generate()
    {
        var files = SourceFiles();
        var lines = new SortedSet<string>(Scan(files), StringComparer.Ordinal);
        foreach (var (path, text) in files)
        {
            if (path.StartsWith(ContributorFolder, StringComparison.Ordinal))
            {
                continue;
            }

            foreach (Match m in MarkerRegex().Matches(text))
            {
                lines.Add($"{path}|{m.Groups[1].Value}");
            }
        }

        var sb = new StringBuilder();
        sb.Append("# Enforcement call sites of the effective decision trace. Format: path|Mechanism.\n");
        sb.Append("# A new site needs a trace contributor and a [TracesMechanism] marker. Regenerate with AUTHERIS_UPDATE_BASELINES=1; do not edit by hand.\n");
        foreach (var l in lines)
        {
            sb.Append(l).Append('\n');
        }

        return sb.ToString();
    }
}
