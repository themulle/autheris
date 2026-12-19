namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

/// <summary>
/// #1859: the enforcement bypass switches (<c>IsConsentBypassed</c>, <c>IsColumnMaskingDisabled</c>) belong to the decision point. The
/// decision point (<c>Policy/Pdp</c>), the policy it runs (<c>TableAccessPolicy</c>) and the options/startup validation may read them;
/// every other runtime file is listed in <c>Baselines/enforcement-bypass-flag-counts.txt</c> and its count may only fall. A new reader
/// fails: consume the decision instead. In addition, subscription revalidation never falls back to a resolver when no decision point is
/// registered.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class EnforcementBypassFlagRatchetTests
{
    private const string Baseline = "enforcement-bypass-flag-counts.txt";

    [GeneratedRegex(@"\b(IsConsentBypassed|IsColumnMaskingDisabled)\b", RegexOptions.CultureInvariant)]
    private static partial Regex BypassFlag();

    private static readonly string[] ExemptPrefixes =
    [
        "src/Autheris.Domain/",
        "src/Autheris.Application/Policy/Pdp/",
        "src/Autheris.Application/Policy/TableAccessPolicy",
        "src/Autheris.Api/Configuration/",
        "src/Autheris.Api/Extensions/DependencyInjection/StartupChecks/",
    ];

    [Fact]
    public void Bypass_flag_reads_outside_the_decision_point_do_not_grow()
    {
        var measured = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var file in RepositoryScan.ProductionFiles)
        {
            if (ExemptPrefixes.Any(p => file.RelativePath.StartsWith(p, StringComparison.Ordinal)))
            {
                continue;
            }

            var count = RepositoryScan.CodeLines(file.Text).Sum(l => BypassFlag().Count(l));
            if (count > 0)
            {
                measured[file.RelativePath] = count;
            }
        }

        var baseline = RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(Baseline));
        var problems = new List<string>();
        foreach (var (path, count) in measured.OrderBy(m => m.Key, StringComparer.Ordinal))
        {
            if (!baseline.TryGetValue(path, out var ceiling))
            {
                problems.Add($"NEW {path}: {count}");
            }
            else if (count > ceiling)
            {
                problems.Add($"GROWN {path}: {count} > {ceiling}");
            }
        }

        var stale = baseline.Keys.Where(k => !measured.TryGetValue(k, out var n) || n < baseline[k]).ToList();
        problems.ShouldBeEmpty("Read the bypass switch in the decision point and consume its decision instead:" + Environment.NewLine + string.Join(Environment.NewLine, problems));
        stale.ShouldBeEmpty("Lower or remove these baseline entries (the ratchet only falls): " + string.Join(", ", stale));
    }

    [Fact]
    public void The_sql_channels_read_no_consent_bypass_flag()
    {
        foreach (var path in new[]
                 {
                     "src/Autheris.Application/Sql/Services/GovernedSqlRewriter.cs",
                     "src/Autheris.Application/Sql/Services/FederatedDuckDbExecutionService.cs",
                 })
        {
            RepositoryScan.ReadText(path).ShouldNotContain("IsConsentBypassed", customMessage: path);
        }
    }

    [Fact]
    public void Subscription_revalidation_has_no_decision_point_fallback()
    {
        var text = RepositoryScan.ReadText("src/Autheris.GraphQL/Subscriptions/Subscription.cs");
        var start = text.IndexOf("private static async Task<bool> EvaluateSingleTableAccessAsync", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0);
        var revalidation = text[start..];
        revalidation.ShouldNotContain("ITableAccessResolver");
    }

    [Fact]
    public void LegacyTextRowFilterEvaluator_does_not_exist()
    {
        RepositoryScan.ProductionFiles
            .ShouldNotContain(f => f.RelativePath.EndsWith("LegacyTextRowFilterEvaluator.cs", StringComparison.Ordinal));
    }

    [Fact]
    public void InMemoryRowFilterEvaluator_does_not_reference_DataTable()
    {
        var text = RepositoryScan.ReadText("src/Autheris.Application/Services/InMemoryRowFilterEvaluator.cs");
        text.ShouldNotContain("System.Data.DataTable");
        text.ShouldNotContain("new DataTable");
    }
}
