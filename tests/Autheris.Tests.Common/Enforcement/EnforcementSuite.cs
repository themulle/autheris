using System.Text;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>
/// One host and the results of the fixed and the random cases on it. The fixed cases run once, together, before the first test looks at them, so
/// that a test can also ask which listed differences did not occur.
/// </summary>
public sealed class EnforcementSuite : IAsyncDisposable
{
    private readonly EnforcementHost _host;
    private readonly Dictionary<string, CaseReport> _fixed;

    private EnforcementSuite(EnforcementHost host, IReadOnlyList<CaseReport> reports)
    {
        _host = host;
        _fixed = reports.ToDictionary(r => r.Case.Name, StringComparer.Ordinal);
    }

    public EnforcementHost Host => _host;

    /// <summary>The number of answers the fixed cases compared; a test pins a lower bound so that the suite cannot run empty.</summary>
    public int Compared => _fixed.Values.Sum(r => r.Answers.Count);

    /// <summary>Paths that did not return the expected rows in any fixed case: such a path is refused or different everywhere and proves nothing.</summary>
    public IReadOnlyList<string> NeverAgreeing => [.. _fixed.Values.SelectMany(r => r.Answers).GroupBy(a => a.Path).Where(g => g.All(a => !a.Agrees)).Select(g => g.Key).Order(StringComparer.Ordinal)];

    public static async Task<EnforcementSuite> StartAsync(EnforcementDatabases databases, int dataSeed = 1)
    {
        var host = await EnforcementHost.StartAsync(databases, dataSeed);
        return new EnforcementSuite(host, await new EnforcementRunner(host).RunAsync(EnforcementCases.Fixed));
    }

    public ValueTask DisposeAsync() => _host.DisposeAsync();

    /// <summary>The differences of a fixed case that are not listed, as text; empty when the channels agree.</summary>
    public string Unlisted(string caseName) => Describe([_fixed[caseName]]);

    /// <summary>Runs random cases and returns their unlisted differences as text. The seed is part of the case name.</summary>
    public async Task<string> UnlistedRandomAsync(int seed, int count) => Describe(await new EnforcementRunner(_host).RunAsync(EnforcementCases.Random(seed, count)));

    /// <summary>Listed differences that no fixed case shows any more: their entries must be removed.</summary>
    public IReadOnlyList<string> NoLongerOccurring()
    {
        var seen = _fixed.Values.SelectMany(r => r.Differences).SelectMany(d => KnownDifferences.All.Where(k => k.Matches(d))).Select(k => k.Id).ToHashSet(StringComparer.Ordinal);
        return [.. KnownDifferences.All.Where(k => k.Source is null || _host.Sources.Any(s => s.Key == k.Source)).Select(k => k.Id).Where(id => !seen.Contains(id))];
    }

    private static string Describe(IEnumerable<CaseReport> reports)
    {
        var text = new StringBuilder();
        foreach (var report in reports.OrderBy(r => r.Case.Name, StringComparer.Ordinal))
        {
            var unlisted = report.Differences.Where(d => KnownDifferences.Find(d) is null).ToList();
            if (unlisted.Count > 0)
            {
                text.AppendLine(report.Case.ToString());
                unlisted.ForEach(d => text.Append("  ").AppendLine(d.ToString()));
            }
        }

        return text.ToString();
    }
}
