using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// One implementation per rule: the restrictions of explicit DENY consents are collected only by <c>ExplicitDenyCollector</c>, and the
/// mandatory (hard) row policies are selected only by <c>HardPolicySelector</c>. A second loop over the column rules of DENY consents or
/// over <c>supersedes</c> in the policy code is a second implementation of the rule.
/// </summary>
[Trait("Category", "Security")]
public sealed class SingleDenyAndHardPolicyRuleTests
{
    private static readonly string[] PolicySources =
    [
        "src/Autheris.Application/Policy",
        "src/Autheris.Application/Services/ConsentResolutionService.cs",
        "src/Autheris.Application/VirtualFilters/MandatoryRowFilterResolver.cs",
        "src/Autheris.Application/Streaming"
    ];

    private static IEnumerable<(string Path, string Text)> Files()
    {
        foreach (var entry in PolicySources)
        {
            var full = Path.Combine(RepositoryScan.RepoRoot, entry);
            var files = Directory.Exists(full) ? Directory.EnumerateFiles(full, "*.cs", SearchOption.AllDirectories) : [full];
            foreach (var file in files)
            {
                yield return (RepositoryScan.RepoRoot is { } root ? Path.GetRelativePath(root, file).Replace('\\', '/') : file, File.ReadAllText(file));
            }
        }
    }

    [Fact]
    public void Supersedes_and_uncovered_deny_of_profiles_are_decided_only_by_the_hard_policy_selector()
    {
        var offenders = Files()
            .Where(f => Regex.IsMatch(f.Text, @"\.Supersedes\b") || Regex.IsMatch(f.Text, @"profile\.Uncovered\s*==\s*UncoveredPolicy\.Deny"))
            .Select(static f => f.Path)
            .ToList();

        offenders.ShouldBeEmpty("selection of hard row policies belongs to HardPolicySelector");
    }

    [Fact]
    public void Deny_column_rules_are_collected_only_by_the_explicit_deny_collector()
    {
        // A column rule of a DENY consent is read as a Deny or Mask rule in one place only.
        var offenders = Files()
            .Where(f => !f.Path.EndsWith("Policy/ExplicitDenyCollector.cs", StringComparison.Ordinal))
            .Where(f => Regex.IsMatch(f.Text, @"\b(rule|colRule|cr)\.AccessLevel\s*==\s*ColumnAccessLevel\.(Deny|Mask)"))
            .Select(static f => f.Path)
            .ToList();

        offenders.ShouldBeEmpty("collect column denies and masks of DENY consents with ExplicitDenyCollector");
    }
}
