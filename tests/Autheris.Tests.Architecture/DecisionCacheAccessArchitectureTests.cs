using System.Text.RegularExpressions;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The shared decision cache holds decisions of the consent stage. Only the table access policy knows what such an entry may contain (a
/// decision whose grants carry row scopes is never cached) and what a hit still needs, so it is the only class that writes and reads one.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class DecisionCacheAccessArchitectureTests
{
    private const string Policy = "src/Autheris.Application/Policy/TableAccessPolicy.Consent.cs";

    private static readonly string[] CacheItself =
    [
        "src/Autheris.Application/Common/Interfaces/IConsentCacheService.cs",
        "src/Autheris.Application/Policy/Services/NullConsentCacheService.cs",
        "src/Autheris.Infrastructure/Cache/ConsentCacheService.cs"
    ];

    [GeneratedRegex(@"\b(Set|Get)CachedDecisions?Async\b")]
    private static partial Regex CacheCall();

    [Fact]
    public void Only_the_table_access_policy_writes_and_reads_cached_decisions()
    {
        var callers = RepositoryScan.EnumerateFiles("src", "*.cs").Concat(RepositoryScan.EnumerateFiles("modules", "*.cs"))
            .Where(static f => !f.Contains(".Tests/", StringComparison.Ordinal) && !f.Contains("/obj/", StringComparison.Ordinal))
            .Where(f => CacheCall().IsMatch(File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, f))))
            .Except(CacheItself)
            .ToList();

        callers.ShouldBe([Policy]);
    }

    [Theory]
    [InlineData("await cache.SetCachedDecisionAsync(user, table, decision, ttl);", true)]
    [InlineData("await cache.GetCachedDecisionsAsync(user, tables);", true)]
    [InlineData("await cache.GetLoadSnapshotAsync(table);", false)]
    public void Pattern_finds_the_calls(string code, bool expected) => CacheCall().IsMatch(code).ShouldBe(expected);
}
