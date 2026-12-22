namespace Autheris.Tests.Unit.VirtualFilters;

using System;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>
/// The linear-time regex segments of object patterns must not turn CPU load into a nondeterministic deny: the bound is
/// generous, and when it still fires the resolver fails closed instead of guessing.
/// </summary>
[Trait("Category", "Security")]
public sealed class VirtualFilterPatternTimeoutTests
{
    private const string ExpectedPredicate = "(P_filter_a(client_id)) AND (P_filter_b(client_id,ts))";

    private static readonly Func<Regex, string, bool> ThrowingMatcher = static (_, _) => throw new RegexMatchTimeoutException();

    [Fact]
    public void ObjectPatternMatchTimeout_IsFiniteOneSecond()
    {
        ObjectPattern.MatchTimeout.ShouldBe(TimeSpan.FromSeconds(1));
        ObjectPattern.MatchTimeout.ShouldNotBe(Regex.InfiniteMatchTimeout);
        TargetPatternMatcher.MatchTimeout.ShouldBe(TimeSpan.FromSeconds(1));
        TargetPatternMatcher.MatchTimeout.ShouldNotBe(Regex.InfiniteMatchTimeout);
    }

    [Fact]
    public void ObjectPattern_MatchTimeout_PropagatesToCaller()
    {
        var pattern = ObjectPattern.Parse("lwetem_prod.*.*", ThrowingMatcher);

        Should.Throw<RegexMatchTimeoutException>(() => pattern.MatchesObject(new TableIdentifier("lwetem_prod", "fms", "air1")));
    }

    [Fact]
    public async Task Resolver_ProfileScopeTimesOut_DeniesFailClosed()
    {
        var resolver = TimeoutResolver(Profile("lwetem_prod.*.*"));

        var outcome = await resolver.ResolveAsync(Query());

        AssertDeniedFailClosed(outcome);
    }

    [Fact]
    public async Task Resolver_BindingTargetPatternTimesOut_DeniesFailClosed()
    {
        // The profile scope has no wildcard (literal segments never run the matcher); only the binding target does.
        var bindings = new[]
        {
            new FilterBinding { FilterName = "filter_a", TargetPattern = "lwetem_prod.*.*.client_id" },
            new FilterBinding { FilterName = "filter_b", TargetPattern = "lwetem_prod.*.*.client_id" }
        };
        var resolver = TimeoutResolver(MandatoryRowFilterResolverTests.Profile(UncoveredPolicy.Deny, bindings) with { Scope = "lwetem_prod.fms.air1" });

        var outcome = await resolver.ResolveAsync(Query());

        AssertDeniedFailClosed(outcome);
    }

    [Fact]
    public async Task Resolver_ProfileScopeNoTimeout_StillAppliesPredicates()
    {
        var resolver = MandatoryRowFilterResolverTests.Resolver(Snapshot(Profile("lwetem_prod.*.*")));

        var outcome = await resolver.ResolveAsync(Query());

        outcome.IsDenied.ShouldBeFalse(outcome.DenyReason);
        outcome.PredicateSql.ShouldBe(ExpectedPredicate);
    }

    private static MandatoryRowFilterResolver TimeoutResolver(VirtualFilterAccessProfile profile)
    {
        var resolver = MandatoryRowFilterResolverTests.Resolver(Snapshot(profile));
        resolver.PatternParser = text => ObjectPattern.Parse(text, ThrowingMatcher);
        return resolver;
    }

    private static VirtualFilterAccessProfile Profile(string scope) =>
        MandatoryRowFilterResolverTests.Profile(
            UncoveredPolicy.Deny,
            new FilterBinding { FilterName = "filter_b" },
            new FilterBinding { FilterName = "filter_a" }) with { Scope = scope };

    private static VirtualFilterSnapshot Snapshot(VirtualFilterAccessProfile profile) =>
        MandatoryRowFilterResolverTests.Snapshot(
            [MandatoryRowFilterResolverTests.Filter("filter_a", "client_id"), MandatoryRowFilterResolverTests.Filter("filter_b", "client_id", "ts")],
            profile);

    private static MandatoryFilterQuery Query() =>
        MandatoryRowFilterResolverTests.Query(MandatoryRowFilterResolverTests.Table("fms", "air1", "client_id", "ts"));

    private static void AssertDeniedFailClosed(MandatoryFilterOutcome outcome)
    {
        outcome.IsDenied.ShouldBeTrue();
        var reason = outcome.DenyReason.ShouldNotBeNull();
        reason.ShouldStartWith(VirtualFilterErrorCodes.PatternEvaluationFailed);

        // The timeout path itself, not the (equally coded) missing-column deny.
        reason.ShouldContain("could not be evaluated");
        reason.ShouldContain(new RegexMatchTimeoutException().Message);
        outcome.PredicateSql.ShouldBeNull();
    }
}
