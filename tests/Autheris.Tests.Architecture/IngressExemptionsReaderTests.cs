namespace Autheris.Tests.Architecture;

using System.Linq;
using Shouldly;
using Xunit;

/// <summary>The shared ingress-exemption reader: regex-bearing routes are listed and matched exactly, never by prefix.</summary>
[Trait("Category", "Security")]
public sealed class IngressExemptionsReaderTests
{
    private const string RegexRoute = "/.well-known/{doc:regex(^(oauth-authorization-server|openid-configuration)$)}";

    [Fact]
    public void Line_With_Regex_Alternation_Keeps_The_Whole_Key()
    {
        var entry = IngressExemptions.ParseLine("route " + RegexRoute + " | stub, anonymous").ShouldNotBeNull();

        entry.Kind.ShouldBe("route");
        entry.Key.ShouldBe(RegexRoute);
        entry.Reason.ShouldBe("stub, anonymous");
    }

    [Fact]
    public void Comments_And_Blank_Lines_Are_Skipped()
    {
        IngressExemptions.ParseLine("# comment").ShouldBeNull();
        IngressExemptions.ParseLine("   ").ShouldBeNull();
    }

    [Fact]
    public void Regex_Route_Is_Matched_Exactly_And_Not_By_Prefix()
    {
        IngressExemptions.Matches(RegexRoute, RegexRoute).ShouldBeTrue();
        IngressExemptions.Matches(RegexRoute, "/.well-known/{doc:regex(^(oauth-authorization-server|openid-configuration|evil)$)}").ShouldBeFalse();
        IngressExemptions.Matches("/.well-known/{doc:regex(^(oauth-authorization-server*", RegexRoute).ShouldBeFalse();
    }

    [Fact]
    public void Plain_Route_Prefix_Still_Matches()
    {
        IngressExemptions.Matches("/api/v1/dev/*", "/api/v1/dev/info").ShouldBeTrue();
        IngressExemptions.Matches("/api/v1/dev/*", "/api/v1/other").ShouldBeFalse();
    }

    [Fact]
    public void Baseline_Has_No_Prefix_Entry_For_A_Regex_Route()
    {
        var offenders = IngressExemptions.RouteKeys().Where(k => k.Contains(":regex(") && k.EndsWith('*')).ToList();

        offenders.ShouldBeEmpty();
        IngressExemptions.RouteKeys().ShouldContain(RegexRoute);
    }
}
