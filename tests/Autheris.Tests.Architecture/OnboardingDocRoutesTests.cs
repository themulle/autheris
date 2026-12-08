using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Drift and safety checks for the onboarding reference page (docs/onboarding-first-governed-query.md) and the integration test that
/// runs the same HTTP calls. The page and the test must name the same routes, the test must never bypass consent or write grants
/// directly, and the page must not teach insecure connection settings or contain real credentials.
/// </summary>
public sealed class OnboardingDocRoutesTests
{
    private const string DocPath = "docs/onboarding-first-governed-query.md";
    private const string TestPath = "tests/Autheris.Tests.Integration/Onboarding/OnboardingFirstGovernedQueryTests.cs";

    [Fact]
    public void Onboarding_doc_and_test_share_the_same_routes()
    {
        var doc = RepositoryScan.ReadText(DocPath);
        var test = RepositoryScan.ReadText(TestPath);

        string[] routes =
        [
            "/api/v1/catalog/datasets/shop.main.orders/definition",
            "/api/v1/governance/domains",
            "/tables",
            "/api/v1/consents/requests",
            "/decision",
            "/api/v1/data/shop/main/orders"
        ];

        foreach (var route in routes)
        {
            doc.ShouldContain(route, customMessage: $"doc is missing route {route}");
            test.ShouldContain(route, customMessage: $"test is missing route {route}");
        }

        // The source must be enabled for governed SQL in both the doc and the test host.
        doc.ShouldContain("DataSources__Allowlist");
        test.ShouldContain("Gateway:DataSources:Allowlist");

        // The payloads of the doc are the payloads of the test.
        foreach (var payload in Regex.Matches(test, "\"\"\"(?<json>\\{.*?\\})\"\"\"").Select(m => m.Groups["json"].Value).Where(p => !p.Contains("{{", StringComparison.Ordinal)))
        {
            doc.ShouldContain(payload, customMessage: $"doc is missing the test payload {payload}");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Onboarding_test_never_bypasses_consent_or_seeds_grants()
    {
        var test = RepositoryScan.ReadText(TestPath);

        test.ShouldNotContain("danger_bypass_consent_checks");
        test.ShouldNotContain("Seed", Case.Sensitive);
        test.ShouldNotContain("Repository", Case.Insensitive);
        test.ShouldNotContain("Insecure:");
        test.ShouldNotContain("GetRequiredService");
        test.ShouldNotContain("ExecuteRaw");
        test.ShouldContain("[Trait(\"Category\", \"Security\")]");
        test.ShouldContain("HttpStatusCode.Forbidden");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Onboarding_doc_has_no_insecure_connection_settings()
    {
        var doc = RepositoryScan.ReadText(DocPath);

        foreach (var forbidden in new[] { "TrustServerCertificate=true", "SSL Mode=Disable", "Encrypt=false", "Bearer ey", "X-Test-" })
        {
            doc.ShouldNotContain(forbidden, Case.Insensitive, $"the onboarding doc must not contain '{forbidden}'");
        }

        Regex.IsMatch(doc, @"(?i)password=(?!<password>)").ShouldBeFalse("a password in the onboarding doc must be the placeholder <password>");
        doc.ShouldContain("SSL Mode=VerifyFull");
        doc.ShouldContain("Encrypt=Mandatory");
        doc.ShouldContain("$ADMIN_TOKEN");
        doc.ShouldContain("$CONSUMER_TOKEN");
        doc.ShouldContain("admin APIs");
        doc.ShouldContain("A catalog push alone grants nothing");
    }
}
