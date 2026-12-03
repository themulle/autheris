using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Guardrail preventing regression to case-insensitive (<c>OrdinalIgnoreCase</c> / <c>ToUpperInvariant</c> /
/// <c>ToLowerInvariant</c>) comparisons for owner SIDs, quota subjects, grantees, and tenant identifiers in job,
/// usage, webhook, and OpenMetadata paths where non-canonical IDs must preserve <see cref="Autheris.Domain.Common.Sid"/>
/// and <see cref="Autheris.Domain.Common.TenantId"/> case-sensitive semantics.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class SidAndTenantComparisonArchitectureTests
{
    private static readonly string[] GuardedFiles =
    [
        "src/Autheris.Application/Runtime/Jobs/Services/AsyncQueryJobManager.cs",
        "src/Autheris.Application/Usage/UsageQuotaService.cs",
        "modules/Autheris.Modules.OpenMetadata/OpenMetadataSyncService.cs",
        "modules/Autheris.Modules.Events/Application/Webhooks/WebhookSubscriptionResolver.cs",
        "src/Autheris.Domain/Options/WebhooksOptions.cs"
    ];

    [GeneratedRegex(@"\b(?:StringComparison\.(?:OrdinalIgnoreCase|InvariantCultureIgnoreCase|CurrentCultureIgnoreCase)|StringComparer\.(?:OrdinalIgnoreCase|InvariantCultureIgnoreCase|CurrentCultureIgnoreCase)|ToUpperInvariant|ToLowerInvariant)\b", RegexOptions.CultureInvariant)]
    private static partial Regex CaseInsensitiveOpRegex();

    [GeneratedRegex(@"\b(?:SubmittedByUserId|OwnerSid|RequesterSid|userSid|OwnerTenantId|eventTenantId|tenant\.Value|quota\.Tenant|quota\.Subject|BillingGroup|targetBillingGroup|GranteeSid|sid\.Value|TenantId)\b", RegexOptions.CultureInvariant)]
    private static partial Regex SubjectOrTenantIdentifierRegex();

    [Fact]
    public void Guarded_owner_subject_and_tenant_paths_never_use_OrdinalIgnoreCase()
    {
        var violations = new List<string>();

        foreach (var relativePath in GuardedFiles)
        {
            var text = RepositoryScan.ReadText(relativePath);
            violations.AddRange(FindViolations(relativePath, text));
        }

        violations.ShouldBeEmpty(
            "Owner SID, quota subject/billing-group, grantee SID, and tenant comparisons must use Sid.Equals or ordinal equality rather than case-insensitive string operations:\n" +
            string.Join(Environment.NewLine, violations));
    }

    [Fact]
    public void WebhookSubscriptionResolver_contains_no_case_insensitive_string_comparisons()
    {
        var text = RepositoryScan.ReadText("modules/Autheris.Modules.Events/Application/Webhooks/WebhookSubscriptionResolver.cs");
        var codeLines = RepositoryScan.CodeLines(text).ToList();
        var matches = codeLines.Where(line => CaseInsensitiveOpRegex().IsMatch(line)).ToList();

        matches.ShouldBeEmpty(
            "WebhookSubscriptionResolver must compare configured/outbox tenant identifiers ordinally.");
    }

    [Fact]
    public void Guardrail_detects_planted_case_insensitive_owner_and_tenant_comparisons()
    {
        const string sampleOwnerCheck = """
            if (!string.Equals(job.SubmittedByUserId,
                userSid,
                StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
            """;

        const string sampleGranteeCheck = """
            var grantee = (consent.GranteeSid?.Value ?? string.Empty).ToUpperInvariant();
            """;

        const string safeCode = """
            if (!string.Equals(job.TenantId, tenantId.Value, StringComparison.Ordinal) ||
                !new Sid(job.SubmittedByUserId).Equals(new Sid(userSid)))
            {
                return null;
            }
            """;

        FindViolations("sample/Owner.cs", sampleOwnerCheck).ShouldNotBeEmpty();
        FindViolations("sample/Grantee.cs", sampleGranteeCheck).ShouldNotBeEmpty();
        FindViolations("sample/Safe.cs", safeCode).ShouldBeEmpty();
    }

    private static List<string> FindViolations(string relativePath, string source)
    {
        var lines = source.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var violations = new List<string>();

        for (int i = 0; i < lines.Length; i++)
        {
            var trimmed = lines[i].TrimStart();
            if (trimmed.StartsWith("//", StringComparison.Ordinal) ||
                trimmed.StartsWith("/*", StringComparison.Ordinal) ||
                trimmed.StartsWith('*'))
            {
                continue;
            }

            if (!CaseInsensitiveOpRegex().IsMatch(lines[i]))
            {
                continue;
            }

            // Inspect a small multi-line window around the case-insensitive operation so wrapped string.Equals calls are caught.
            int start = Math.Max(0, i - 2);
            int end = Math.Min(lines.Length - 1, i + 1);
            var window = string.Join(' ', lines[start..(end + 1)]);
            if (SubjectOrTenantIdentifierRegex().IsMatch(window))
            {
                violations.Add($"{relativePath}:{i + 1}: {trimmed}");
            }
        }

        return violations;
    }
}
