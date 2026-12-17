namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;
using Xunit.Abstractions;

/// <summary>
/// Control-plane authorization is decided by named policies (<c>GatewayPolicies</c>, <c>ControlPlanePrivileges</c>) and typed identity
/// facts (<c>IdentityFactsReader</c>), all inside the security layer. Outside it:
/// <list type="bullet">
/// <item>inline role reads (<c>IsInRole</c>, <c>HasRole</c>, <c>HasAnyRole</c>, <c>GetUserRoles</c>, <c>IsGatewayAdmin</c>, ...) may only fall
/// (per-file counts in <c>Baselines/inline-role-check-counts.txt</c>);</item>
/// <item>a role name compared as a string literal is banned;</item>
/// <item>raw identity claim names (<c>tid</c>, <c>iss</c>, <c>scp</c>, <c>scope</c>, <c>azp</c>) in claim-reading code may only fall
/// (<c>Baselines/raw-identity-claim-counts.txt</c>); the identity pipeline (<c>Security/</c> and <c>Identity/</c> directories) is exempt.</item>
/// </list>
/// Only new or grown usage fails; a lower count yields a hint to lower the baseline.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class ControlPlaneAuthorizationRatchetTests(ITestOutputHelper output)
{
    private const string InlineRoleBaseline = "inline-role-check-counts.txt";
    private const string RawClaimBaseline = "raw-identity-claim-counts.txt";

    [GeneratedRegex(
        @"\b(IsInRole|HasRole|HasAnyRole|HasExactRole|HasAnyExactRole|GetUserRoles|GetEffectiveRoles|IsGatewayAdmin|HasGovernanceAdminRole|HasGlobalRole|HasGatewayRole|HasRequestRole|IsCanonical\w*Admin)\s*\(|\.IsGatewayAdmin\b(?!\s*\()",
        RegexOptions.CultureInvariant)]
    private static partial Regex InlineRoleCheck();

    [GeneratedRegex(
        @"(==|!=)\s*""(GatewayAdmin|TenantAdmin|PlatformAdmin|ClusterAdmin|GovernanceAdmin|SecurityAuditor|SchemaPublisher|Consumer|FilterAdmin|FilterSync|CallerAttributeApprover|CallerAttributeInspector|CatalogArtifactUploader|DataProductAdmin|DataProductSync|DeputySync|ConsentReviewer|MetricsScraper|CdcIngestionService|DbtAdmin)""|""(GatewayAdmin|TenantAdmin|PlatformAdmin|ClusterAdmin|GovernanceAdmin|SecurityAuditor|SchemaPublisher|Consumer|FilterAdmin|FilterSync|CallerAttributeApprover|CallerAttributeInspector|CatalogArtifactUploader|DataProductAdmin|DataProductSync|DeputySync|ConsentReviewer|MetricsScraper|CdcIngestionService|DbtAdmin)""\s*(,\s*String\w*\.|==|!=)",
        RegexOptions.CultureInvariant)]
    private static partial Regex LiteralRoleComparison();

    [GeneratedRegex(@"""(tid|iss|scp|scope|azp|http://schemas\.microsoft\.com/identity/claims/(tenantid|scope))""", RegexOptions.CultureInvariant)]
    private static partial Regex RawIdentityClaimName();

    [GeneratedRegex(@"Claim|\.Type\b|FindFirst|FindAll", RegexOptions.CultureInvariant)]
    private static partial Regex ClaimReadingContext();

    [Fact]
    public void Inline_role_checks_outside_the_security_layer_do_not_grow()
    {
        var measured = Measure(ScannedFiles(exemptIdentity: false), CountInlineRoleChecks);
        var (problems, hints) = Evaluate(measured, RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(InlineRoleBaseline)));
        WriteHints(hints);
        problems.ShouldBeEmpty(
            "Express the decision as a named policy (GatewayPolicies) or a named privilege (ControlPlanePrivileges) instead of an inline role check:"
            + Environment.NewLine + string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void No_string_literal_role_comparison_outside_the_security_layer()
    {
        var offenders = new List<string>();
        foreach (var (path, text) in ScannedFiles(exemptIdentity: false))
        {
            offenders.AddRange(RepositoryScan.CodeLines(text).Where(l => LiteralRoleComparison().IsMatch(l)).Select(l => $"{path}: {l}"));
        }

        offenders.ShouldBeEmpty(
            "Compare typed GatewayRole values (ControlPlanePrivileges, GatewayRoleEvaluator) instead of role name literals:"
            + Environment.NewLine + string.Join(Environment.NewLine, offenders));
    }

    [Fact]
    public void Raw_identity_claim_reads_outside_the_identity_pipeline_do_not_grow()
    {
        var measured = Measure(ScannedFiles(exemptIdentity: true), CountRawClaimReads);
        var (problems, hints) = Evaluate(measured, RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(RawClaimBaseline)));
        WriteHints(hints);
        problems.ShouldBeEmpty(
            "Read typed IdentityFacts (IdentityFactsReader) or TokenAccessScope instead of raw token claims:"
            + Environment.NewLine + string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void The_scanners_detect_planted_usage()
    {
        CountInlineRoleChecks("if (user.IsInRole(role) || ctx.HasRole(GatewayRole.X)) {}\n// user.IsInRole(x)\nvar a = ctx.IsGatewayAdmin;").ShouldBe(3);
        CountInlineRoleChecks("var a = ControlPlanePrivileges.MayReadVirtualFilters(ctx);").ShouldBe(0);
        LiteralRoleComparison().IsMatch("roles.Contains(\"GovernanceAdmin\", StringComparer.OrdinalIgnoreCase)").ShouldBeTrue();
        LiteralRoleComparison().IsMatch("string.Equals(r, \"GovernanceAdmin\", StringComparison.OrdinalIgnoreCase)").ShouldBeTrue();
        LiteralRoleComparison().IsMatch("r == \"DbtAdmin\"").ShouldBeTrue();
        LiteralRoleComparison().IsMatch("if (role == \"DbtAdmin\")").ShouldBeTrue();
        LiteralRoleComparison().IsMatch("[\"GovernanceAdmin\"] = GatewayRole.GovernanceAdmin,").ShouldBeFalse();
        CountRawClaimReads("var t = principal.FindFirst(\"tid\")?.Value;\nvar j = new { scope = \"scope\" };").ShouldBe(1);

        var measured = new Dictionary<string, int> { ["src/X.cs"] = 2 };
        Evaluate(measured, new Dictionary<string, int>()).Problems.ShouldContain(p => p.StartsWith("NEW", StringComparison.Ordinal));
        Evaluate(measured, new Dictionary<string, int> { ["src/X.cs"] = 1 }).Problems.ShouldContain(p => p.StartsWith("GROWN", StringComparison.Ordinal));
        Evaluate(measured, new Dictionary<string, int> { ["src/X.cs"] = 3 }).Problems.ShouldBeEmpty();
    }

    private static int CountInlineRoleChecks(string text) =>
        RepositoryScan.CodeLines(text).Sum(l => InlineRoleCheck().Count(l));

    private static int CountRawClaimReads(string text) =>
        RepositoryScan.CodeLines(text).Where(l => ClaimReadingContext().IsMatch(l)).Sum(l => RawIdentityClaimName().Count(l));

    private static IEnumerable<(string Path, string Text)> ScannedFiles(bool exemptIdentity)
    {
        var files = RepositoryScan.ProductionFiles.Select(f => (f.RelativePath, f.Text))
            .Concat(RepositoryScan.EnumerateFiles("modules", "*.cs")
                .Where(p => !p.Contains(".Tests/", StringComparison.Ordinal))
                .Select(p => (p, File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, p)))));

        return files.Where(f =>
            !f.Item1.Contains("/Security/", StringComparison.Ordinal) &&
            !(exemptIdentity && f.Item1.Contains("/Identity/", StringComparison.Ordinal)));
    }

    private static Dictionary<string, int> Measure(IEnumerable<(string Path, string Text)> files, Func<string, int> count)
    {
        var result = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var (path, text) in files)
        {
            var n = count(text);
            if (n > 0)
            {
                result[path] = n;
            }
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
                problems.Add($"NEW {path}: {count}");
            }
            else if (count > ceiling)
            {
                problems.Add($"GROWN {path}: {count} > {ceiling}");
            }
            else if (count < ceiling)
            {
                hints.Add($"{path}: {count} < {ceiling}; lower the baseline");
            }
        }

        foreach (var path in baseline.Keys.Where(k => !measured.ContainsKey(k)).OrderBy(k => k, StringComparer.Ordinal))
        {
            hints.Add($"{path}: no longer matches; remove the entry");
        }

        return (problems, hints);
    }

    private void WriteHints(IEnumerable<string> hints)
    {
        foreach (var hint in hints)
        {
            output.WriteLine("HINT (not a failure): " + hint);
        }
    }
}
