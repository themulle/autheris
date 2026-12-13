namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

/// <summary>
/// Privileges are typed: a check names a <c>GatewayRole</c> (realm role allowlist applies) or a <c>FunctionalRight</c> (approved mapping).
/// A role or scope string literal checked directly (<c>IsInRole("X")</c>, <c>HasClaim(ClaimTypes.Role, "X")</c>, <c>HasScope("x")</c>)
/// bypasses both, so it is allowed only inside the security layer (a <c>Security/</c> directory), where the typed checks live.
/// </summary>
[Trait("Category", "Security")]
public sealed class LiteralPrivilegeCheckRatchetTests
{
    private static readonly Regex LiteralPrivilegeCheck = new(
        @"\bIsInRole\s*\(\s*""" +
        @"|\bHasClaim\s*\(\s*(ClaimTypes\.Role|""(role|roles|scope|scp)"")\s*,\s*""" +
        @"|\bHasScope\s*\(\s*""",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    [Fact]
    public void No_literal_role_or_scope_privilege_check_outside_the_security_layer()
    {
        var offenders = new List<string>();
        foreach (var file in ProductionAndModuleFiles())
        {
            if (file.RelativePath.Contains("/Security/", StringComparison.Ordinal))
            {
                continue;
            }

            var lines = file.Text.Split('\n');
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                var trimmed = line.TrimStart();
                if (trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.StartsWith("///", StringComparison.Ordinal))
                {
                    continue;
                }

                if (LiteralPrivilegeCheck.IsMatch(line))
                {
                    offenders.Add($"{file.RelativePath}:{i + 1}: {trimmed}");
                }
            }
        }

        offenders.ShouldBeEmpty(
            "Check a typed GatewayRole (GatewayRoleEvaluator) or FunctionalRight (FunctionalRightClaims) instead of a role or scope literal:"
            + Environment.NewLine + string.Join(Environment.NewLine, offenders));
    }

    [Fact]
    public void The_scanner_detects_literal_checks()
    {
        LiteralPrivilegeCheck.IsMatch("user.IsInRole(\"DbtAdmin\")").ShouldBeTrue();
        LiteralPrivilegeCheck.IsMatch("p.HasClaim(ClaimTypes.Role, \"X\")").ShouldBeTrue();
        LiteralPrivilegeCheck.IsMatch("p.HasClaim(\"scope\", \"governance:simulate\")").ShouldBeTrue();
        LiteralPrivilegeCheck.IsMatch("p.HasScope(\"governance:admin\")").ShouldBeTrue();
        LiteralPrivilegeCheck.IsMatch("user.IsInRole(roleName)").ShouldBeFalse();
        LiteralPrivilegeCheck.IsMatch("p.HasScope(WriteScope)").ShouldBeFalse();
    }

    private static IEnumerable<RepositoryScan.SourceFile> ProductionAndModuleFiles()
    {
        foreach (var file in RepositoryScan.ProductionFiles)
        {
            yield return file;
        }

        foreach (var relative in RepositoryScan.EnumerateFiles("modules", "*.cs"))
        {
            // Module test projects are not production code.
            if (relative.Contains(".Tests/", StringComparison.Ordinal))
            {
                continue;
            }

            yield return new RepositoryScan.SourceFile(relative, File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, relative)));
        }
    }
}
