using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// No string literal in the production sources names a retired route prefix, so a decision keyed on a dead prefix cannot survive the move.
/// </summary>
public sealed partial class RetiredPrefixLiteralsTests
{
    /// <summary>Files that still name <c>/api/governance</c> until the sunsetting, EU AI Act and GDPR routes and the SQL routes move.</summary>
    private static readonly HashSet<string> TemporaryGovernanceFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "src/Autheris.Api/Endpoints/GovernanceEndpoints.Audit.cs",
        "src/Autheris.Api/Endpoints/GovernanceEndpoints.SimulationSunsetting.cs",
        "src/Autheris.Api/Endpoints/AdminOpenApiScope.cs",
        "src/Autheris.Api/Middleware/AgentOutputGuardMiddleware.cs",
        "src/Autheris.Api/Middleware/GatewayExceptionHandler.cs",
    };

    [GeneratedRegex("\"(?:[^\"\\\\\\r\\n]|\\\\.)*\"")]
    private static partial Regex StringLiteral();

    [GeneratedRegex("(?<![\\w.\\-])/?api/(governance|auth|admin|webhooks|dev)(?![\\w\\-])")]
    private static partial Regex RetiredPrefix();

    [Fact]
    [Trait("Category", "Security")]
    public void NoRetiredPrefixLiteralInSrc()
    {
        // SEC-1624-05
        var files = RepositoryScan.EnumerateFiles("src", "*.cs")
            .Where(f => !f.Contains("/obj/", StringComparison.Ordinal) && !f.Contains("/bin/", StringComparison.Ordinal))
            .ToList();
        files.Count.ShouldBeGreaterThan(500);

        var offenders = new List<string>();
        foreach (var file in files)
        {
            var lineNumber = 0;
            foreach (var line in RepositoryScan.ReadText(file).Split('\n'))
            {
                lineNumber++;
                var trimmed = line.TrimStart();
                if (trimmed.StartsWith("//", StringComparison.Ordinal))
                {
                    continue;
                }

                foreach (Match literal in StringLiteral().Matches(line))
                {
                    var hit = RetiredPrefix().Match(literal.Value);
                    if (!hit.Success)
                    {
                        continue;
                    }

                    if (hit.Groups[1].Value == "governance" && TemporaryGovernanceFiles.Contains(file))
                    {
                        continue;
                    }

                    offenders.Add($"{file}:{lineNumber}: {literal.Value}");
                }
            }
        }

        offenders.ShouldBeEmpty("String literals naming a retired route prefix:\n" + string.Join("\n", offenders));
    }
}
