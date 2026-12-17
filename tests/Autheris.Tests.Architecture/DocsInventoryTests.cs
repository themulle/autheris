using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.RegularExpressions;
using Autheris.Api.Configuration;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

public sealed class DocsInventoryTests
{
    private static readonly string[] RequiredReadmeHeadings =
    [
        "## Core capabilities",
        "## Transports",
        "## Modules",
        "## Quick start",
        "## Authentication",
        "## Project status",
        "## Benchmarks",
        "## Contributing",
        "## License"
    ];

    [Fact]
    public void Feature_doc_count_is_at_most_45()
    {
        var featuresDir = Path.Combine(RepositoryScan.RepoRoot, "docs", "features");
        Directory.Exists(featuresDir).ShouldBeTrue("docs/features directory must exist.");

        var featureDocs = Directory.GetFiles(featuresDir, "f-*.md")
            .Select(Path.GetFileName)
            .OrderBy(f => f, StringComparer.Ordinal)
            .ToList();

        featureDocs.Count.ShouldBeGreaterThan(0);
        featureDocs.Count.ShouldBeLessThanOrEqualTo(
            45,
            $"WP-SIMPL-34: docs/features/f-*.md count ({featureDocs.Count}) must be <= 45.");
    }

    [Fact]
    public void Readme_has_required_sections()
    {
        var readme = RepositoryScan.ReadText("README.md");
        var lineCount = RepositoryScan.CountLines(readme);

        lineCount.ShouldBeLessThanOrEqualTo(
            250,
            $"WP-SIMPL-34: README.md line count ({lineCount}) must be <= 250.");

        foreach (var heading in RequiredReadmeHeadings)
        {
            readme.ShouldContain(heading);
        }

        readme.ShouldNotContain("Feature Inventory", Case.Insensitive);

        var hasEmoji = HasEmojiCodePoint(readme);
        hasEmoji.ShouldBeFalse("README.md must not contain emoji characters.");
    }

    [Fact]
    public void Migration_guide_lists_every_removed_config_key()
    {
        var migrationGuide = RepositoryScan.ReadText("docs/operations/migration-simplification.md");

        var field = typeof(UnknownGatewayKeyGuard).GetField(
            "RemovedSimpl12Prefixes",
            BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static);

        field.ShouldNotBeNull("UnknownGatewayKeyGuard.RemovedSimpl12Prefixes field must exist.");

        var removedPrefixes = (string[]?)field.GetValue(null);
        removedPrefixes.ShouldNotBeNull();
        removedPrefixes.Length.ShouldBeGreaterThan(0);

        var missing = removedPrefixes
            .Where(key => !migrationGuide.Contains(key, StringComparison.OrdinalIgnoreCase))
            .ToList();

        missing.ShouldBeEmpty(
            $"docs/operations/migration-simplification.md is missing removed config key(s): {string.Join(", ", missing)}");
    }

    // The GraphQL schema and the OData/OpenAPI documents are generated per catalog and per caller by the running
    // gateway (/graphql?sdl, /odata/v4/$metadata, $openapi); the schema golden lives with its test under tests/.
    // A static copy in docs/ drifts from the system and is read as a contract by integrators.
    private static readonly string[] StaticContractExtensions = [".graphql", ".gql", ".yaml", ".yml", ".json", ".wsdl", ".xsd"];

    [Fact]
    public void Docs_contain_no_static_api_contract_files()
    {
        var docsDir = Path.Combine(RepositoryScan.RepoRoot, "docs");

        var contracts = Directory.EnumerateFiles(docsDir, "*", SearchOption.AllDirectories)
            .Select(f => RepositoryScan.Normalize(Path.GetRelativePath(RepositoryScan.RepoRoot, f)))
            .Where(f => StaticContractExtensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))
            .OrderBy(f => f, StringComparer.Ordinal)
            .ToList();

        contracts.ShouldBeEmpty(
            "docs/ must not carry static API contract files; the GraphQL SDL and the OData/OpenAPI documents are " +
            $"served by the running gateway: {string.Join(", ", contracts)}");
    }

    // Verbatim copies of historical governance schema scripts; their SQL text is frozen.
    private static readonly HashSet<string> RetiredPlanReferenceAllowlist = new(StringComparer.Ordinal)
    {
        "tests/Autheris.Tests.Integration/Persistence/LegacyGovernanceBase/LegacyPostgreSqlBaselineSchema.cs",
        "tests/Autheris.Tests.Integration/Persistence/LegacyGovernanceBase/LegacySqlServerBaselineSchema.cs",
    };

    [Fact]
    public void Code_does_not_reference_retired_plan_documents()
    {
        // docs/plans/ is retired; plans live in GitHub issues. The architecture tests name the path to forbid it.
        var retired = "docs/" + "plans/";
        var violations = new[] { "src", "modules", "tests", "tools", "benchmarks" }
            .Where(root => Directory.Exists(Path.Combine(RepositoryScan.RepoRoot, root)))
            .SelectMany(root => RepositoryScan.EnumerateFiles(root, "*.cs"))
            .Where(f => !f.StartsWith("tests/Autheris.Tests.Architecture/", StringComparison.Ordinal))
            .Where(f => !RetiredPlanReferenceAllowlist.Contains(f))
            .Where(f => RepositoryScan.ReadText(f).Contains(retired, StringComparison.Ordinal))
            .ToList();

        violations.ShouldBeEmpty(
            "Code comments must not cite retired plan documents; link the GitHub issue or state the intent instead:\n" +
            string.Join("\n", violations));
    }

    private static bool HasEmojiCodePoint(string text)
    {
        foreach (var rune in text.EnumerateRunes())
        {
            var v = rune.Value;
            if ((v >= 0x1F300 && v <= 0x1FAFF) || (v >= 0x2600 && v <= 0x27BF))
            {
                return true;
            }
        }

        return false;
    }
}
