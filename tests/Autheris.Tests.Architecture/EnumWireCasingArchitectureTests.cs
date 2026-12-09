using System.Text.RegularExpressions;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Enum wire casing is registered once (ApiJson). A <c>JsonStringEnumConverter</c> anywhere else in production code is either a
/// persisted/audit format (explicit allowlist) or a regression, and the ASP.NET Core HTTP JSON options are only touched in the API project.
/// </summary>
[Trait("Category", "Security")]
public sealed class EnumWireCasingArchitectureTests
{
    private static readonly IReadOnlyDictionary<string, string> Allowlist = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["src/Autheris.Api/Serialization/ApiJson.cs"] = "the single HTTP converter factory",
        ["src/Autheris.Application/Mcp/Services/McpResultJson.cs"] = "MCP results use the same UPPER_SNAKE wire spelling as HTTP (serialize only)",
        ["src/Autheris.Application/Audit/PermissionAuditDetails.cs"] = "audit hash-chain payload keeps PascalCase",
        ["src/Autheris.Domain/Model/TableModels.cs"] = "KeyColumnDirection is a closed ASC/DESC contract",
        ["src/Autheris.Application/Governance/Declarative/ManifestProposalService.cs"] = "persisted proposal diff and manifest keep PascalCase",
        ["src/Autheris.Infrastructure/Persistence/AccessPolicySettingsStore.cs"] = "persisted settings keep camelCase",
        ["src/Autheris.Infrastructure/Persistence/Products/DataProductStoreSql.cs"] = "persisted product definition keeps PascalCase"
    };

    private static readonly Regex Converter = new(@"\bJsonStringEnumConverter\b", RegexOptions.Compiled);

    [Fact]
    public void NoJsonStringEnumConverter_OutsideAllowlist()
    {
        RepositoryScan.ProductionFiles.Count.ShouldBeGreaterThan(0);

        var offenders = RepositoryScan.ProductionFiles
            .Where(f => !Allowlist.ContainsKey(RepositoryScan.Normalize(f.RelativePath)))
            .Where(f => RepositoryScan.CodeLines(f.Text).Any(l => Converter.IsMatch(l)))
            .Select(f => RepositoryScan.Normalize(f.RelativePath))
            .Order(StringComparer.Ordinal)
            .ToList();

        offenders.ShouldBeEmpty("Use ApiJson (HTTP) or add a reasoned allowlist entry (persisted format).");

        foreach (var allowed in Allowlist.Keys)
        {
            RepositoryScan.ProductionFiles.Any(f => RepositoryScan.Normalize(f.RelativePath) == allowed)
                .ShouldBeTrue($"Stale allowlist entry: {allowed}");
        }
    }

    [Fact]
    public void HttpJsonOptions_OnlyReferencedInApi()
    {
        RepositoryScan.ProductionFiles.Count.ShouldBeGreaterThan(0);

        var offenders = RepositoryScan.ProductionFiles
            .Where(f => !RepositoryScan.Normalize(f.RelativePath).StartsWith("src/Autheris.Api/", StringComparison.Ordinal))
            .Where(f => RepositoryScan.CodeLines(f.Text).Any(l =>
                l.Contains("Microsoft.AspNetCore.Http.Json", StringComparison.Ordinal)
                || l.Contains("ConfigureHttpJsonOptions", StringComparison.Ordinal)))
            .Select(f => RepositoryScan.Normalize(f.RelativePath))
            .Order(StringComparer.Ordinal)
            .ToList();

        offenders.ShouldBeEmpty();
    }
}
