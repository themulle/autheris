namespace Autheris.Tests.Architecture;

using System;
using System.Linq;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

/// <summary>
/// Ensures governed read channels authorize reads through <c>GovernedReadAuthorizer</c>
/// rather than constructing raw <c>AccessRequest(..., AccessOperation.Read, ...)</c> directly.
/// </summary>
public sealed partial class GovernedReadAuthorizerArchitectureTests
{
    private static readonly string[] MigratedChannels =
    [
        "src/Autheris.Application/Sql/Services/GovernedSqlRewriter.cs",
        "src/Autheris.Application/Sql/Services/FederatedDuckDbExecutionService.cs",
        "src/Autheris.Application/Services/GatewayExecutionService.cs",
        "src/Autheris.Application/Federation/Services/SubgraphResultAuthorizer.cs"
    ];

    [GeneratedRegex(@"new\s+[\w.]*AccessRequest\s*\(", RegexOptions.CultureInvariant)]
    private static partial Regex NewAccessRequest();

    [Fact]
    public void Migrated_read_channels_authorize_reads_through_GovernedReadAuthorizer()
    {
        foreach (var path in MigratedChannels)
        {
            var file = RepositoryScan.ProductionFiles.FirstOrDefault(f => string.Equals(f.RelativePath, path, StringComparison.Ordinal));
            file.ShouldNotBeNull($"Expected migrated channel file '{path}' to exist.");

            var code = string.Join('\n', RepositoryScan.CodeLines(file.Text));
            code.ShouldContain("GovernedReadAuthorizer", Case.Sensitive, $"{path} must use GovernedReadAuthorizer.");
            NewAccessRequest().IsMatch(code).ShouldBeFalse($"{path} must not construct raw AccessRequest directly.");
        }
    }
}
