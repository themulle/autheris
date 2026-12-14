using System.Collections.Generic;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The GatewayAdmin role has legacy aliases (ClusterAdmin, TenantAdmin, PlatformAdmin). A raw <c>IsInRole</c> check on one spelling
/// would miss the others, so production code evaluates the role through <c>GatewayAdminPolicy</c> or the role parser only.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class GatewayAdminRoleCheckArchitectureTests
{
    [GeneratedRegex(@"\.IsInRole\s*\(\s*""(GatewayAdmin|ClusterAdmin|TenantAdmin|PlatformAdmin)""\s*\)", RegexOptions.CultureInvariant)]
    private static partial Regex IsInRoleGatewayAdminRegex();

    [Fact]
    public void No_IsInRole_GatewayAdmin_in_src()
    {
        var offenders = new List<string>();
        foreach (var file in RepositoryScan.ProductionFiles)
        {
            foreach (var line in RepositoryScan.CodeLines(file.Text))
            {
                if (IsInRoleGatewayAdminRegex().IsMatch(line))
                {
                    offenders.Add(file.RelativePath);
                    break;
                }
            }
        }

        offenders.ShouldBeEmpty("Use GatewayAdminPolicy.IsGatewayAdmin instead of IsInRole on a GatewayAdmin spelling.");
    }
}
