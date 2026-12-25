using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The contract read gate has no effect on a read until the owner agrees to enforcement: no production code may call it. Its definition, its
/// registration and the module guard list are the only places that name it. When the owner agrees, the decision point gets its single call and
/// this test is replaced by the transport parity tests of the gate.
/// </summary>
[Trait("Category", "Security")]
public sealed class ContractReadGateHasNoCallerTests
{
    private static readonly string[] Allowed =
    [
        "src/Autheris.Application/Governance/Contracts/ContractReadGate.cs",
        "src/Autheris.Api/Extensions/DependencyInjection/GatewayGovernanceServiceExtensions.Catalog.cs",
        "src/Autheris.Api/Hosting/ModuleSecurityGuards.cs",
    ];

    [Fact]
    public void No_production_code_outside_the_definition_registration_and_guard_names_the_gate()
    {
        var offenders = RepositoryScan.ProductionFiles
            .Where(f => f.Text.Contains("IContractReadGate", StringComparison.Ordinal) && !Allowed.Contains(f.RelativePath.Replace('\\', '/')))
            .Select(f => f.RelativePath)
            .ToList();

        offenders.ShouldBeEmpty("The contract read gate is not wired into any read: " + string.Join(", ", offenders));
    }
}
