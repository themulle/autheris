namespace Autheris.Tests.Unit.Configuration;

using System.ComponentModel.DataAnnotations;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Api.Extensions.DependencyInjection.StartupChecks;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Configuration.StartupValidatorGoldenSupport;

public sealed class DeploymentProfileTests
{
    [Theory]
    [InlineData(null, "Development", DeploymentProfile.Development)]
    [InlineData(null, "development", DeploymentProfile.Development)]
    [InlineData(null, "Production", DeploymentProfile.Production)]
    [InlineData(null, "Staging", DeploymentProfile.Production)]
    [InlineData(null, "Test", DeploymentProfile.Production)]
    [InlineData(null, "", DeploymentProfile.Production)]
    [InlineData(null, null, DeploymentProfile.Production)]
    [InlineData(DeploymentProfile.Production, "Development", DeploymentProfile.Production)]
    [InlineData(DeploymentProfile.Staging, "Development", DeploymentProfile.Staging)]
    [InlineData(DeploymentProfile.Test, "Production", DeploymentProfile.Test)]
    [InlineData(DeploymentProfile.Development, "Production", DeploymentProfile.Development)]
    public void Resolve_ExplicitProfileWins_AndDefaultsFailClosedOutsideDevelopment(
        DeploymentProfile? configured,
        string? hostEnvironmentName,
        DeploymentProfile expected)
    {
        DeploymentProfileResolver.Resolve(configured, hostEnvironmentName).ShouldBe(expected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ProductionGovernance_ExplicitProductionProfileOverridesDevelopmentEnvironment()
    {
        var options = new GatewayOptions
        {
            DeploymentProfile = DeploymentProfile.Production,
            Insecure = new InsecureGettingStartedOptions { danger_bypass_consent_checks = true },
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "kv://masking-hmac" },
            Audit = new AuditOptions { ChainAnchorPath = Path.Combine(Path.GetTempPath(), $"anchor-{Guid.NewGuid():N}") }
        };

        var ex = Should.Throw<ValidationException>(() =>
            GatewayStartupValidator.ValidateStartup(
                options,
                HostEnvironment("Development"),
                _ => null,
                logger: null,
                [new StartupCheck("ProductionGovernance", ProductionStartupChecks.ProductionGovernance)]));

        ex.Message.ShouldContain("danger_bypass_consent_checks");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ProductionGovernance_TestEnvironmentWithoutExplicitProfile_FailsClosedAsProduction()
    {
        var options = new GatewayOptions
        {
            Insecure = new InsecureGettingStartedOptions { danger_bypass_consent_checks = true },
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "kv://masking-hmac" },
            Audit = new AuditOptions { ChainAnchorPath = Path.Combine(Path.GetTempPath(), $"anchor-{Guid.NewGuid():N}") }
        };

        var ex = Should.Throw<ValidationException>(() =>
            GatewayStartupValidator.ValidateStartup(
                options,
                HostEnvironment("Test"),
                envName => envName == "ASPNETCORE_ENVIRONMENT" ? "Test" : null,
                logger: null,
                [new StartupCheck("ProductionGovernance", ProductionStartupChecks.ProductionGovernance)]));

        ex.Message.ShouldContain("danger_bypass_consent_checks");
    }
}
