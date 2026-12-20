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
    [InlineData(DeploymentProfile.Staging, "Production", DeploymentProfile.Staging)]
    [InlineData(DeploymentProfile.Development, "Development", DeploymentProfile.Development)]
    [InlineData(DeploymentProfile.Test, "Test", DeploymentProfile.Test)]
    [InlineData(DeploymentProfile.Test, "Development", DeploymentProfile.Test)]
    [InlineData(DeploymentProfile.Test, "Production", DeploymentProfile.Production)]
    [InlineData(DeploymentProfile.Test, "Staging", DeploymentProfile.Production)]
    [InlineData(DeploymentProfile.Test, null, DeploymentProfile.Production)]
    [InlineData(DeploymentProfile.Development, "Production", DeploymentProfile.Production)]
    [InlineData(DeploymentProfile.Development, "Test", DeploymentProfile.Production)]
    [InlineData(DeploymentProfile.Development, null, DeploymentProfile.Production)]
    [InlineData((DeploymentProfile)42, "Development", DeploymentProfile.Production)]
    public void Resolve_ExplicitProfileOnlyTightensTheHostEnvironment_AndDefaultsFailClosedOutsideDevelopment(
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

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(DeploymentProfile.Development, "Production")]
    [InlineData(DeploymentProfile.Development, "Staging")]
    [InlineData(DeploymentProfile.Development, "Test")]
    [InlineData(DeploymentProfile.Test, "Production")]
    [InlineData(DeploymentProfile.Test, "Staging")]
    public void ValidateStartup_ProfileMoreRelaxedThanHostEnvironment_FailsStartup(DeploymentProfile configured, string hostEnvironmentName)
    {
        var options = new GatewayOptions
        {
            DeploymentProfile = configured,
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "kv://masking-hmac" },
            Audit = new AuditOptions { ChainAnchorPath = Path.Combine(Path.GetTempPath(), $"anchor-{Guid.NewGuid():N}") }
        };

        var ex = Should.Throw<ValidationException>(() =>
            GatewayStartupValidator.ValidateStartup(
                options,
                HostEnvironment(hostEnvironmentName),
                _ => null,
                logger: null,
                [new StartupCheck("ProductionGovernance", ProductionStartupChecks.ProductionGovernance)]));

        ex.Message.ShouldContain("Gateway:DeploymentProfile");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void StartupCheckContext_DevelopmentProfileOnProductionHost_IsNotTreatedAsDevelopment()
    {
        var options = new GatewayOptions { DeploymentProfile = DeploymentProfile.Development };

        var context = new StartupCheckContext(options, HostEnvironment("Production"), _ => null, logger: null);

        context.IsDevelopment.ShouldBeFalse();
        context.Profile.ShouldBe(DeploymentProfile.Production);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(DeploymentProfile.Development)]
    [InlineData(DeploymentProfile.Test)]
    public void ProductionTransportAndOrigins_RelaxedProfileOnProductionHost_StillEnforcesProductionRules(DeploymentProfile configured)
    {
        var options = new GatewayOptions { DeploymentProfile = configured, Insecure = new InsecureGettingStartedOptions { warn_allow_all_cors_origins = true } };
        var context = new StartupCheckContext(options, HostEnvironment("Production"), _ => null, logger: null);

        Should.Throw<ValidationException>(() => ProductionStartupChecks.ProductionTransportAndOrigins(context));
    }

    [Theory]
    [InlineData(DeploymentProfile.Development, "Development")]
    [InlineData(DeploymentProfile.Test, "Test")]
    [InlineData(DeploymentProfile.Test, "Development")]
    [InlineData(DeploymentProfile.Production, "Development")]
    [InlineData(DeploymentProfile.Staging, "Production")]
    public void ValidateStartup_ProfileThatTightensOrMatchesHostEnvironment_IsAccepted(DeploymentProfile configured, string hostEnvironmentName)
    {
        var options = new GatewayOptions
        {
            DeploymentProfile = configured,
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "kv://masking-hmac" },
            Audit = new AuditOptions { ChainAnchorPath = Path.Combine(Path.GetTempPath(), $"anchor-{Guid.NewGuid():N}") }
        };

        Should.NotThrow(() =>
            GatewayStartupValidator.ValidateStartup(
                options,
                HostEnvironment(hostEnvironmentName),
                _ => null,
                logger: null,
                [new StartupCheck("ProductionGovernance", ProductionStartupChecks.ProductionGovernance)]));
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
