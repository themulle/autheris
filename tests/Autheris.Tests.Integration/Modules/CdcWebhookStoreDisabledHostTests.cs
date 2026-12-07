namespace Autheris.Tests.Integration.Modules;

using System.Collections.Generic;
using Autheris.Application.Events.Interfaces;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// Passing the host configuration to the infrastructure registration must not change how <c>Gateway:Events:CdcWebhooks:Enabled</c> is honoured.
/// </summary>
public sealed class CdcWebhookStoreDisabledHostTests : IClassFixture<CdcWebhookStoreDisabledHostTests.DisabledHost>, IClassFixture<CdcWebhookStoreDisabledHostTests.DefaultHost>
{
    private readonly DisabledHost _disabled;
    private readonly DefaultHost _default;

    public CdcWebhookStoreDisabledHostTests(DisabledHost disabled, DefaultHost defaultHost)
    {
        _disabled = disabled;
        _default = defaultHost;
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RealHost_CdcWebhooksDisabled_DoesNotRegisterSubscriptionStore()
    {
        using var client = _disabled.CreateClient();

        _disabled.Services.GetService<ICloudEventSubscriptionStore>().ShouldBeNull();
        _disabled.Services.GetService<ICloudEventTransformer>().ShouldBeNull();
    }

    [Fact]
    public void RealHost_CdcWebhooksDefault_RegistersSubscriptionStore()
    {
        using var client = _default.CreateClient();

        _default.Services.GetService<ICloudEventSubscriptionStore>().ShouldNotBeNull();
    }

    private static Dictionary<string, string?> Settings(string name)
    {
        var settings = new Dictionary<string, string?>
        {
            ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
            ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
            ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create(name),
        };
        EventsWorkspaceTestSettings.Apply((k, v) => settings[k] = v);
        return settings;
    }

    public sealed class DisabledHost : IntegrationHost<DisabledHost>
    {
        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            var settings = Settings("CdcWebhookStoreDisabledOff");
            settings["Gateway:Events:CdcWebhooks:Enabled"] = "false";
            config.AddInMemoryCollection(settings);
        }
    }

    public sealed class DefaultHost : IntegrationHost<DefaultHost>
    {
        protected override void ConfigureHostConfiguration(IConfigurationBuilder config) =>
            config.AddInMemoryCollection(Settings("CdcWebhookStoreDisabledDefault"));
    }
}
