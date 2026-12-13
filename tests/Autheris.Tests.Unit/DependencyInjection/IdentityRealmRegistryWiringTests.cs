namespace Autheris.Tests.Unit.DependencyInjection;

using Autheris.Tests.Common;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Identity;
using Autheris.Domain.Identity;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// DT-A-10 / DT-A-11: the composition root fills the realm registry from <c>Authentication:Realms</c>. Without that call no realm is
/// registered and every realm-bound principal is refused (fail closed, but unusable).
/// </summary>
[Trait("Category", "Security")]
public sealed class IdentityRealmRegistryWiringTests
{
    private static ServiceProvider Build(IdentityRealmsOptions realms)
    {
        var services = new ServiceCollection();
        IHostEnvironment env = new TestHostEnvironment(Environments.Development);
        services.AddSingleton(env);
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddLogging();
        var options = new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Provider = "PostgreSql", ConnectionString = Autheris.Tests.Common.Governance.GovernanceTestConnectionStrings.NonConnectingPostgreSql }        };
        services.AddSingleton(Options.Create(options));
        services.AddSingleton<IOptionsMonitor<GatewayOptions>>(new Autheris.Tests.Common.StaticOptionsMonitor<GatewayOptions>(options));
        services.AddSingleton(Options.Create(realms));
        services.AddAutherisStorage(options, env);
        services.AddAutherisGovernance(options);
        services.AddAutherisSecurity(options, env);
        services.AddAutherisSqlEngine(options);
        services.AddAutherisExecution(options, env);
        services.AddAutherisCatalog();
        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
    }

    private static IdentityRealmsOptions Realms()
    {
        var realms = new IdentityRealmsOptions();
        realms.Realms["fixed"] = new IdentityRealmConfigOptions { Kind = IdentityRealmKind.Basic};
        realms.Realms["unbound"] = new IdentityRealmConfigOptions { Kind = IdentityRealmKind.Basic };
        realms.Realms["scim-realm"] = new IdentityRealmConfigOptions
        {
            Kind = IdentityRealmKind.Basic,
            Provisioning = RealmProvisioningMode.Scim        };
        return realms;
    }

    [Fact]
    public void Configured_Realms_Are_Registered_By_The_Composition_Root()
    {
        using var provider = Build(Realms());

        var registry = provider.GetRequiredService<IIdentityRealmRegistry>();

        registry.GetRealm("fixed").ShouldNotBeNull();
        registry.GetRealm("unbound").ShouldNotBeNull();
        registry.GetAllRealms().Count.ShouldBe(3);
    }

    [Fact]
    public void Unregistered_Realm_Is_Not_Resolved_Fail_Closed()
    {
        using var provider = Build(Realms());

        provider.GetRequiredService<IIdentityRealmRegistry>().GetRealm("nope").ShouldBeNull();
    }
}
