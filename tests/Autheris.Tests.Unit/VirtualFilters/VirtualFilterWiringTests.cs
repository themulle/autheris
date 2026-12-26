namespace Autheris.Tests.Unit.VirtualFilters;

using Autheris.Application.Policy.Pdp;
using Autheris.Tests.Common;
using System;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Options;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// Virtual filters, phase 3: every place that creates the access decision gets the real resolver from DI. A decision
/// point without it would silently skip all virtual filters (the plan's main risk).
/// </summary>
public sealed class VirtualFilterWiringTests
{
    private static ServiceProvider BuildProvider()
    {
        var services = new ServiceCollection();
        var options = new GatewayOptions
        {
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true } },
            GovernanceDb = new GovernanceDbOptions { Provider = "PostgreSql", ConnectionString = Autheris.Tests.Common.Governance.GovernanceTestConnectionStrings.NonConnectingPostgreSql }
        };
        IHostEnvironment env = new TestHostEnvironment("Development");
        var configuration = new ConfigurationBuilder().Build();
        services.AddSingleton(env);
        services.AddSingleton<IConfiguration>(configuration);
        services.AddSingleton(Options.Create(options));
        services.AddSingleton<IOptionsMonitor<GatewayOptions>>(new StaticOptionsMonitor<GatewayOptions>(options));
        services.AddLogging();
        services.AddHttpContextAccessor();
        services.AddDataSourceHierarchicalConfiguration(configuration);
        services.AddGatewayInfrastructure(options);
        return services.BuildServiceProvider();
    }

    private static object? ResolverField(object service)
    {
        // The governed SQL service hands the resolver to its rewriter (L-5: it keeps no copy of its own); read it where it is used.
        var rewriterField = service.GetType().GetField("_rewriter", BindingFlags.Instance | BindingFlags.NonPublic);
        if (rewriterField is not null)
        {
            service = rewriterField.GetValue(service)!;
        }

        // The enforcer of change events decides through the decision point only.
        var pdpField = service.GetType().GetField("_decisionPoint", BindingFlags.Instance | BindingFlags.NonPublic);
        if (service is Autheris.Application.Streaming.Interfaces.IStreamRlsPolicyEnforcer && pdpField is not null)
        {
            service = pdpField.GetValue(service)!;
        }

        return service.GetType().GetFields(BindingFlags.Instance | BindingFlags.NonPublic)
            .Single(f => f.FieldType == typeof(IMandatoryRowFilterResolver)).GetValue(service);
    }

    [Theory]
    [InlineData(typeof(IGatewayExecutionService))]
    [InlineData(typeof(IGovernedSqlExecutionService))]
    [InlineData(typeof(IProcedureExecutionService))]
    [InlineData(typeof(IAccessDecisionPoint))]
    [InlineData(typeof(Autheris.Application.Streaming.Interfaces.IStreamRlsPolicyEnforcer))]
    public async Task DecisionPoints_GetTheRealResolver(Type serviceType)
    {
        await using var provider = BuildProvider();
        await using var scope = provider.CreateAsyncScope();

        var service = scope.ServiceProvider.GetRequiredService(serviceType);

        ResolverField(service).ShouldBeOfType<MandatoryRowFilterResolver>();
    }

    [Fact]
    public async Task CrossDomainResolver_PolicyGetsTheRealResolver()
    {
        await using var provider = BuildProvider();
        await using var scope = provider.CreateAsyncScope();
        var resolver = scope.ServiceProvider.GetRequiredService<ICrossDomainAccessResolver>();

        var pdpOrPolicy = resolver.GetType().GetFields(BindingFlags.Instance | BindingFlags.NonPublic)
            .Single(f => typeof(Autheris.Application.Policy.Pdp.IAccessDecisionPoint).IsAssignableFrom(f.FieldType) || f.FieldType == typeof(TableAccessPolicy))
            .GetValue(resolver)!;

        ResolverField(pdpOrPolicy).ShouldBeOfType<MandatoryRowFilterResolver>();
    }
}
