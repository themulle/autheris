namespace Autheris.Tests.Unit.DependencyInjection;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class CompositionRootModularizationTests
{
    private static (ServiceCollection Services, GatewayOptions Options, IHostEnvironment Env) CreateTestSetup()
    {
        var services = new ServiceCollection();
        IHostEnvironment env = new TestHostEnvironment(Environments.Development);
        services.AddSingleton(env);
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddLogging();

        var options = new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions
            {
                Provider = "PostgreSql",
                ConnectionString = Autheris.Tests.Common.Governance.GovernanceTestConnectionStrings.NonConnectingPostgreSql
            }
        };

        services.AddSingleton(Options.Create(options));
        return (services, options, env);
    }

    [Fact]
    public void ModularExtensions_CanBeRegisteredIndividually()
    {
        var (services, options, env) = CreateTestSetup();

        services.AddAutherisStorage(options, env);
        services.AddAutherisGovernance(options);
        services.AddAutherisSecurity(options, env);
        services.AddAutherisSqlEngine(options);
        services.AddAutherisExecution(options, env);
        services.AddAutherisMcp(options);
        services.AddAutherisCore(options, env);

        var sp = services.BuildServiceProvider();

        // Validate key registrations from different modules
        sp.GetService<TrinoSqlEngine.ISqlEngine>().ShouldNotBeNull();
        sp.GetService<IGovernanceRepository>().ShouldNotBeNull();
        sp.GetService<IMcpToolRegistry>().ShouldNotBeNull();
    }

    [Fact]
    public void ProviderExecutionGuard_IsResolvedFromTheHost_AsThePassThroughGuard()
    {
        // SQLite execution guard was removed; the host registers the stateless pass-through guard.
        var (services, options, env) = CreateTestSetup();
        services.AddAutherisStorage(options, env);
        services.AddAutherisSqlEngine(options);
        services.AddAutherisExecution(options, env);

        var guard = services.BuildServiceProvider().GetRequiredService<IProviderExecutionGuard>();

        guard.ShouldBeOfType<PassThroughExecutionGuard>();
    }

    [Fact]
    public void GovernedSqlExecutionService_ResolvesFromContainer()
    {
        var (services, options, env) = CreateTestSetup();
        services.AddAutherisStorage(options, env);
        services.AddAutherisGovernance(options);
        services.AddAutherisSecurity(options, env);
        services.AddAutherisSqlEngine(options);
        services.AddAutherisExecution(options, env);

        var sp = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        using var scope = sp.CreateScope();

        scope.ServiceProvider.GetRequiredService<IGovernedSqlExecutionService>()
            .ShouldBeOfType<Autheris.Application.Sql.Services.GovernedSqlExecutionService>();
        // The federated service is reachable lazily from the same scope.
        scope.ServiceProvider.GetRequiredService<Lazy<IFederatedQueryExecutionService>>().Value.ShouldNotBeNull();
    }

    [Fact]
    public void ProvisioningAndHealthExtensions_CanBeRegisteredIndependently()
    {
        var (services, _, _) = CreateTestSetup();

        services.AddAutherisProvisioning();
        services.AddAutherisHealth();

        var serviceTypes = services.Select(d => d.ServiceType).ToHashSet();
        serviceTypes.ShouldContain(typeof(Autheris.Application.Governance.Provisioning.IUcTableContextSource));
        serviceTypes.ShouldContain(typeof(Autheris.Application.Governance.Provisioning.UcProvisioningState));
        serviceTypes.ShouldContain(typeof(Autheris.Application.Governance.Provisioning.UcProvisioningReconciler));
        serviceTypes.ShouldContain(typeof(IGatewayHealthCheckService));
        serviceTypes.ShouldContain(typeof(Autheris.Api.Endpoints.Health.ReadinessProbe));
        serviceTypes.ShouldContain(typeof(Autheris.Infrastructure.Health.AuditChainIntegrityMonitor));
    }

}
