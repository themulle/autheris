namespace Autheris.Tests.Unit.Persistence;

using System;
using System.Collections.Generic;
using Autheris.Application.DataSources;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary><c>Gateway:DataSources:Configuration</c> pool and timeout settings reach the source connection string.</summary>
public sealed class SqlConnectionFactoryPoolTuningTests
{
    private static readonly DataSourceConnectionOptions Infor = new()
    {
        Provider = "SqlServer",
        ConnectionString = "Server=infor;Database=LN",
        WriteConnectionString = "Server=infor;Database=LN;Application Name=writer"
    };

    private static readonly DataSourceConnectionOptions Crm = new() { Provider = "SqlServer", ConnectionString = "Server=crm;Database=CRM" };

    private static SqlConnectionFactory Factory(out ServiceProvider provider)
    {
        var gateway = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase) { ["infor"] = Infor, ["crm"] = Crm }
            }
        };
        var configuration = new DataSourceConfigurationOptions
        {
            Defaults = new DataSourceProfileOptions { MaxPoolSize = 150 },
            Profiles = new Dictionary<string, DataSourceProfileOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["infor"] = new DataSourceProfileOptions { MinPoolSize = 4, MaxPoolSize = 250, CommandTimeoutSeconds = 90 }
            }
        };

        provider = new ServiceCollection()
            .AddSingleton(Options.Create(gateway))
            .AddSingleton<IDataSourceOptionsResolver>(new HierarchicalDataSourceOptionsResolver(
                new StaticOptionsMonitor<DataSourceConfigurationOptions>(configuration),
                new StaticOptionsMonitor<GatewayOptions>(gateway)))
            .BuildServiceProvider();
        return new SqlConnectionFactory(environment: null, secrets: null, services: provider);
    }

    [Fact]
    public void Source_profile_is_applied_to_its_connection_string()
    {
        var factory = Factory(out var provider);
        using var _ = provider;

        var b = new SqlConnectionStringBuilder(factory.ApplyProfile(DatabaseDialect.SqlServer, Infor, Infor.ConnectionString));

        b.MinPoolSize.ShouldBe(4);
        b.MaxPoolSize.ShouldBe(250);
        b.CommandTimeout.ShouldBe(90);
        b.PoolBlockingPeriod.ShouldBe(PoolBlockingPeriod.NeverBlock);
    }

    [Fact]
    public void Derived_write_connection_uses_the_profile_of_its_source()
    {
        var factory = Factory(out var provider);
        using var _ = provider;
        var write = Infor.ForWriteExecution(Infor.WriteConnectionString!);

        new SqlConnectionStringBuilder(factory.ApplyProfile(DatabaseDialect.SqlServer, write, write.ConnectionString)).MaxPoolSize.ShouldBe(250);
    }

    [Fact]
    public void Source_without_profile_gets_the_defaults()
    {
        var factory = Factory(out var provider);
        using var _ = provider;

        new SqlConnectionStringBuilder(factory.ApplyProfile(DatabaseDialect.SqlServer, Crm, Crm.ConnectionString)).MaxPoolSize.ShouldBe(150);
    }

    [Fact]
    public void Bare_factory_only_sets_never_block()
    {
        var tuned = new SqlConnectionFactory().ApplyProfile(DatabaseDialect.SqlServer, Crm, Crm.ConnectionString);

        new SqlConnectionStringBuilder(tuned).PoolBlockingPeriod.ShouldBe(PoolBlockingPeriod.NeverBlock);
        new SqlConnectionStringBuilder(tuned).MaxPoolSize.ShouldBe(100);
    }
}
