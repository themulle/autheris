namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Infrastructure.Health;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1796 against real servers: the pool size of <c>Gateway:DataSources:Configuration</c> bounds the SQL Server pool, and the data
/// source readiness probe tells a reachable source from an unreachable one without exposing connection details.
/// </summary>
public sealed class SourceConnectionPoolTuningIntegrationTests
{
    private static SqlConnectionFactory Factory(GatewayOptions gateway, DataSourceConfigurationOptions configuration, out ServiceProvider provider)
    {
        provider = new ServiceCollection()
            .AddSingleton(Options.Create(gateway))
            .AddSingleton<IDataSourceOptionsResolver>(new HierarchicalDataSourceOptionsResolver(
                new StaticOptionsMonitor<DataSourceConfigurationOptions>(configuration),
                new StaticOptionsMonitor<GatewayOptions>(gateway)))
            .BuildServiceProvider();
        return new SqlConnectionFactory(new TestHostEnvironment("Development"), null, provider);
    }

    [Fact]
    public async Task Profile_max_pool_size_bounds_the_sql_server_pool()
    {
        await using var db = await SqlServerTestDatabase.CreateAsync();
        if (!db.IsAvailable)
        {
            return;
        }

        // a unique application name gives this test its own pool
        var connectionString = new SqlConnectionStringBuilder(db.ConnectionString)
        {
            ConnectTimeout = 3,
            TrustServerCertificate = true,
            ApplicationName = "autheris-pool-" + Guid.NewGuid().ToString("N")[..8]
        }.ConnectionString;
        var source = new DataSourceConnectionOptions { Provider = "SqlServer", ConnectionString = connectionString };
        var gateway = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase) { ["infor"] = source }
            }
        };
        var configuration = new DataSourceConfigurationOptions
        {
            Profiles = new Dictionary<string, DataSourceProfileOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["infor"] = new DataSourceProfileOptions { MaxPoolSize = 1 }
            }
        };
        var factory = Factory(gateway, configuration, out var provider);
        await using var _ = provider;

        var first = await factory.CreateOpenConnectionAsync(source);
        var sw = Stopwatch.StartNew();
        Exception? exhausted = null;
        try
        {
            await using var second = await factory.CreateOpenConnectionAsync(source);
        }
        catch (Exception ex)
        {
            exhausted = ex;
        }

        exhausted.ShouldNotBeNull("Max Pool Size=1 from the profile must bound the pool");
        sw.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(30));

        await first.DisposeAsync();
        await using var third = await factory.CreateOpenConnectionAsync(source);
        await using var command = third.CreateCommand();
        command.CommandText = "SELECT 1";
        Convert.ToInt32(await command.ExecuteScalarAsync()).ShouldBe(1);
    }

    [Fact]
    public async Task Readiness_probe_reports_an_unreachable_source_by_name_only()
    {
        await using var db = await PostgreSqlTestDatabase.CreateAsync();
        if (!db.IsAvailable)
        {
            return;
        }

        var gateway = new GatewayOptions
        {
            WebSql = new WebSqlOptions { DefaultDataSourceName = "main" },
            DataSources = new SqlDataSourceOptions
            {
                Allowlist = ["erp"],
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["main"] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = db.ConnectionString, DefaultSchema = "public" },
                    ["erp"] = new DataSourceConnectionOptions
                    {
                        Provider = "PostgreSql",
                        DefaultSchema = "public",
                        ConnectionString = "Host=127.0.0.1;Port=1;Database=erp_secret_db;Username=erp_user;Password=pw;Timeout=2"
                    }
                }
            }
        };
        var factory = Factory(gateway, new DataSourceConfigurationOptions(), out var provider);
        await using var _ = provider;
        var check = new DataSourceReadinessCheck(Options.Create(gateway), factory, NullLogger<DataSourceReadinessCheck>.Instance);

        var result = (await check.EvaluateAsync())!.Value;

        result.DefaultSourceUnavailable.ShouldBeFalse("only the default data source is reported unavailable");
        result.Component.Description.ShouldBe("degraded: data sources not reachable: erp (see gateway logs).");
    }
}
