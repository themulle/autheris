namespace Autheris.Tests.Integration.Products;

using System.Collections.Generic;
using Autheris.Application.Products;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// The real host (configuration only, no test service overrides) wires the governed table cache and the data product loading when
/// <c>Gateway:TableCache:Enabled</c> is true, and registers neither by default.
/// </summary>
public sealed class ProductHostWiringTests : IClassFixture<ProductHostWiringTests.TableCacheOnHost>, IClassFixture<ProductHostWiringTests.TableCacheOffHost>
{
    private readonly TableCacheOnHost _on;
    private readonly TableCacheOffHost _off;

    public ProductHostWiringTests(TableCacheOnHost on, TableCacheOffHost off)
    {
        _on = on;
        _off = off;
    }

    [Fact]
    public void RealHost_TableCacheEnabled_ResolvesProductLoadServiceAndRouter()
    {
        using var client = _on.CreateClient();

        _on.Services.GetService<ProductLoadService>().ShouldNotBeNull();
        _on.Services.GetService<IProductResultRouter>().ShouldNotBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RealHost_TableCacheAbsent_RegistersNoProductLoading()
    {
        using var client = _off.CreateClient();

        _off.Services.GetService<ProductLoadService>().ShouldBeNull();
        _off.Services.GetService<IProductResultRouter>().ShouldBeNull();
    }

    public sealed class TableCacheOnHost : IntegrationHost<TableCacheOnHost>
    {
        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("ProductHostWiringOn"),
                ["Gateway:TableCache:Enabled"] = "true",
                ["Gateway:TableCache:DefaultStorageTier"] = "Memory",
            });
        }
    }

    public sealed class TableCacheOffHost : IntegrationHost<TableCacheOffHost>
    {
        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("ProductHostWiringOff"),
            });
        }
    }
}
