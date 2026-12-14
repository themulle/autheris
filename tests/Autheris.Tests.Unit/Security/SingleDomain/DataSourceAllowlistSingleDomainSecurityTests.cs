namespace Autheris.Tests.Unit.Security.SingleDomain;

using System;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Options;
using Microsoft.Extensions.Configuration;
using Shouldly;
using Xunit;

/// <summary>
/// The WebSQL data-source restriction keeps its effect under the tenant-less key <c>Gateway:DataSources:Allowlist</c>: only the default data
/// source and the listed sources are readable; any other source is denied before data is read, and the retired per-tenant allowlist key
/// cannot be used to widen it.
/// </summary>
[Trait("Category", "Security")]
public sealed class DataSourceAllowlistSingleDomainSecurityTests
{
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("hr")]
    [InlineData("HR-archive")]
    [InlineData("finance ")]
    [InlineData("fin*")]
    [InlineData("*")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void WebSql_DataSourceAllowlist_DeniesUnlisted(string? dataSource)
    {
        var options = Options("finance", "sales");

        DataSourceAllowlistGuard.IsAllowed(options, dataSource).ShouldBeFalse();
        Should.Throw<WebSqlPolicyException>(() => DataSourceAllowlistGuard.EnsureAllowed(options, dataSource));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("default", "default")]
    [InlineData("DEFAULT", "default")]
    [InlineData("finance", "finance")]
    [InlineData("Finance", "finance")]
    [InlineData("sales", "sales")]
    public void WebSql_DataSourceAllowlist_AllowsDefaultAndListed(string dataSource, string expectedResolved)
    {
        var options = Options("finance", "sales");

        DataSourceAllowlistGuard.IsAllowed(options, dataSource).ShouldBeTrue();
        DataSourceAllowlistGuard.EnsureAllowed(options, dataSource).ShouldBe(expectedResolved);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WebSql_DataSourceAllowlist_EmptyList_EnablesOnlyTheDefaultSource()
    {
        var options = Options();

        DataSourceAllowlistGuard.IsAllowed(options, "default").ShouldBeTrue();
        DataSourceAllowlistGuard.IsAllowed(options, "finance").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WebSql_DataSourceAllowlist_RetiredTenantAllowlistKey_FailsStartup()
    {
        // The former per-tenant allowlist cannot add a source: its key stops startup.
        var retired = new ConfigurationBuilder()
            .AddInMemoryCollection(new System.Collections.Generic.Dictionary<string, string?>
            {
                ["Gateway:DataSources:Allowlist:0"] = "finance",
                ["Gateway:WebSql:TenantDataSourceAllowlist:contoso:0"] = "hr",
            })
            .Build();

        Should.Throw<InvalidOperationException>(() => Autheris.Api.Configuration.UnknownGatewayKeyGuard.ThrowIfUnknownKeys(retired))
            .Message.ShouldContain("TenantDataSourceAllowlist");
    }

    private static GatewayOptions Options(params string[] allowlist) => new()
    {
        WebSql = new WebSqlOptions { DefaultDataSourceName = "default" },
        DataSources = new SqlDataSourceOptions { Allowlist = [.. allowlist] },
    };
}
