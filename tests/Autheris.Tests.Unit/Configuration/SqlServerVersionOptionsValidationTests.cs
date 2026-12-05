namespace Autheris.Tests.Unit.Configuration;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Api.Configuration.Validation;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

/// <summary>The per-source SQL Server version: 2017, 2019 or 2022 on a SQL Server provider only; everything else fails startup.</summary>
public sealed class SqlServerVersionOptionsValidationTests
{
    private static string[] Validate(string provider, string? version)
    {
        IHostEnvironment environment = new TestHostEnvironment("Production");
        var options = new GatewayOptions();
        options.DataSources.Connections["main"] = new DataSourceConnectionOptions { Provider = provider, SqlServerVersion = version };
        return new GatewayCoreOptionsValidator(environment).Validate(null, options).Failures?.ToArray() ?? [];
    }

    [Fact]
    public void Unset_IsValid() => Validate("SqlServer", null).ShouldNotContain(f => f.Contains("SqlServerVersion"));

    [Theory]
    [InlineData("2017")]
    [InlineData("2019")]
    [InlineData("2022")]
    public void Supported_Values_AreValid(string version) => Validate("SqlServer", version).ShouldNotContain(f => f.Contains("SqlServerVersion"));

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("-1")]
    [InlineData("0")]
    [InlineData("2012")]
    [InlineData("2014")]
    [InlineData("2016")]
    [InlineData("2018")]
    [InlineData("2023")]
    [InlineData("2025")]
    public void BelowMinimumOrUnknown_FailsStartup(string version)
    {
        var failures = Validate("SqlServer", version);

        failures.ShouldContain(f => f.Contains("Connections:main:SqlServerVersion") && f.Contains("2017, 2019 or 2022"));
        failures.ShouldNotContain(f => f.Contains("Password", StringComparison.OrdinalIgnoreCase) || f.Contains("Server="));
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("Oracle")]
    [InlineData("Databricks")]
    [InlineData("")]
    public void OnNonSqlServerProvider_FailsStartup(string provider) =>
        Validate(provider, "2022").ShouldContain(f => f.Contains("Connections:main:SqlServerVersion") && f.Contains("only valid for Provider SqlServer"));

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("Sql2022")]
    [InlineData("latest")]
    [InlineData("2022 ")]
    [InlineData("02022")]
    [InlineData("")]
    [InlineData(" ")]
    public void NonNumeric_FailsStartup(string value)
    {
        // bound from configuration the entry survives (the binder would silently drop a failed numeric value) and the validator rejects it
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:DataSources:Connections:main:Provider"] = "SqlServer",
                ["Gateway:DataSources:Connections:main:SqlServerVersion"] = value
            })
            .Build();
        var options = configuration.GetSection("Gateway").Get<GatewayOptions>()!;

        options.DataSources.Connections.ShouldContainKey("main");
        new GatewayCoreOptionsValidator(new TestHostEnvironment("Production")).Validate(null, options).Failures!
            .ShouldContain(f => f.Contains("Connections:main:SqlServerVersion") && f.Contains("2017, 2019 or 2022"));
    }

    [Fact]
    public void ForWriteExecution_CopiesSqlServerVersion() =>
        new DataSourceConnectionOptions { Provider = "SqlServer", SqlServerVersion = "2022" }.ForWriteExecution("Server=x").SqlServerVersion.ShouldBe("2022");
}
