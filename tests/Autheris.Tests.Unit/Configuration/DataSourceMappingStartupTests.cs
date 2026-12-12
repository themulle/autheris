namespace Autheris.Tests.Unit.Configuration;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>#668: <c>WebSql:DataSourceMappings</c> is one hop to an existing connection; a dbt mapping WebSQL cannot reach is reported.</summary>
public sealed class DataSourceMappingStartupTests
{
    private sealed class CapturingLogger : ILogger, ILoggerProvider
    {
        public List<LogLevel> Levels { get; } = [];
        public List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Levels.Add(logLevel);
            Messages.Add(formatter(state, exception));
        }

        public ILogger CreateLogger(string categoryName) => this;
        public void Dispose()
        {
        }
    }
    private static GatewayOptions Gateway(Dictionary<string, string> mappings, params string[] connections)
    {
        var gateway = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true } };
        foreach (var name in connections)
        {
            gateway.DataSources.Connections[name] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "x" };
            gateway.DataSources.Allowlist.Add(name);
        }

        foreach (var (key, value) in mappings)
        {
            gateway.WebSql.DataSourceMappings[key] = value;
            gateway.DataSources.Allowlist.Add(key);
        }

        return gateway;
    }

    [Fact]
    public void ValidMapping_DoesNotFail()
    {
        var gateway = Gateway(new() { ["sales"] = "pgdata" }, "pgdata");

        Should.NotThrow(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Mapping_TargetThatIsAlsoMappingKey_FailsStartup()
    {
        var gateway = Gateway(new() { ["a"] = "b", ["b"] = "c" }, "a", "b", "c");

        var ex = Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));

        ex.Message.ShouldContain("DataSourceMappings");
        ex.Message.ShouldContain("DataSourceMappings:a");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Mapping_Cycle_FailsStartup_AndResolvesToNull()
    {
        var gateway = Gateway(new() { ["a"] = "b", ["b"] = "a" }, "a", "b");

        Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));
        new SqlDataSourceResolver(Options.Create(gateway)).ResolveConnectionKey("a").ShouldBeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("missing")]
    [Trait("Category", "Security")]
    public void Mapping_EmptyOrUnknownTarget_FailsStartup(string target)
    {
        var gateway = Gateway(new() { ["sales"] = target }, "pgdata");

        Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));
    }

    [Fact]
    public void DbtMappedDatabaseInAllowlist_WithoutWebSqlMapping_Warns()
    {
        var gateway = Gateway(new(), "pgdata");
        gateway.Dbt.DatabaseMappings["sales"] = "pgdata";
        gateway.DataSources.Allowlist.Add("sales");
        var logger = new CapturingLogger();

        GatewayStartupValidator.ValidateDataSourceMappings(gateway, logger);

        logger.Levels.ShouldContain(LogLevel.Warning);
    }

    [Fact]
    public void DbtMappedDatabase_WithWebSqlMappingOrNotAllowed_DoesNotWarn()
    {
        var mapped = Gateway(new() { ["sales"] = "pgdata" }, "pgdata");
        mapped.Dbt.DatabaseMappings["sales"] = "pgdata";
        mapped.DataSources.Allowlist.Add("sales");
        var notAllowed = Gateway(new(), "pgdata");
        notAllowed.Dbt.DatabaseMappings["sales"] = "pgdata";
        var logger = new CapturingLogger();

        GatewayStartupValidator.ValidateDataSourceMappings(mapped, logger);
        GatewayStartupValidator.ValidateDataSourceMappings(notAllowed, logger);

        logger.Levels.ShouldBeEmpty();
    }

    // #1710: the dbt sync registers tables under the dbt database name; WebSQL derives the same name-to-connection hop.
    private static GatewayOptions DbtGateway(string database = "lwe_dap_dev", string target = "kostentransparenz_dbx", bool allowed = true)
    {
        var gateway = Gateway(new(), "kostentransparenz_dbx");
        gateway.DataSources.Connections["kostentransparenz_dbx"] = new DataSourceConnectionOptions { Provider = "Databricks", ConnectionString = "Token=super-secret-pat" };
        gateway.Dbt.DatabaseMappings[database] = target;
        if (allowed)
        {
            gateway.DataSources.Allowlist.Add(database);
        }

        return gateway;
    }

    [Fact]
    public void Issue1710_DbtMapping_IsDerivedIntoWebSqlMappings_AndResolves()
    {
        var gateway = DbtGateway();

        SqlDataSourceResolver.ApplyDbtDataSourceMappings(gateway).ShouldBe([("lwe_dap_dev", "kostentransparenz_dbx")]);

        SqlDataSourceResolver.ResolveConnectionKey(gateway, "lwe_dap_dev").ShouldBe("kostentransparenz_dbx");
        SqlDataSourceResolver.ApplyDbtDataSourceMappings(gateway).ShouldBeEmpty();   // idempotent
        var logger = new CapturingLogger();
        GatewayStartupValidator.ValidateDataSourceMappings(gateway, logger);
        logger.Levels.ShouldNotContain(LogLevel.Warning);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Issue1710_ExplicitWebSqlMapping_Wins()
    {
        var gateway = DbtGateway();
        gateway.DataSources.Connections["other"] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "x" };
        gateway.WebSql.DataSourceMappings["lwe_dap_dev"] = "other";

        SqlDataSourceResolver.ApplyDbtDataSourceMappings(gateway).ShouldBeEmpty();

        SqlDataSourceResolver.ResolveConnectionKey(gateway, "lwe_dap_dev").ShouldBe("other");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Issue1710_DatabaseNotAllowedForWebSql_IsNotDerived_SoNoAllowlistIsWidened()
    {
        var gateway = DbtGateway(allowed: false);

        SqlDataSourceResolver.ApplyDbtDataSourceMappings(gateway).ShouldBeEmpty();

        gateway.WebSql.DataSourceMappings.ShouldBeEmpty();
        SqlDataSourceResolver.TryResolveGloballyAllowedDataSource(gateway, "lwe_dap_dev", out _).ShouldBeFalse();
    }

    [Fact]
    public void Issue1710_DefaultDataSourceName_IsDerived()
    {
        var gateway = DbtGateway(allowed: false);
        gateway = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "lwe_dap_dev" }, DataSources = gateway.DataSources, Dbt = gateway.Dbt };

        SqlDataSourceResolver.ApplyDbtDataSourceMappings(gateway).ShouldHaveSingleItem();
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("chained")]
    [Trait("Category", "Security")]
    public void Issue1710_UnknownOrChainedDbtTarget_IsNotDerived_AndStillWarns(string target)
    {
        var gateway = DbtGateway(target: target);
        gateway.DataSources.Connections["chained"] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "x" };
        gateway.WebSql.DataSourceMappings["chained"] = "kostentransparenz_dbx";
        gateway.DataSources.Allowlist.Add("chained"); // a mapping key must be an enabled source (#1640)
        if (target == "missing")
        {
            gateway.WebSql.DataSourceMappings.Remove("chained");
        }

        SqlDataSourceResolver.ApplyDbtDataSourceMappings(gateway).ShouldBeEmpty();

        var logger = new CapturingLogger();
        GatewayStartupValidator.ValidateDataSourceMappings(gateway, logger);
        logger.Levels.ShouldContain(LogLevel.Warning);
    }

    [Fact]
    public void Issue1710_DatabaseThatIsItselfAConnection_IsNotRemapped()
    {
        var gateway = DbtGateway();
        gateway.DataSources.Connections["lwe_dap_dev"] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "x" };

        SqlDataSourceResolver.ApplyDbtDataSourceMappings(gateway).ShouldBeEmpty();
        SqlDataSourceResolver.ResolveConnectionKey(gateway, "lwe_dap_dev").ShouldBe("lwe_dap_dev");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Issue1710_DerivedMapping_IsLoggedAtInformation_WithNamesOnly()
    {
        var gateway = DbtGateway();
        var logger = new CapturingLogger();
        using var factory = LoggerFactory.Create(b => b.AddProvider(logger));
        using var services = Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(
            Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton<ILoggerFactory>(
                new Microsoft.Extensions.DependencyInjection.ServiceCollection(), factory));

        Autheris.Api.Extensions.GatewayServiceCollectionExtensions.LogDerivedDbtDataSourceMappings(gateway, services);

        logger.Levels.ShouldBe([LogLevel.Information]);
        var message = logger.Messages.ShouldHaveSingleItem();
        message.ShouldContain("lwe_dap_dev");
        message.ShouldContain("kostentransparenz_dbx");
        message.ShouldNotContain("super-secret-pat");
    }

    [Fact]
    public void TenantDataSourceAllowlist_WhenNonEmpty_DefaultDenyUnlisted_LogsInformationWithoutWarning()
    {
        var gateway = Gateway(new(), "pgdata");
        gateway.WebSql.TenantDataSourceAllowlist["tenant_a"] = ["pgdata"];
        var logger = new CapturingLogger();

        GatewayStartupValidator.ValidateDataSourceMappings(gateway, logger);

        logger.Levels.ShouldContain(LogLevel.Information);
        logger.Levels.ShouldNotContain(LogLevel.Warning);
    }

    [Fact]
    public void TenantDataSourceAllowlist_WhenAllowGlobalForUnlisted_LogsStartupWarning()
    {
        var gateway = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["pgdata"] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "x" }
                }
            },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                TenantDataSourceAllowlistMode = TenantDataSourceAllowlistMode.AllowGlobalForUnlisted,
                TenantDataSourceAllowlist = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["tenant_a"] = ["pgdata"]
                }
            }
        };
        var logger = new CapturingLogger();

        GatewayStartupValidator.ValidateDataSourceMappings(gateway, logger);

        logger.Levels.ShouldContain(LogLevel.Warning);
    }

    [Fact]
    public void TenantDataSourceAllowlistMode_WhenInvalidEnum_FailsStartup()
    {
        var gateway = new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                TenantDataSourceAllowlistMode = (TenantDataSourceAllowlistMode)999
            }
        };

        Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("governance")]
    [InlineData("GOVERNANCE")]
    public void ConnectionNamedLikeTheSystemTableSource_FailsTheStart(string name)
    {
        var gateway = Gateway(new(), name);

        var ex = Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));
        ex.Message.ShouldContain("reserved");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MappingOfTheSystemTableSource_FailsTheStart()
    {
        var gateway = Gateway(new() { ["governance"] = "pgdata" }, "pgdata");

        Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway)).Message.ShouldContain("reserved");
    }

    [Fact]
    public void AllowlistEntryOfTheSystemTableSourceWithoutConnection_IsAccepted()
    {
        var gateway = Gateway(new(), "pgdata");
        gateway.DataSources.Allowlist.Add("governance");

        Should.NotThrow(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));
    }
}
