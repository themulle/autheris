namespace Autheris.Tests.Unit.Configuration;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

/// <summary>Startup validation of the channel-neutral data source allowlist against mappings, procedures and tenant lists.</summary>
[Trait("Category", "Security")]
public sealed class GatewayStartupValidatorTests
{
    private sealed class CapturingLogger : ILogger
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, formatter(state, exception)));
    }

    private static GatewayOptions Gateway(params string[] connections)
    {
        var gateway = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "main" } };
        foreach (var name in connections)
        {
            gateway.DataSources.Connections[name] = new DataSourceConnectionOptions { Provider = "SqlServer", ConnectionString = "x" };
        }

        return gateway;
    }

    private static GatewayOptions WithProcedures(string connectionName, params string[] allowed)
    {
        var gateway = new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "main" },
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions
                {
                    Enabled = true,
                    ConnectionName = connectionName,
                    AllowedDataSources = [.. allowed]
                }
            }
        };
        foreach (var name in new[] { "main", "procs", "other" })
        {
            gateway.DataSources.Connections[name] = new DataSourceConnectionOptions { Provider = "SqlServer", ConnectionString = "x" };
        }

        return gateway;
    }

    [Fact]
    public void MappingKeyNotEnabled_FailsStartup()
    {
        var gateway = Gateway("pgdata");
        gateway.WebSql.DataSourceMappings["sales"] = "pgdata";

        var ex = Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));

        ex.Message.ShouldContain("DataSourceMappings:sales");
        ex.Message.ShouldContain("Gateway:DataSources:Allowlist");
        ex.Message.ShouldNotContain("pgdata");

        gateway.DataSources.Allowlist.Add("sales");
        Should.NotThrow(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));
    }

    [Fact]
    public void ProcedureConnectionNotEnabled_FailsStartup()
    {
        var gateway = WithProcedures("procs");

        var ex = Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));

        ex.Message.ShouldContain("Procedures:ConnectionName");
        ex.Message.ShouldContain("Gateway:DataSources:Allowlist");
    }

    [Fact]
    public void ProcedureAllowedSourceNotEnabled_FailsStartup()
    {
        var gateway = WithProcedures("main", "other");

        var ex = Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway));

        ex.Message.ShouldContain("Procedures:AllowedDataSources");
        ex.Message.ShouldContain("'other'");
    }

    [Fact]
    public void ProcedureConnectionEnabledNonDefault_WarnsExecuteOnly()
    {
        var gateway = WithProcedures("procs");
        gateway.DataSources.Allowlist.Add("procs");
        var logger = new CapturingLogger();

        GatewayStartupValidator.ValidateDataSourceMappings(gateway, logger);

        logger.Entries.ShouldContain(e => e.Level == LogLevel.Warning && e.Message.Contains("EXECUTE-only", StringComparison.Ordinal));
        logger.Entries.ShouldNotContain(e => e.Message.Contains("Server=", StringComparison.Ordinal));
    }

    [Fact]
    public void TenantEntryNotEnabled_WarnsNotFails()
    {
        var gateway = Gateway("main", "hidden");
        gateway.WebSql.TenantDataSourceAllowlist["tenant_a"] = ["hidden"];
        var logger = new CapturingLogger();

        Should.NotThrow(() => GatewayStartupValidator.ValidateDataSourceMappings(gateway, logger));

        logger.Entries.ShouldContain(e => e.Level == LogLevel.Warning && e.Message.Contains("'hidden'", StringComparison.Ordinal));
    }
}
