namespace Autheris.Tests.Unit.Sql.Functions;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Functions;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.TimeZones;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Unit.DataSources;
using Autheris.Tests.Unit.Mcp;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Functions;
using Xunit;
using static FunctionReferenceFixtures;

/// <summary>
/// SHOW FUNCTIONS lists functions only for sources the caller may use (enabled, allowed for the tenant, visible), answers every other source
/// like an unknown one, and lists <c>convert_timezone</c> where it runs for the resolved context.
/// </summary>
public sealed class WebSqlFunctionReferenceSourceUsableTests
{
    private static readonly TableMetadata Erp = SqlTable("erp", "invoices", "SqlServer");
    private static readonly TableMetadata Crm = SqlTable("crm", "orders");
    private static readonly TableMetadata Lake = SqlTable("lake", "events", "Databricks");

    private static GatewayOptions OptionsWith(Dictionary<string, List<string>>? tenantAllowlist = null) => new()
    {
        Tenancy = Options().Tenancy,
        DataSources = new SqlDataSourceOptions { Allowlist = ["erp", "crm", "lake"] },
        WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "crm", TenantDataSourceAllowlist = tenantAllowlist ?? new() }
    };

    private static WebSqlFunctionReferenceService Service(
        GatewayOptions options,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? live = null,
        ITimeZoneConversionState? timeZones = null)
    {
        TableMetadata[] all = [Erp, Crm, Lake];
        var consents = Wp0.Consents([.. all.Select(t => Wp0.Allow(t.Identifier, "S-1-5-21-USER", Tenant, [.. t.Columns.Select(c => c.ColumnName)]))]);
        var visibility = TrinoMetadataVisibilityFakes.AllowAll(all);
        return new WebSqlFunctionReferenceService(
            Wp0.Tables(all), visibility.Discovery, visibility.DecisionPoint, new MutableMonitor(options), consents,
            timeZones ?? new AllAvailable(), liveEnablement: live);
    }

    private static async Task<string> DenialAsync(WebSqlFunctionReferenceService service, string sql)
    {
        var ex = await Should.ThrowAsync<WebSqlTableDeniedException>(() => service.ShowAsync(sql, User(), Tenant, null, default));
        return McpToolError.FailSql(ex).ContentJson;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ShowFunctions_UnknownDisabledTenantDisallowedSource_AnswerIdentically()
    {
        // "crm" is allowed for the tenant and enabled; "lake" is not allowed for the tenant; "erp" is removed from the live allowlist.
        var configured = OptionsWith(new(StringComparer.OrdinalIgnoreCase) { [Tenant.Value] = ["erp", "crm"] });
        var live = OptionsWith();
        live.DataSources.Allowlist.Remove("erp");
        using var enablement = new Autheris.Application.DataSources.HierarchicalDataSourceOptionsResolver(
            new DataSourceTransportGateTests.FixedMonitor<Autheris.Domain.Options.DataSources.DataSourceConfigurationOptions>(new()),
            new DataSourceTransportGateTests.FixedMonitor<GatewayOptions>(live));
        var service = Service(configured, enablement);

        var unknown = await DenialAsync(service, "SHOW FUNCTIONS FROM nowhere");
        var tenantDisallowed = await DenialAsync(service, "SHOW FUNCTIONS FROM lake");
        var disabled = await DenialAsync(service, "SHOW FUNCTIONS FROM erp");
        var mixed = await DenialAsync(service, "SHOW FUNCTIONS FROM crm, lake LIKE '%date%'");

        new[] { tenantDisallowed, disabled, mixed }.ShouldAllBe(body => body == unknown);
        unknown.ShouldNotContain("lake");
        unknown.ShouldNotContain("erp");
        McpErrorEnvelopeAssert.Code(unknown).ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.PolicyDenied);
        (await service.ShowAsync("SHOW FUNCTIONS FROM crm", User(), Tenant, null, default)).Rows.ShouldNotBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ShowFunctions_SourceOutsideTenantAllowlist_ListsNothing()
    {
        var service = Service(OptionsWith(new(StringComparer.OrdinalIgnoreCase) { [Tenant.Value] = ["crm"] }));

        await Should.ThrowAsync<WebSqlTableDeniedException>(() => service.ResolveAsync(["erp"], User(), Tenant, default));
        (await service.ResolveAsync(["crm"], User(), Tenant, default)).Functions.ShouldNotBeEmpty();
    }

    [Fact]
    public async Task ConvertTimezone_ListedForSqlServerSource_NotForDatabricks()
    {
        var service = Service(OptionsWith());

        var sqlServer = await service.ResolveAsync(["erp"], User(), Tenant, default);
        var databricks = await service.ResolveAsync(["lake"], User(), Tenant, default);
        var rows = (await service.ShowAsync("SHOW FUNCTIONS FROM erp LIKE 'convert%'", User(), Tenant, null, default)).Rows;

        sqlServer.Functions.ShouldContain(f => f.Name == "convert_timezone");
        databricks.Functions.ShouldNotContain(f => f.Name == "convert_timezone");
        rows.ShouldContain(r => (string)r["Function"]! == "convert_timezone");
    }

    [Fact]
    public async Task ConvertTimezone_FollowsTheRuntimeStateOfTheResolvedContext()
    {
        var onlySqlServer = new OnlyDialect(TargetSqlDialect.SqlServer);
        var service = Service(OptionsWith(), timeZones: onlySqlServer);

        (await service.ResolveAsync(["erp"], User(), Tenant, default)).Functions.ShouldContain(f => f.Name == "convert_timezone");
        // The combination runs on the federated engine (DuckDB), which is not available here.
        (await service.ResolveAsync(["erp", "crm"], User(), Tenant, default)).Functions.ShouldNotContain(f => f.Name == "convert_timezone");
        (await service.ResolveAsync(["crm"], User(), Tenant, default)).Functions.ShouldNotContain(f => f.Name == "convert_timezone");

        WebSqlFunctionReferenceService.IsTimeZoneConversionAvailable(
            new SqlFunctionContext.Combination([TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql]), [], new OnlyDialect(TargetSqlDialect.DuckDb))
            .ShouldBeTrue();
        WebSqlFunctionReferenceService.IsTimeZoneConversionAvailable(new SqlFunctionContext.SingleSource(TargetSqlDialect.SqlServer), [], null)
            .ShouldBeFalse();
    }

    [Fact]
    public async Task SingleSqlServerSource_DocumentsDatediffInItsDialect_WithExampleColumn()
    {
        var service = Service(OptionsWith());

        var sqlServer = (await service.ShowAsync("SHOW FUNCTIONS FROM erp LIKE 'datediff'", User(), Tenant, null, default)).Rows.Single();
        var databricks = (await service.ShowAsync("SHOW FUNCTIONS FROM lake LIKE 'datediff'", User(), Tenant, null, default)).Rows.Single();

        sqlServer["Argument Types"].ShouldBe("unit, timestamp, timestamp");
        sqlServer["Example"].ShouldBe("datediff(day, created_at, current_timestamp)");
        databricks["Argument Types"].ShouldBe("date, date");
        databricks["Example"].ShouldBe("datediff(current_date, created_at)");
    }

    private sealed class OnlyDialect(TargetSqlDialect dialect) : ITimeZoneConversionState
    {
        public bool IsAvailable(TargetSqlDialect candidate) => candidate == dialect;
    }
}
