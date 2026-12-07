namespace Autheris.Tests.Unit.Sql;

using System.Collections.Generic;
using Autheris.Application.Products;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Shouldly;
using TrinoSqlEngine.Analysis;
using Xunit;

public sealed class FederatedTransportPolicyTests
{
    private static readonly TenantId Tenant = new("tenant_test");

    private static TableAccessTarget Target(string? catalog, string table = "sales__orders_view") =>
        new(catalog, "public", table, null, $"{catalog}.public.{table}");

    private static SqlQueryMetadata Meta(
        IReadOnlyList<TableAccessTarget> tables,
        SqlStatementType type = SqlStatementType.Select,
        IReadOnlyList<string>? tableFunctions = null,
        bool session = false,
        bool inline = false) =>
        new(type, tables, ["id"], 0, 0, false, null, TableFunctionCalls: tableFunctions, HasSessionProperties: session, HasInlineFunctionDefinitions: inline);

    private static ResolvedSourceTable Resolved(
        string? targetCatalog = ProductSource.Name,
        string domain = ProductSource.Name,
        string effective = ProductSource.Name,
        string? sourceName = ProductSource.Name,
        string table = "sales__orders_view")
    {
        var id = new TableIdentifier(domain, "public", table);
        return new ResolvedSourceTable(
            Target(targetCatalog, table),
            id,
            new TableMetadata { Identifier = id, Table = new Table { TableName = table, SchemaName = "public", SourceName = sourceName ?? string.Empty, IsActive = true } },
            effective);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnly_AllTablesProductSource_ReturnsTrue() =>
        FederatedTransportPolicy.IsProductOnly(Meta([Target(ProductSource.Name)]), [Resolved()]).ShouldBeTrue();

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnly_MixedProductAndSqlSource_ReturnsFalse() =>
        FederatedTransportPolicy.IsProductOnly(
            Meta([Target(ProductSource.Name), Target("crm", "orders")]),
            [Resolved(), Resolved("crm", "crm", "crm", "crm", "orders")]).ShouldBeFalse();

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnly_Empty_ReturnsFalse()
    {
        FederatedTransportPolicy.IsProductOnly(Meta([Target(ProductSource.Name)]), []).ShouldBeFalse();
        FederatedTransportPolicy.IsProductOnly(Meta([Target(ProductSource.Name)]), null).ShouldBeFalse();
        FederatedTransportPolicy.IsProductOnly(null, [Resolved()]).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnly_ProductDomainForeignSourceName_ReturnsFalse() =>
        FederatedTransportPolicy.IsProductOnly(Meta([Target(ProductSource.Name)]), [Resolved(sourceName: "crm")]).ShouldBeFalse();

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnly_ForeignDomainProductSourceName_ReturnsFalse() =>
        FederatedTransportPolicy.IsProductOnly(Meta([Target("crm")]), [Resolved("crm", domain: "crm", effective: ProductSource.Name)]).ShouldBeFalse();

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnly_DefaultFallbackDomain_ReturnsFalse() =>
        FederatedTransportPolicy.IsProductOnly(Meta([Target(null)]), [Resolved(null, domain: "default", effective: "default")]).ShouldBeFalse();

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnly_ReferencedTableDroppedFromRouting_ReturnsFalse() =>
        FederatedTransportPolicy.IsProductOnly(
            Meta([Target(ProductSource.Name), Target(ProductSource.Name, "other__thing")]),
            [Resolved()]).ShouldBeFalse();

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnly_NonSelectOrTableFunction_ReturnsFalse()
    {
        FederatedTransportPolicy.IsProductOnly(Meta([Target(ProductSource.Name)], SqlStatementType.Insert), [Resolved()]).ShouldBeFalse();
        FederatedTransportPolicy.IsProductOnly(Meta([Target(ProductSource.Name)], tableFunctions: ["unnest"]), [Resolved()]).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnlyCandidate_UnqualifiedWithProductsDataSource_ReturnsTrue() =>
        FederatedTransportPolicy.IsProductOnlyCandidate(Meta([Target(null)]), ProductSource.Name, "crm").ShouldBeTrue();

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnlyCandidate_UnqualifiedWithNonProductDefault_ReturnsFalse()
    {
        FederatedTransportPolicy.IsProductOnlyCandidate(Meta([Target(null)]), null, "crm").ShouldBeFalse();
        FederatedTransportPolicy.IsProductOnlyCandidate(Meta([Target(null)]), "crm", ProductSource.Name).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnlyCandidate_AnyNonProductCatalog_ReturnsFalse() =>
        FederatedTransportPolicy.IsProductOnlyCandidate(Meta([Target(ProductSource.Name), Target("crm", "orders")]), null, null).ShouldBeFalse();

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnlyCandidate_NoTables_ReturnsFalse()
    {
        FederatedTransportPolicy.IsProductOnlyCandidate(Meta([]), null, null).ShouldBeFalse();
        FederatedTransportPolicy.IsProductOnlyCandidate(null, null, null).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void IsProductOnlyCandidate_TableFunctionPresent_ReturnsFalse()
    {
        FederatedTransportPolicy.IsProductOnlyCandidate(Meta([Target(ProductSource.Name)], tableFunctions: ["read_csv"]), null, null).ShouldBeFalse();
        FederatedTransportPolicy.IsProductOnlyCandidate(Meta([Target(ProductSource.Name)], session: true), null, null).ShouldBeFalse();
        FederatedTransportPolicy.IsProductOnlyCandidate(Meta([Target(ProductSource.Name)], inline: true), null, null).ShouldBeFalse();
        FederatedTransportPolicy.IsProductOnlyCandidate(Meta([Target(ProductSource.Name)], SqlStatementType.Update), null, null).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(SqlTransports.Rest, true)]
    [InlineData(SqlTransports.Mcp, true)]
    [InlineData("rest", true)]
    [InlineData("OLAP", true)]
    [InlineData("arrowexport", true)]
    [InlineData(SqlTransports.ArrowExport, true)]
    [InlineData(SqlTransports.Parquet, false)]
    [InlineData(SqlTransports.AsyncJob, true)]
    [InlineData(SqlTransports.SqlEndpoints, true)]
    [InlineData(SqlTransports.Olap, true)]
    [InlineData(SqlTransports.ProductLoad, false)]
    [InlineData("OData", false)]
    [InlineData("", false)]
    [InlineData(" ", false)]
    [InlineData(null, false)]
    public void IsExemptTransport_OnlyRestMcpArrowAsyncEndpointsOlap(string? transport, bool expected) =>
        FederatedTransportPolicy.IsExemptTransport(transport).ShouldBe(expected);

    [Fact]
    [Trait("Category", "Security")]
    public void IsExemptTransport_ODataAndGraphQlIngressAreStampedRest()
    {
        FederatedTransportPolicy.IsExemptTransport(SqlTransports.ForIngress(DataSourceTransportFlags.OData)).ShouldBeTrue();
        FederatedTransportPolicy.IsExemptTransport(SqlTransports.ForIngress(DataSourceTransportFlags.GraphQL)).ShouldBeTrue();
        FederatedTransportPolicy.IsExemptTransport(SqlTransports.ForIngress(DataSourceTransportFlags.None)).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(ProductSource.Name, ProductSource.Name, ProductSource.Name, true)]
    [InlineData("crm", ProductSource.Name, ProductSource.Name, false)]
    [InlineData(ProductSource.Name, "crm", ProductSource.Name, false)]
    [InlineData(ProductSource.Name, ProductSource.Name, "crm", false)]
    [InlineData(ProductSource.Name, ProductSource.Name, null, false)]
    [InlineData(null, null, null, false)]
    public void IsProductTable_AnyNonProductPart_ReturnsFalse(string? domain, string? effective, string? source, bool expected) =>
        FederatedTransportPolicy.IsProductTable(domain, effective, source).ShouldBe(expected);

    [Fact]
    [Trait("Category", "Security")]
    public void AdmitsUnlistedProductRead_CrossSourceDisabled_ReturnsFalse()
    {
        FederatedTransportPolicy.AdmitsUnlistedProductRead(new CrossSourceOptions { Enabled = false }, SqlTransports.Olap, productOnly: true).ShouldBeFalse();
        FederatedTransportPolicy.AdmitsUnlistedProductRead(new CrossSourceOptions { Enabled = true }, SqlTransports.Olap, productOnly: true).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void AdmitsUnlistedProductRead_NonExemptNotProductOnlyOrNullOptions_ReturnsFalse()
    {
        var enabled = new CrossSourceOptions { Enabled = true };
        FederatedTransportPolicy.AdmitsUnlistedProductRead(enabled, SqlTransports.ProductLoad, productOnly: true).ShouldBeFalse();
        FederatedTransportPolicy.AdmitsUnlistedProductRead(enabled, null, productOnly: true).ShouldBeFalse();
        FederatedTransportPolicy.AdmitsUnlistedProductRead(enabled, SqlTransports.Olap, productOnly: false).ShouldBeFalse();
        FederatedTransportPolicy.AdmitsUnlistedProductRead(null, SqlTransports.Olap, productOnly: true).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData(" ", false)]
    [InlineData("webSQL", true)]
    [InlineData("Rest", false)]
    public void IsTransportListed_UsesTheEffectiveAllowlistOnly(string? transport, bool expected) =>
        FederatedTransportPolicy.IsTransportListed(new CrossSourceOptions { AllowedTransports = ["WebSql", "Trino"] }, transport).ShouldBe(expected);
}
