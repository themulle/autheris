namespace Autheris.Tests.Unit.Sql;

using Autheris.Application.Sql.Interfaces;
using Shouldly;
using Xunit;

/// <summary>
/// SEC_51_12: WebSQL-style client SQL (WebSql, Trino, Mcp, Parquet) and fail-closed unknown/blank transports are metered
/// by the statement gate; REST and SqlEndpoints planned reads are outside the bucket, and Arrow (client sql), AsyncJob and OLAP
/// meter client SQL at their ingress (ClientSqlCostMeter), so the executor gate skips them.
/// </summary>
public sealed class SqlTransportsCostMeteringTests
{
    [Theory]
    [InlineData("WebSql", true)]
    [InlineData("Trino", true)]
    [InlineData("trino", true)]
    [InlineData("Mcp", true)]
    [InlineData("mcp", true)]
    [InlineData("Parquet", true)]
    [InlineData("Future", true)]
    [InlineData("  ", true)]
    [InlineData("rest", false)]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("Rest", false)]
    [InlineData("ArrowExport", false)]
    [InlineData("SqlEndpoints", false)]
    [InlineData("AsyncJob", false)]
    [InlineData("Olap", false)]
    [Trait("Category", "Security")]
    public void IsCostMetered_OnlyClientSqlTransports_SEC_51_12(string? transport, bool expected)
        => SqlTransports.IsCostMetered(transport).ShouldBe(expected);

    [Theory]
    [InlineData("ProductLoad")]
    [InlineData("productload")]
    [InlineData("PRODUCTLOAD")]
    [Trait("Category", "Security")]
    public void IsCostMetered_ProductLoad_StaysMetered(string transport)
        => SqlTransports.IsCostMetered(transport).ShouldBeTrue();
}
