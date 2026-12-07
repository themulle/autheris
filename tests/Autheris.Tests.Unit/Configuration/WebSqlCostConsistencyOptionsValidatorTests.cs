namespace Autheris.Tests.Unit.Configuration;

using Autheris.Api.Configuration.Validation;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class WebSqlCostConsistencyOptionsValidatorTests
{
    private static ValidateResult Run(GatewayOptions opts) => new(new WebSqlCostConsistencyOptionsValidator().Validate(null, opts));

    private sealed record ValidateResult(Microsoft.Extensions.Options.ValidateOptionsResult Inner)
    {
        public bool Succeeded => Inner.Succeeded;
        public string Message => Inner.FailureMessage ?? string.Empty;
    }

    private static GatewayOptions With(WebSqlOptions? webSql = null, TransportRowLimitsOptions? rowLimits = null) => new()
    {
        WebSql = webSql ?? new WebSqlOptions(),
        RowLimits = rowLimits ?? new TransportRowLimitsOptions(),
        QueryCost = new QueryCostOptions(),
    };

    [Fact]
    public void Defaults_Pass() => Run(With()).Succeeded.ShouldBeTrue();

    [Fact]
    public void MaxStatementCostBelowRequired_Fails()
    {
        var result = Run(With(new WebSqlOptions { Cost = new WebSqlCostOptions { MaxStatementCost = 2000 } }));

        result.Succeeded.ShouldBeFalse();
        result.Message.ShouldContain("Gateway:WebSql:Cost:MaxStatementCost");
    }

    [Fact]
    public void MaxAllowedRowsZero_UsesHardMaxRows_Fails()
    {
        var result = Run(With(new WebSqlOptions { MaxAllowedRows = 0 }));

        result.Succeeded.ShouldBeFalse();
        result.Message.ShouldContain("1000000 rows");
    }

    [Fact]
    public void TrinoChannelRowsAboveCeiling_Fails()
    {
        var result = Run(With(rowLimits: new TransportRowLimitsOptions { Trino = new ChannelRowLimitOptions { MaxAllowedRows = 50_000 } }));

        result.Succeeded.ShouldBeFalse();
        result.Message.ShouldContain("50000 rows");
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(0.0)]
    [InlineData(0.001)]
    [InlineData(1.5)]
    public void AggregateWeightOutOfRange_Fails(double weight)
    {
        var result = Run(With(new WebSqlOptions { Cost = new WebSqlCostOptions { AggregateRowCostWeight = weight } }));

        result.Succeeded.ShouldBeFalse();
        result.Message.ShouldContain("Gateway:WebSql:Cost:AggregateRowCostWeight");
    }

    [Fact]
    public void NullSections_Skip()
    {
        var opts = With();
        var noQueryCost = new GatewayOptions { WebSql = opts.WebSql, QueryCost = null! };
        var noCost = new GatewayOptions { WebSql = new WebSqlOptions { Cost = null! }, QueryCost = new QueryCostOptions() };

        Run(noQueryCost).Succeeded.ShouldBeTrue();
        Run(noCost).Succeeded.ShouldBeTrue();
    }

    [Fact]
    public void Message_NamesOptionPathsOnly()
    {
        var result = Run(With(new WebSqlOptions { Cost = new WebSqlCostOptions { MaxStatementCost = 10 } }));

        result.Message.ShouldContain("Gateway:WebSql:MaxAllowedRows");
        result.Message.ShouldNotContain("SELECT");
        result.Message.ShouldNotContain("Password", Case.Insensitive);
    }
}
