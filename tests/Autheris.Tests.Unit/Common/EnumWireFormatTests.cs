using System;
using System.Globalization;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Common;

public sealed class EnumWireFormatTests
{
    private enum Sample { Alpha = 0, ServicePrincipal = 1, Iota = 2 }

    [Fact]
    public void ToWire_ServicePrincipal_IsSERVICE_PRINCIPAL() =>
        Sample.ServicePrincipal.ToWire().ShouldBe("SERVICE_PRINCIPAL");

    [Theory]
    [InlineData("service_principal")]
    [InlineData("SERVICE_PRINCIPAL")]
    [InlineData("  Service_Principal  ")]
    public void TryParse_LowerSnake_Succeeds(string input)
    {
        EnumWireFormat.TryParse<Sample>(input, out var value).ShouldBeTrue();
        value.ShouldBe(Sample.ServicePrincipal);
    }

    [Fact]
    public void TryParse_Integer_Fails() =>
        EnumWireFormat.TryParse<Sample>("1", out _).ShouldBeFalse();

    [Fact]
    public void TryParse_PascalMultiWord_Fails() =>
        EnumWireFormat.TryParse<Sample>("ServicePrincipal", out _).ShouldBeFalse();

    // SEC-1627-1
    [Trait("Category", "Security")]
    [Theory]
    [InlineData("2")]
    [InlineData("-1")]
    [InlineData("0")]
    [InlineData("0x1")]
    public void TryParse_NumericString_Fails(string input)
    {
        EnumWireFormat.TryParse<Sample>(input, out var value).ShouldBeFalse();
        value.ShouldBe(default);
    }

    // SEC-1627-1
    [Trait("Category", "Security")]
    [Fact]
    public void TryParse_UndefinedName_Fails() =>
        EnumWireFormat.TryParse<Sample>("DELTA", out _).ShouldBeFalse();

    // SEC-1627-1
    [Trait("Category", "Security")]
    [Theory]
    [InlineData("ALPHA,IOTA")]
    [InlineData("ALPHA, IOTA")]
    [InlineData("ALPHA IOTA")]
    public void TryParse_CommaList_Fails(string input) =>
        EnumWireFormat.TryParse<Sample>(input, out _).ShouldBeFalse();

    // SEC-1627-1
    [Trait("Category", "Security")]
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\n")]
    public void TryParse_NullEmptyWhitespace_Fails(string? input) =>
        EnumWireFormat.TryParse<Sample>(input, out _).ShouldBeFalse();

    // SEC-1627-1
    [Trait("Category", "Security")]
    [Fact]
    public void TryParse_OverlongInput_FailsWithoutComparison()
    {
        // 65 characters: rejected on length even though trimming would leave a valid name.
        var padded = new string(' ', 65 - "ALPHA".Length) + "ALPHA";
        padded.Length.ShouldBe(65);
        EnumWireFormat.TryParse<Sample>(padded, out _).ShouldBeFalse();
        EnumWireFormat.TryParse<Sample>(new string('A', 65), out _).ShouldBeFalse();
    }

    // SEC-1627-1
    [Trait("Category", "Security")]
    [Fact]
    public void TryParse_TurkishCulture_MatchesInvariant()
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("tr-TR");
            EnumWireFormat.TryParse<Sample>("iota", out var lower).ShouldBeTrue();
            lower.ShouldBe(Sample.Iota);
            EnumWireFormat.TryParse<Sample>("IOTA", out var upper).ShouldBeTrue();
            upper.ShouldBe(Sample.Iota);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    // SEC-1627-2
    [Trait("Category", "Security")]
    [Theory]
    [InlineData("WEBSQL,REST")]
    [InlineData("WEBSQL, REST")]
    [InlineData("5")]
    public void TryParse_FlagsCombination_Fails(string input) =>
        EnumWireFormat.TryParse<DataSourceTransportFlags>(input, out _).ShouldBeFalse();

    [Fact]
    public void TryParse_FlagsSingleMember_Succeeds()
    {
        EnumWireFormat.TryParse<DataSourceTransportFlags>("websql", out var value).ShouldBeTrue();
        value.ShouldBe(DataSourceTransportFlags.WebSql);
    }

    // SEC-1627-1: ToWire must be total over defined members only.
    [Trait("Category", "Security")]
    [Theory]
    [InlineData(99)]
    [InlineData(-1)]
    public void ToWire_UndefinedValue_Throws(int raw) =>
        Should.Throw<ArgumentOutOfRangeException>(() => ((Sample)raw).ToWire());

    [Trait("Category", "Security")]
    [Fact]
    public void ToWire_FlagsCombination_Throws() =>
        Should.Throw<ArgumentOutOfRangeException>(() => (DataSourceTransportFlags.Rest | DataSourceTransportFlags.Mcp).ToWire());

    [Fact]
    public void ToWire_AcronymsAreCollapsed_PinnedSpellings()
    {
        DataSourceTransportFlags.GraphQL.ToWire().ShouldBe("GRAPHQL");
        DataSourceTransportFlags.OData.ToWire().ShouldBe("ODATA");
        DataSourceTransportFlags.WebSql.ToWire().ShouldBe("WEBSQL");
        Autheris.Domain.Common.DatabaseDialect.PostgreSql.ToWire().ShouldBe("POSTGRESQL");
        Autheris.Domain.Common.DatabaseDialect.SqlServer.ToWire().ShouldBe("SQL_SERVER");
        Autheris.Domain.Model.PushdownParameterFormat.ODataIn.ToWire().ShouldBe("ODATA_IN");
        Autheris.Domain.Options.DatabricksAuthMode.OAuthM2M.ToWire().ShouldBe("OAUTH_M2M");
        Autheris.Domain.Model.HttpAuthMode.OAuth2ClientCredentials.ToWire().ShouldBe("OAUTH2_CLIENT_CREDENTIALS");
    }

    [Theory]
    [InlineData("graphql")]
    [InlineData("GRAPHQL")]
    public void TryParse_CollapsedAcronym_Succeeds(string input)
    {
        EnumWireFormat.TryParse<DataSourceTransportFlags>(input, out var value).ShouldBeTrue();
        value.ShouldBe(DataSourceTransportFlags.GraphQL);
        EnumWireFormat.TryParse<DataSourceTransportFlags>("GRAPH_QL", out _).ShouldBeFalse();
    }
}
