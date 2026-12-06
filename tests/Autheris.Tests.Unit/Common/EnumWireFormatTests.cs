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

    [Trait("Category", "Security")]
    [Fact]
    public void TryParse_UndefinedName_Fails() =>
        EnumWireFormat.TryParse<Sample>("DELTA", out _).ShouldBeFalse();

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("ALPHA,IOTA")]
    [InlineData("ALPHA, IOTA")]
    [InlineData("ALPHA IOTA")]
    public void TryParse_CommaList_Fails(string input) =>
        EnumWireFormat.TryParse<Sample>(input, out _).ShouldBeFalse();

    [Trait("Category", "Security")]
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\n")]
    public void TryParse_NullEmptyWhitespace_Fails(string? input) =>
        EnumWireFormat.TryParse<Sample>(input, out _).ShouldBeFalse();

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

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("WEB_SQL,REST")]
    [InlineData("WEB_SQL, REST")]
    [InlineData("5")]
    public void TryParse_FlagsCombination_Fails(string input) =>
        EnumWireFormat.TryParse<DataSourceTransportFlags>(input, out _).ShouldBeFalse();

    [Fact]
    public void TryParse_FlagsSingleMember_Succeeds()
    {
        EnumWireFormat.TryParse<DataSourceTransportFlags>("web_sql", out var value).ShouldBeTrue();
        value.ShouldBe(DataSourceTransportFlags.WebSql);
    }
}
