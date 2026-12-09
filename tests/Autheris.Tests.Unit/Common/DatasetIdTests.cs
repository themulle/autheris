namespace Autheris.Tests.Unit.Common;

using Autheris.Domain.Common;
using Shouldly;
using Xunit;

// SEC-1625-20: one strict parser; no trimming, no second decode, no slash sugar.
public sealed class DatasetIdTests
{
    [Fact]
    public void TryParse_RoundTrip()
    {
        DatasetId.TryParse("sales.dbo.orders", out var id).ShouldBeTrue();

        id.ShouldBe(new TableIdentifier("sales", "dbo", "orders"));
        DatasetId.Format(id).ShouldBe("sales.dbo.orders");
        DatasetId.TryParse(DatasetId.Format(id), out var again).ShouldBeTrue();
        again.ShouldBe(id);
    }

    [Fact]
    public void TryParse_TwoPartsDefaultsDomain()
    {
        DatasetId.TryParse("dbo.orders", out var id).ShouldBeTrue();

        DatasetId.Format(id).ShouldBe("default.dbo.orders");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("sales%2Fdbo%2Forders")]
    [InlineData("sales%2fdbo%2forders")]
    [InlineData("sales/dbo/orders")]
    [InlineData("sales.dbo%2Forders")]
    public void TryParse_EncodedSlash_IsRejected(string raw) => DatasetId.TryParse(raw, out _).ShouldBeFalse();

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("%252E.dbo.orders")]
    [InlineData("sales.%2Edbo.orders")]
    [InlineData("sales.%2e.orders")]
    [InlineData("sales.dbo.or%00ders")]
    [InlineData("sales.dbo.orders%")]
    public void TryParse_DoubleEncoded_IsRejected(string raw) => DatasetId.TryParse(raw, out _).ShouldBeFalse();

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("..")]
    [InlineData("sales..orders")]
    [InlineData(".dbo.orders")]
    [InlineData("sales.dbo.")]
    [InlineData("sales")]
    [InlineData(".")]
    [InlineData("sales.. ")]
    [InlineData("sales. .orders")]
    public void TryParse_DotDotAndEmptyParts_Rejected(string raw) => DatasetId.TryParse(raw, out _).ShouldBeFalse();

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("sales.dbo.or\0ders")]
    [InlineData("sales.dbo.or\rders")]
    [InlineData("sales.dbo.or\nders")]
    [InlineData("sales.dbo.or\tders")]
    [InlineData("sales.dbo.or\u007Fders")]
    public void TryParse_ControlCharsNulCrLf_Rejected(string raw) => DatasetId.TryParse(raw, out _).ShouldBeFalse();

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("a.b.c.d")]
    [InlineData("a.b.c.")]
    public void TryParse_MoreThanThreeParts_Rejected(string raw) => DatasetId.TryParse(raw, out _).ShouldBeFalse();

    [Fact]
    [Trait("Category", "Security")]
    public void TryParse_Over512_Rejected()
    {
        var atLimit = "a.b." + new string('c', DatasetId.MaxLength - 4);
        var over = atLimit + "c";

        DatasetId.TryParse(atLimit, out _).ShouldBeTrue();
        DatasetId.TryParse(over, out _).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(" sales.dbo.orders")]
    [InlineData("sales.dbo.orders ")]
    [InlineData("sales. dbo.orders")]
    [InlineData("sales.dbo .orders")]
    [InlineData("sales.dbo.\u00A0orders")]
    public void TryParse_LeadingTrailingWhitespace_Rejected(string raw) => DatasetId.TryParse(raw, out _).ShouldBeFalse();

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("sales.dbo.or\\ders")]
    [InlineData("sales.dbo.orders?x=1")]
    [InlineData("sales.dbo.orders#frag")]
    public void TryParse_BackslashQueryFragment_Rejected(string raw) => DatasetId.TryParse(raw, out _).ShouldBeFalse();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void TryParse_NullOrEmpty_Rejected(string? raw) => DatasetId.TryParse(raw, out _).ShouldBeFalse();
}
