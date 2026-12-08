namespace Autheris.Tests.Unit.Common;

using Autheris.Domain.Common;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ProductIdTests
{
    [Fact]
    public void TryParse_TwoParts_Succeeds()
    {
        ProductId.TryParse("sales.orders_view", out var schema, out var name).ShouldBeTrue();

        schema.ShouldBe("sales");
        name.ShouldBe("orders_view");
    }

    [Theory]
    [InlineData("orders")]
    [InlineData("")]
    [InlineData(null)]
    public void TryParse_OnePart_Fails(string? raw) => ProductId.TryParse(raw, out _, out _).ShouldBeFalse();

    [Fact]
    public void TryParse_ThreeParts_Fails() => ProductId.TryParse("a.b.c", out _, out _).ShouldBeFalse();

    [Fact]
    public void TryParse_Guid_Fails() => ProductId.TryParse(Guid.NewGuid().ToString("D"), out _, out _).ShouldBeFalse();

    [Theory]
    [InlineData("sales.orders%2Eview")]
    [InlineData("sales.orders%252Eview")]
    [InlineData("sales%2Eorders")]
    public void TryParse_Percent_Fails(string raw) => ProductId.TryParse(raw, out _, out _).ShouldBeFalse();

    [Theory]
    [InlineData("sales/orders")]
    [InlineData("sales.orders/x")]
    [InlineData("sales\\orders.x")]
    [InlineData("sales.orders?x")]
    [InlineData("sales.orders#x")]
    [InlineData("sales.ord\u0000ers")]
    [InlineData("sales.ord\ners")]
    [InlineData("sales.ord\u007Fers")]
    public void TryParse_Slash_Fails(string raw) => ProductId.TryParse(raw, out _, out _).ShouldBeFalse();

    [Theory]
    [InlineData(" sales.orders")]
    [InlineData("sales.orders ")]
    [InlineData("sales .orders")]
    [InlineData("sales. orders")]
    public void TryParse_OuterWhitespace_Fails(string raw) => ProductId.TryParse(raw, out _, out _).ShouldBeFalse();

    [Fact]
    public void TryParse_TooLong_Fails() =>
        ProductId.TryParse(new string('a', 100) + "." + new string('b', 100), out _, out _).ShouldBeFalse();

    [Theory]
    [InlineData(".orders")]
    [InlineData("sales.")]
    [InlineData(".")]
    public void TryParse_EmptyPart_Fails(string raw) => ProductId.TryParse(raw, out _, out _).ShouldBeFalse();

    [Fact]
    public void TryParse_PartOver63_Fails()
    {
        ProductId.TryParse(new string('a', 64) + ".orders", out _, out _).ShouldBeFalse();
        ProductId.TryParse("sales." + new string('b', 64), out _, out _).ShouldBeFalse();
        ProductId.TryParse(new string('a', 63) + "." + new string('b', 63), out _, out _).ShouldBeTrue();
    }

    [Fact]
    public void Format_RoundTrips()
    {
        var id = ProductId.Format("sales", "orders_view");

        id.ShouldBe("sales.orders_view");
        ProductId.TryParse(id, out var schema, out var name).ShouldBeTrue();
        ProductId.Format(schema, name).ShouldBe(id);
    }
}
