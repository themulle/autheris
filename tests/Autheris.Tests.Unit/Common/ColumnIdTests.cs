namespace Autheris.Tests.Unit.Common;

using Autheris.Domain.Common;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ColumnIdTests
{
    [Fact]
    public void TryParse_FourParts_Succeeds()
    {
        ColumnId.TryParse("crm.public.orders.email", out var table, out var column).ShouldBeTrue();

        table.ShouldBe(new TableIdentifier("crm", "public", "orders"));
        column.ShouldBe("email");
    }

    [Fact]
    public void TryParse_DottedColumnName_KeepsRemainder()
    {
        ColumnId.TryParse("crm.public.orders.a.b", out var table, out var column).ShouldBeTrue();

        table.ShouldBe(new TableIdentifier("crm", "public", "orders"));
        column.ShouldBe("a.b");
    }

    [Theory]
    [InlineData("crm.public.orders")]
    [InlineData("public.orders.email")]
    [InlineData("orders.email")]
    [InlineData("email")]
    [InlineData("crm.public.orders.")]
    [InlineData("..crm.public")]
    public void TryParse_ThreeOrFewerParts_Fails(string raw) =>
        ColumnId.TryParse(raw, out _, out _).ShouldBeFalse();

    [Fact]
    public void TryParse_Guid_Fails() =>
        ColumnId.TryParse("3f6c4b0e-5a37-4d6b-9d1e-0a1b2c3d4e5f", out _, out _).ShouldBeFalse();

    [Theory]
    [InlineData("crm.public.orders.em%2Eail")]
    [InlineData("crm%2Epublic.orders.email.x")]
    [InlineData("crm.public.orders.%252E")]
    public void TryParse_Percent_Fails(string raw) =>
        ColumnId.TryParse(raw, out _, out _).ShouldBeFalse();

    [Theory]
    [InlineData("crm.public.orders.a/b")]
    [InlineData("crm.public.orders.a\\b")]
    [InlineData("crm.public.orders.a?b")]
    [InlineData("crm.public.orders.a#b")]
    [InlineData("crm.public/x.orders.email")]
    [InlineData("crm.public.orders.a\0b")]
    [InlineData("crm.public.orders.a\nb")]
    public void TryParse_Slash_Backslash_Query_Hash_Control_Fail(string raw) =>
        ColumnId.TryParse(raw, out _, out _).ShouldBeFalse();

    [Theory]
    [InlineData(" crm.public.orders.email")]
    [InlineData("crm.public.orders.email ")]
    [InlineData("crm.public.orders. email")]
    [InlineData("crm.public .orders.email")]
    public void TryParse_OuterWhitespace_Fails(string raw) =>
        ColumnId.TryParse(raw, out _, out _).ShouldBeFalse();

    [Fact]
    public void TryParse_TooLong_Fails()
    {
        ColumnId.TryParse("crm.public.orders." + new string('c', ColumnId.MaxLength), out _, out _).ShouldBeFalse();
        ColumnId.TryParse(null, out _, out _).ShouldBeFalse();
        ColumnId.TryParse(string.Empty, out _, out _).ShouldBeFalse();
    }

    [Fact]
    public void TryParse_ControlCharacter_InColumn_Fails()
    {
        ColumnId.TryParse("crm.public.orders.e\u0001mail", out _, out _).ShouldBeFalse();
        ColumnId.TryParse("crm.public.orders.e\u007Fmail", out _, out _).ShouldBeFalse();
    }

    [Fact]
    public void TryParse_ColumnOver256_Fails()
    {
        ColumnId.TryParse("crm.public.orders." + new string('c', ColumnId.MaxColumnNameLength), out _, out var ok).ShouldBeTrue();
        ok.Length.ShouldBe(ColumnId.MaxColumnNameLength);
        ColumnId.TryParse("crm.public.orders." + new string('c', ColumnId.MaxColumnNameLength + 1), out _, out _).ShouldBeFalse();
    }

    [Fact]
    public void Format_RoundTrips()
    {
        var table = new TableIdentifier("crm", "public", "orders");
        var formatted = ColumnId.Format(table, "a.b");

        formatted.ShouldBe("crm.public.orders.a.b");
        ColumnId.TryParse(formatted, out var parsedTable, out var column).ShouldBeTrue();
        parsedTable.ShouldBe(table);
        column.ShouldBe("a.b");
    }
}
