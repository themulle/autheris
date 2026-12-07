namespace Autheris.Tests.Unit.Api;

using System.Linq;
using Autheris.Api.Endpoints;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Shouldly;
using Xunit;

public sealed class IfMatchPreconditionTests
{
    private static HttpContext Ctx(params string[] ifMatch)
    {
        var ctx = new DefaultHttpContext();
        if (ifMatch.Length > 0)
        {
            ctx.Request.Headers.IfMatch = ifMatch;
        }

        return ctx;
    }

    [Fact]
    public void Absent_header_is_unconditional()
    {
        IfMatchPrecondition.TryRead(Ctx(), required: false, out var expected, out var error).ShouldBeTrue();

        expected.ShouldBeNull();
        error.ShouldBeNull();
    }

    [Fact]
    public void Absent_header_when_required_is_428()
    {
        IfMatchPrecondition.TryRead(Ctx(), required: true, out _, out var error).ShouldBeFalse();

        ((IStatusCodeHttpResult)error!).StatusCode.ShouldBe(StatusCodes.Status428PreconditionRequired);
    }

    [Fact]
    public void Star_and_lists_parse()
    {
        IfMatchPrecondition.TryRead(Ctx("*"), false, out var star, out _).ShouldBeTrue();
        star.ShouldBe(["*"]);

        IfMatchPrecondition.TryRead(Ctx("\"abc\", \"d-e_f\""), false, out var list, out _).ShouldBeTrue();
        list.ShouldBe(["abc", "d-e_f"]);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Weak_tag_is_normalized()
    {
        IfMatchPrecondition.TryRead(Ctx("W/\"abc\""), false, out var expected, out var error).ShouldBeTrue();

        expected.ShouldBe(["abc"]);
        error.ShouldBeNull();
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("abc")]
    [InlineData("\"abc")]
    [InlineData("\"a b\"")]
    [InlineData("\"a\\\"b\"")]
    [InlineData("\"\"")]
    [InlineData("\"abc\",")]
    [InlineData("\"abc\",,\"def\"")]
    [InlineData("*,\"abc\"")]
    [InlineData("\"ab+c\"")]
    public void Malformed_header_returns_412_and_no_write(string header)
    {
        IfMatchPrecondition.TryRead(Ctx(header), false, out var expected, out var error).ShouldBeFalse();

        expected.ShouldBeNull();
        var status = (IStatusCodeHttpResult)error!;
        status.StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Oversized_header_or_too_many_tags_returns_412()
    {
        var tooMany = string.Join(',', Enumerable.Range(0, IfMatchPrecondition.MaxTagCount + 1).Select(i => $"\"t{i}\""));
        IfMatchPrecondition.TryRead(Ctx(tooMany), false, out _, out var manyError).ShouldBeFalse();
        ((IStatusCodeHttpResult)manyError!).StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);

        var longTag = "\"" + new string('a', IfMatchPrecondition.MaxTagLength + 1) + "\"";
        IfMatchPrecondition.TryRead(Ctx(longTag), false, out _, out var longError).ShouldBeFalse();
        ((IStatusCodeHttpResult)longError!).StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);

        var huge = "\"" + new string('a', IfMatchPrecondition.MaxHeaderLength) + "\"";
        IfMatchPrecondition.TryRead(Ctx(huge), false, out _, out var hugeError).ShouldBeFalse();
        ((IStatusCodeHttpResult)hugeError!).StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Star_on_missing_resource_returns_412()
    {
        // The reader accepts the wildcard; the service refuses it for a resource that does not exist.
        IfMatchPrecondition.TryRead(Ctx("*"), false, out var expected, out _).ShouldBeTrue();

        Autheris.Application.Common.EntityTagMatch.Matches(expected, null).ShouldBeFalse();
    }

    [Fact]
    public void ToETag_is_a_strong_quoted_tag() => IfMatchPrecondition.ToETag("abc").ShouldBe("\"abc\"");
}
