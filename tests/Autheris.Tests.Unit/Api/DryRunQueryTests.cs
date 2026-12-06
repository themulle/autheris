namespace Autheris.Tests.Unit.Api;

using Autheris.Api.Endpoints;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Shouldly;
using Xunit;

public sealed class DryRunQueryTests
{
    private static HttpContext Ctx(string query)
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.QueryString = new QueryString(query);
        return ctx;
    }

    [Theory]
    [InlineData("", false)]
    [InlineData("?dryRun=false", false)]
    [InlineData("?dryRun=FALSE", false)]
    [InlineData("?dryRun=true", true)]
    [InlineData("?dryRun=TRUE", true)]
    public void Valid_values_parse(string query, bool expected)
    {
        DryRunQuery.TryRead(Ctx(query), out var dryRun, out var error).ShouldBeTrue();

        dryRun.ShouldBe(expected);
        error.ShouldBeNull();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("?dryRun=yes")]
    [InlineData("?dryRun=1")]
    [InlineData("?dryRun=")]
    [InlineData("?dryRun=tru")]
    [InlineData("?dryRun=true,true")]
    public void Invalid_value_returns_400_and_never_applies(string query)
    {
        DryRunQuery.TryRead(Ctx(query), out var dryRun, out var error).ShouldBeFalse();

        dryRun.ShouldBeFalse();
        ((IStatusCodeHttpResult)error!).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("?dryRun=true&dryRun=true")]
    [InlineData("?dryRun=true&dryRun=false")]
    [InlineData("?dryRun=false&dryRun=true")]
    public void Duplicate_values_return_400(string query)
    {
        DryRunQuery.TryRead(Ctx(query), out _, out var error).ShouldBeFalse();

        ((IStatusCodeHttpResult)error!).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }
}
