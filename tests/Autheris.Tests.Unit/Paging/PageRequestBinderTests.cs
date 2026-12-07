namespace Autheris.Tests.Unit.Paging;

using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Paging;
using Autheris.Application.Common.Paging;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Shouldly;
using Xunit;

public sealed class PageRequestBinderTests
{
    private static DefaultHttpContext Context(params (string Name, string[] Values)[] query)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        ctx.Request.Query = new QueryCollection(query.ToDictionary(static q => q.Name, static q => new StringValues(q.Values)));
        return ctx;
    }

    private static DefaultHttpContext Context(string name, string value) => Context((name, [value]));

    private static async Task<(int Status, string Body)> ExecuteAsync(DefaultHttpContext ctx, IResult result)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, new StreamReader(ctx.Response.Body, Encoding.UTF8).ReadToEnd());
    }

    [Fact]
    public void Defaults_Apply_When_Nothing_Is_Given()
    {
        var ctx = Context();

        PageRequestBinder.TryBind(ctx.Request, PagingLimits.Standard, out var page, out var problem).ShouldBeTrue();
        problem.ShouldBeNull();
        page.ShouldBe(new PageRequest(null, 50));

        PageRequestBinder.TryBind(ctx.Request, PagingLimits.Feed, out page, out _).ShouldBeTrue();
        page.Limit.ShouldBe(100);
    }

    [Fact]
    public void Cursor_And_Limit_Are_Bound_Within_Range()
    {
        var ctx = Context(("cursor", ["abc"]), ("limit", ["200"]));

        PageRequestBinder.TryBind(ctx.Request, PagingLimits.Standard, out var page, out _).ShouldBeTrue();
        page.ShouldBe(new PageRequest("abc", 200));

        // An empty cursor is not silently read as the first page: it is handed on and refused by the cursor check.
        var empty = Context(("limit", ["1"]), ("cursor", [""]));
        PageRequestBinder.TryBind(empty.Request, PagingLimits.Standard, out page, out _).ShouldBeTrue();
        page.ShouldBe(new PageRequest(string.Empty, 1));

        var mixedCase = Context(("LIMIT", ["7"]), ("Cursor", ["c"]));
        PageRequestBinder.TryBind(mixedCase.Request, PagingLimits.Standard, out page, out _).ShouldBeTrue();
        page.ShouldBe(new PageRequest("c", 7));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("201")]
    [InlineData("-1")]
    [InlineData("+5")]
    [InlineData("abc")]
    [InlineData("")]
    [InlineData("5.5")]
    [InlineData("99999999999999999999")]
    public async Task Limit_Zero_Over_Max_NonNumeric_Returns_400(string value)
    {
        var ctx = Context("limit", value);

        PageRequestBinder.TryBind(ctx.Request, PagingLimits.Standard, out _, out var problem).ShouldBeFalse();

        var (status, body) = await ExecuteAsync(ctx, problem!);
        status.ShouldBe(StatusCodes.Status400BadRequest);
        using var json = JsonDocument.Parse(body);
        json.RootElement.GetProperty("code").GetString().ShouldBe("INVALID_QUERY");
        if (value is "abc" or "99999999999999999999")
        {
            body.ShouldNotContain(value);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Limit_Zero_Over_Max_NonNumeric_Repeated_Returns_400()
    {
        // SEC-1620-10
        // Out of range is rejected, never clamped, for both the standard and the feed maximum.
        PageRequestBinder.TryBind(Context("limit", "500").Request, PagingLimits.Standard, out _, out var tooBig).ShouldBeFalse();
        (await ExecuteAsync(Context(), tooBig!)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        PageRequestBinder.TryBind(Context("limit", "500").Request, PagingLimits.Feed, out var page, out _).ShouldBeTrue();
        page.Limit.ShouldBe(500);
        PageRequestBinder.TryBind(Context("limit", "501").Request, PagingLimits.Feed, out _, out _).ShouldBeFalse();

        // A repeated value is ambiguous and rejected, also when both values are valid.
        PageRequestBinder.TryBind(Context(("limit", ["5", "6"])).Request, PagingLimits.Standard, out _, out var repeatedLimit).ShouldBeFalse();
        (await ExecuteAsync(Context(), repeatedLimit!)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        PageRequestBinder.TryBind(Context(("cursor", ["a", "b"])).Request, PagingLimits.Standard, out _, out var repeatedCursor).ShouldBeFalse();
        (await ExecuteAsync(Context(), repeatedCursor!)).Status.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Theory]
    [InlineData("pageSize")]
    [InlineData("page_size")]
    [InlineData("page")]
    [InlineData("offset")]
    [InlineData("after")]
    [InlineData("first")]
    [InlineData("skip")]
    [InlineData("top")]
    [InlineData("$top")]
    [InlineData("$skip")]
    [InlineData("PAGESIZE")]
    public async Task Legacy_Names_Return_400(string name)
    {
        var ctx = Context(name, "SENTINEL_VALUE_9");

        PageRequestBinder.TryBind(ctx.Request, PagingLimits.Standard, out _, out var problem).ShouldBeFalse();

        var (status, body) = await ExecuteAsync(ctx, problem!);
        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldContain("INVALID_QUERY");
        body.ShouldNotContain("SENTINEL_VALUE_9");
    }

    [Theory]
    [InlineData("since")]
    [InlineData("updatedSince")]
    [InlineData("changedSince")]
    public async Task Route_Retired_Names_Return_400(string name)
    {
        var ctx = Context(name, "SENTINEL_VALUE_9");

        PageRequestBinder.TryBind(ctx.Request, PagingLimits.Standard, out _, out var problem, "since", "updatedSince", "changedSince").ShouldBeFalse();
        var (status, body) = await ExecuteAsync(ctx, problem!);
        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("SENTINEL_VALUE_9");

        // The same name is an ordinary filter on a route that did not retire it.
        PageRequestBinder.TryBind(ctx.Request, PagingLimits.Standard, out _, out _).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Retired_Names_Return_400_Without_Echo()
    {
        // SEC-1620-13
        const string secret = "ECHO_CANARY_4711";
        foreach (var name in PageRequestBinder.LegacyNames.Concat(["since", "changedSince", "updatedSince"]))
        {
            var ctx = Context(name, secret);

            PageRequestBinder.TryBind(ctx.Request, PagingLimits.Standard, out _, out var problem, "since", "changedSince", "updatedSince").ShouldBeFalse(name);

            var (status, body) = await ExecuteAsync(ctx, problem!);
            status.ShouldBe(StatusCodes.Status400BadRequest, name);
            body.ShouldNotContain(secret, customMessage: name);
        }

        // A rejected limit and cursor value is not echoed either.
        var badLimit = Context(("limit", [secret]), ("cursor", [secret]));
        PageRequestBinder.TryBind(badLimit.Request, PagingLimits.Standard, out _, out var limitProblem).ShouldBeFalse();
        (await ExecuteAsync(badLimit, limitProblem!)).Body.ShouldNotContain(secret);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Retired_Name_Wins_Over_Known_Branches()
    {
        // SEC-1620-13: a retired name is refused even when it is also a name the binder reads, and before a bad value is judged.
        var ctx = Context(("cursor", ["x"]), ("limit", ["abc"]));
        PageRequestBinder.TryBind(ctx.Request, PagingLimits.Standard, out _, out var problem, "cursor").ShouldBeFalse();
        var (_, body) = await ExecuteAsync(ctx, problem!);
        body.ShouldContain("'cursor' is not supported");

        var limit = Context("limit", "5");
        PageRequestBinder.TryBind(limit.Request, PagingLimits.Standard, out _, out _, "limit").ShouldBeFalse();
    }
}
