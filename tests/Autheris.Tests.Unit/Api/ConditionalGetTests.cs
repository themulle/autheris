namespace Autheris.Tests.Unit.Api;

using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Caching;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

public sealed class ConditionalGetTests
{
    private static readonly byte[] Body = Encoding.UTF8.GetBytes("{\"a\":1}");

    private static DefaultHttpContext NewContext(string? ifNoneMatch = null)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        if (ifNoneMatch is not null)
        {
            ctx.Request.Headers.IfNoneMatch = ifNoneMatch;
        }
        return ctx;
    }

    private static async Task<(int Status, string Body)> RunAsync(IResult result, DefaultHttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    private static async Task<string> FirstETagAsync()
    {
        var ctx = NewContext();
        await RunAsync(ConditionalGet.Respond(ctx, Body, "application/json"), ctx);
        return ctx.Response.Headers.ETag.ToString();
    }

    [Fact]
    public async Task Respond_SetsWeakETagOfBody_And200()
    {
        var ctx = NewContext();
        var (status, text) = await RunAsync(ConditionalGet.Respond(ctx, Body, "application/json"), ctx);

        status.ShouldBe(200);
        text.ShouldBe("{\"a\":1}");
        Regex.IsMatch(ctx.Response.Headers.ETag.ToString(), "^W/\"[0-9a-f]{32}\"$").ShouldBeTrue();
        (await FirstETagAsync()).ShouldBe(ctx.Response.Headers.ETag.ToString());
    }

    [Fact]
    public async Task Respond_DifferentBody_DifferentETag()
    {
        var ctx = NewContext();
        await RunAsync(ConditionalGet.Respond(ctx, Encoding.UTF8.GetBytes("{\"a\":2}"), "application/json"), ctx);
        ctx.Response.Headers.ETag.ToString().ShouldNotBe(await FirstETagAsync());
    }

    [Theory]
    [InlineData("exact")]
    [InlineData("star")]
    [InlineData("list")]
    [InlineData("strong-form")]
    public async Task Respond_Returns304_WithEmptyBody_WhenIfNoneMatchMatches(string kind)
    {
        var tag = await FirstETagAsync();
        var header = kind switch
        {
            "exact" => tag,
            "star" => "*",
            "list" => $"\"other\", {tag} ,W/\"x\"",
            _ => tag[2..],
        };
        var ctx = NewContext(header);

        var (status, text) = await RunAsync(ConditionalGet.Respond(ctx, Body, "application/json"), ctx);

        status.ShouldBe(304);
        text.ShouldBeEmpty();
        ctx.Response.Headers.ETag.ToString().ShouldBe(tag);
    }

    [Fact]
    public async Task Respond_Returns200_WhenIfNoneMatchDiffers()
    {
        var ctx = NewContext("W/\"deadbeef\"");
        var (status, text) = await RunAsync(ConditionalGet.Respond(ctx, Body, "application/json"), ctx);
        status.ShouldBe(200);
        text.ShouldNotBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Headers_PrivateNoCache_NeverPublic_AndVary()
    {
        // SEC-1626-12
        var ctx = NewContext();
        ctx.Response.Headers.Vary = "Origin";
        await RunAsync(ConditionalGet.Respond(ctx, Body, "application/json"), ctx);

        var cacheControl = ctx.Response.Headers.CacheControl.ToString();
        cacheControl.ShouldBe("private, no-cache");
        cacheControl.ShouldNotContain("public");
        cacheControl.ShouldNotContain("max-age");
        var vary = ctx.Response.Headers.Vary.ToString();
        vary.ShouldContain("Authorization");
        vary.ShouldContain("Cookie");
        vary.ShouldContain("Accept");
        vary.ShouldContain("Origin");
        ctx.Response.Headers.XContentTypeOptions.ToString().ShouldBe("nosniff");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OversizedOrMalformedIfNoneMatch_ReturnsFullBody()
    {
        // SEC-1626-13
        var tag = await FirstETagAsync();
        var tooLong = new string('a', ConditionalGet.MaxIfNoneMatchLength) + "," + tag;
        var tooMany = string.Join(",", Enumerable.Repeat("\"x\"", ConditionalGet.MaxIfNoneMatchCandidates)) + "," + tag;
        foreach (var header in new[] { tooLong, tooMany, ",,,", "W/", "\"unterminated", "*x" })
        {
            var ctx = NewContext(header);
            var (status, text) = await RunAsync(ConditionalGet.Respond(ctx, Body, "application/json"), ctx);
            status.ShouldBe(200, header.Length > 40 ? header[..40] : header);
            text.ShouldNotBeEmpty();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Errors_DoNotCarryETag()
    {
        // SEC-1626-14
        foreach (var status in new[] { 401, 403, 404, 500 })
        {
            var ctx = NewContext("*");
            var result = await ConditionalGet.RespondAsync(ctx, Results.StatusCode(status));
            await RunAsync(result, ctx);

            ctx.Response.StatusCode.ShouldBe(status);
            ctx.Response.Headers.ContainsKey("ETag").ShouldBeFalse();
            ctx.Response.Headers.CacheControl.ToString().ShouldNotContain("no-cache");
        }
    }

    [Fact]
    public async Task RespondAsync_Hashes200BodyOfInnerResult()
    {
        var ctx = NewContext();
        var (status, text) = await RunAsync(await ConditionalGet.RespondAsync(ctx, Results.Ok(new { a = 1 })), ctx);
        status.ShouldBe(200);
        text.ShouldBe("{\"a\":1}");
        ctx.Response.Headers.ETag.ToString().ShouldStartWith("W/\"");
    }

    /// <summary>The last row shows that the request is refused before the pipeline without the encoding, so the others prove its effect.</summary>
    [Theory]
    [InlineData("If-None-Match: \u00cb", true, "HTTP/1.1 200")]
    [InlineData("If-None-Match: \"\u00e9\", *", true, "HTTP/1.1 304")]
    [InlineData("If-Match: \"\u00e9\"", true, "HTTP/1.1 200")]
    [InlineData("X-Other: \u00cb", true, "HTTP/1.1 400")]
    [InlineData("If-None-Match: \u00cb", false, "HTTP/1.1 400")]
    public async Task Entity_tag_with_bytes_above_ascii_reaches_the_endpoint(string header, bool withEncoding, string expectedStart)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 0);
            if (withEncoding)
            {
                options.RequestHeaderEncodingSelector = ConditionalGet.RequestHeaderEncoding;
            }
        });
        await using var app = builder.Build();
        app.MapGet("/", (HttpContext context) => ConditionalGet.Respond(context, Body, "application/json"));
        await app.StartAsync();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, new Uri(app.Urls.Single()).Port);
        await using var stream = client.GetStream();
        await stream.WriteAsync(Encoding.Latin1.GetBytes($"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{header}\r\n\r\n"));
        var answer = await new StreamReader(stream, Encoding.Latin1).ReadToEndAsync();

        answer.ShouldStartWith(expectedStart);
    }

    [Fact]
    public void Program_reads_entity_tags_with_this_encoding()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Autheris.sln")))
        {
            root = root.Parent;
        }

        File.ReadAllText(Path.Combine(root.ShouldNotBeNull().FullName, "src", "Autheris.Api", "Program.cs"))
            .ShouldContain("options.RequestHeaderEncodingSelector = Autheris.Api.Endpoints.Caching.ConditionalGet.RequestHeaderEncoding;");
    }
}
