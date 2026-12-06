namespace Autheris.Tests.Unit.DataApi;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>REST data API: <c>count</c> and <c>after</c> parameters, <c>totalCount</c>/<c>nextCursor</c> members and their error answers.</summary>
public sealed class DatasetDataEndpointsCountCursorTests
{
    private static async Task<(int Status, JsonElement Body, string Raw, DatasetQueryRequest? Request)> RunAsync(
        string query,
        Func<DatasetQueryRequest, DatasetQueryEnvelope>? respond = null,
        Exception? thrown = null)
    {
        var ctx = new DefaultHttpContext();
        ctx.Response.Body = new MemoryStream();
        ctx.Request.QueryString = new QueryString(query);
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u"), new Claim("tenant", "default")], "Bearer"));

        var service = new CapturingQueryService(request => thrown is not null ? throw thrown : respond?.Invoke(request) ?? Envelope());

        await DatasetDataEndpoints.HandleQueryThreePartAsync("sales", "dbo", "customers", ctx, service, NullLoggerFactory.Instance, CancellationToken.None);
        ctx.Response.Body.Position = 0;
        var raw = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        return (ctx.Response.StatusCode, JsonDocument.Parse(raw).RootElement.Clone(), raw, service.Captured);
    }

    private static DatasetQueryEnvelope Envelope(long? total = null, string? next = null) =>
        new("sales.dbo.customers", 0, 0, 50, next is not null, [], new List<IReadOnlyDictionary<string, object?>>())
        {
            TotalCount = total,
            NextCursor = next
        };

    [Fact]
    public async Task CountAndAfter_AreForwarded_AndMembersWritten()
    {
        var (status, body, _, request) = await RunAsync("?count=true&after=abc", _ => Envelope(total: 1234, next: "next-cursor"));

        status.ShouldBe(200);
        request!.IncludeTotalCount.ShouldBeTrue();
        request.After.ShouldBe("abc");
        body.GetProperty("totalCount").GetInt64().ShouldBe(1234);
        body.GetProperty("nextCursor").GetString().ShouldBe("next-cursor");
    }

    [Fact]
    public async Task WithoutCount_ResponseHasNoTotalCountOrCursorMembers()
    {
        var (status, body, _, request) = await RunAsync("");

        status.ShouldBe(200);
        request!.IncludeTotalCount.ShouldBeFalse();
        request.After.ShouldBeNull();
        body.TryGetProperty("totalCount", out _).ShouldBeFalse();
        body.TryGetProperty("nextCursor", out _).ShouldBeFalse();
    }

    [Theory]
    [InlineData("?count=yes")]
    [InlineData("?count=true&count=false")]
    [InlineData("?after=")]
    [InlineData("?after=a&after=b")]
    public async Task MalformedCountOrAfter_Is400InvalidQuery(string query)
    {
        var (status, body, _, request) = await RunAsync(query);

        status.ShouldBe(400);
        body.GetProperty("code").GetString().ShouldBe("INVALID_QUERY");
        request.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvalidCursor_Answers400InvalidCursor()
    {
        var (status, body, raw, _) = await RunAsync("?after=forged", thrown: new InvalidCursorException("INVALID_CURSOR: mac_mismatch for tenant t-secret"));

        status.ShouldBe(400);
        body.GetProperty("code").GetString().ShouldBe("INVALID_CURSOR");
        raw.ShouldNotContain("mac_mismatch");
        raw.ShouldNotContain("t-secret");
    }

    [Fact]
    public async Task KeysetUnavailable_Answers400_WithFixedText()
    {
        var (status, body, raw, _) = await RunAsync("?after=x", thrown: new KeysetStreamingUnavailableException("KEYSET_STREAMING_UNAVAILABLE: Primary key column 'ssn' is masked"));

        status.ShouldBe(400);
        body.GetProperty("code").GetString().ShouldBe("KEYSET_STREAMING_UNAVAILABLE");
        raw.ShouldNotContain("ssn");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TotalCountUnavailable_Answers501_NeverAPartialCount()
    {
        var (status, body, raw, _) = await RunAsync("?count=true", thrown: new TotalCountUnavailableException());

        status.ShouldBe(501);
        body.GetProperty("code").GetString().ShouldBe("NOT_IMPLEMENTED");
        raw.ShouldNotContain("totalCount");
    }

    private sealed class CapturingQueryService(Func<DatasetQueryRequest, DatasetQueryEnvelope> respond) : IGovernedDataQueryService
    {
        public DatasetQueryRequest? Captured { get; private set; }

        public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, RequestContext context, CancellationToken ct = default)
        {
            Captured = request;
            return Task.FromResult(respond(request));
        }
    }
}
