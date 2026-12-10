namespace Autheris.Tests.Unit.Api;

using System;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Sql.Interfaces;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

/// <summary>WebSQL statements follow the async operation polling model: 200 (synchronous contract unchanged) + Location + Retry-After on an unfinished submit, Retry-After only while active.</summary>
public sealed class WebSqlStatementOperationShapeTests
{
    private static readonly DateTimeOffset Created = DateTimeOffset.Parse("2026-12-01T10:00:00Z");

    private static async Task<(HttpResponse Response, JsonElement Body)> WriteAsync(string state, bool isSubmit)
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var status = new StatementExecutionStatus("stmt-1", state, state == "FINISHED" ? ["id"] : null, state == "FINISHED" ? [[1]] : null, 5, CreatedAt: Created);

        await WebSqlEndpoints.WriteWebSqlStatementResponseAsync(context, status, CancellationToken.None, isSubmit);

        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var doc = await JsonDocument.ParseAsync(context.Response.Body);
        return (context.Response, doc.RootElement.Clone());
    }

    [Theory]
    [InlineData("QUEUED")]
    [InlineData("RUNNING")]
    public async Task UnfinishedSubmit_Returns200LocationRetryAfter(string state)
    {
        var (response, body) = await WriteAsync(state, isSubmit: true);

        response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        response.Headers.Location.ToString().ShouldBe("/api/v1/sql/statements/stmt-1");
        response.Headers.RetryAfter.ToString().ShouldBe("2");
        body.GetProperty("id").GetString().ShouldBe("stmt-1");
        body.GetProperty("kind").GetString().ShouldBe("SQL_STATEMENT");
        body.GetProperty("state").GetString().ShouldBe(state);
        body.GetProperty("createdAt").GetDateTimeOffset().ShouldBe(Created);
        body.GetProperty("links").GetProperty("self").GetString().ShouldBe("/api/v1/sql/statements/stmt-1");
        body.GetProperty("links").GetProperty("cancel").GetString().ShouldBe("/api/v1/sql/statements/stmt-1");
        body.GetProperty("nextUri").GetString().ShouldBe("/api/v1/sql/statements/stmt-1");
    }

    [Fact]
    public async Task FinishedSubmit_Returns200WithoutRetryAfterOrLocation()
    {
        var (response, body) = await WriteAsync("FINISHED", isSubmit: true);

        response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        response.Headers.ContainsKey("Retry-After").ShouldBeFalse();
        response.Headers.ContainsKey("Location").ShouldBeFalse();
        body.TryGetProperty("nextUri", out _).ShouldBeFalse();
        (!body.GetProperty("links").TryGetProperty("cancel", out var cancel) || cancel.ValueKind == JsonValueKind.Null).ShouldBeTrue();
        body.GetProperty("data").GetArrayLength().ShouldBe(1);
    }

    [Theory]
    [InlineData("RUNNING", true)]
    [InlineData("FINISHED", false)]
    [InlineData("FAILED", false)]
    [InlineData("CANCELED", false)]
    public async Task Poll_Returns200_RetryAfterOnlyWhileActive(string state, bool expectRetryAfter)
    {
        var (response, _) = await WriteAsync(state, isSubmit: false);

        response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        response.Headers.ContainsKey("Retry-After").ShouldBe(expectRetryAfter);
        response.Headers.ContainsKey("Location").ShouldBeFalse();
    }
}
