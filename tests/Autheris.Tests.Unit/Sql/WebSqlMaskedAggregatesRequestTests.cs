namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>Issue #2022: the field <c>maskedAggregates</c> of <c>POST /api/v1/sql</c>: its one value, and the outputs it cannot be combined with.</summary>
[Trait("Category", "Security")]
public sealed class WebSqlMaskedAggregatesRequestTests
{
    private readonly RecordingSqlService _sql = new();

    private async Task<(int Status, JsonElement? Body)> PostAsync(string body, Action<HttpContext>? configure = null)
    {
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Response.Body = new MemoryStream();
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Bearer"));
        configure?.Invoke(context);

        var options = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultMaxRows = 100, MaxAllowedRows = 1000 } };
        await WebSqlEndpoints.HandleWebSqlRequest(context, _sql, Options.Create(options), NullLoggerFactory.Instance);

        context.Response.Body.Position = 0;
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync();
        return (context.Response.StatusCode, raw.StartsWith('{') ? JsonDocument.Parse(raw).RootElement.Clone() : null);
    }

    [Theory]
    [InlineData("\"null\"", MaskedAggregateMode.Null)]
    [InlineData("null", MaskedAggregateMode.Refuse)]
    public async Task TheStringNull_SetsTheOption_AndTheJsonLiteralIsTheDefault(string value, MaskedAggregateMode expected)
    {
        await PostAsync("{\"sql\":\"SELECT MAX(id) AS m FROM orders\",\"maskedAggregates\":" + value + "}");

        _sql.Requests.ShouldHaveSingleItem().MaskedAggregates.ShouldBe(expected);
    }

    [Theory]
    [InlineData("\"NULL\"")]
    [InlineData("\"refuse\"")]
    [InlineData("\"\"")]
    [InlineData("1")]
    [InlineData("false")]
    [InlineData("[]")]
    [InlineData("{\"mode\":\"null\"}")]
    public async Task AnotherValue_Is400_WithAFixedMessage_AndNothingRuns(string value)
    {
        foreach (var dryRun in new[] { string.Empty, ",\"dryRun\":true" })
        {
            var (status, body) = await PostAsync("{\"sql\":\"SELECT 1\",\"maskedAggregates\":" + value + dryRun + "}");

            status.ShouldBe(400);
            body!.Value.GetProperty("code").GetString().ShouldBe("BAD_REQUEST");
            body.Value.GetProperty("detail").GetString().ShouldBe(MaskedAggregatesOption.InvalidMessage);
        }

        _sql.Requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("{\"sql\":\"CALL sales.dbo.recalc()\",\"maskedAggregates\":\"null\"}", null, null)]
    [InlineData("{\"sql\":\"SELECT MAX(id) AS m FROM orders\",\"materialize\":true,\"maskedAggregates\":\"null\"}", null, null)]
    [InlineData("{\"sql\":\"SELECT MAX(id) AS m FROM materialized.mat_0123456789abcdef0123456789abcdef\",\"maskedAggregates\":\"null\"}", null, null)]
    [InlineData("{\"sql\":\"SELECT MAX(id) AS m FROM orders\",\"maskedAggregates\":\"null\"}", "?format=parquet", null)]
    [InlineData("{\"sql\":\"SELECT MAX(id) AS m FROM orders\",\"maskedAggregates\":\"null\"}", null, "application/vnd.apache.parquet")]
    public async Task AnOutputThatLosesTheMaskedFlag_Is400_AndNothingRuns(string body, string? query, string? accept)
    {
        var (status, json) = await PostAsync(body, context =>
        {
            if (query is not null) context.Request.QueryString = new QueryString(query);
            if (accept is not null) context.Request.Headers.Accept = accept;
        });

        status.ShouldBe(400);
        json!.Value.GetProperty("code").GetString().ShouldBe("BAD_REQUEST");
        json.Value.GetProperty("detail").GetString().ShouldBe(MaskedAggregatesOption.CombinationMessage);
        _sql.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task TheCountAndThePageOfAView_CarryTheOption()
    {
        await PostAsync("""{"sql":"SELECT region, MAX(id) AS m FROM orders GROUP BY region","maskedAggregates":"null","view":{"totalCount":true}}""");

        _sql.Requests.Count.ShouldBe(2);
        _sql.Requests.ShouldAllBe(r => r.MaskedAggregates == MaskedAggregateMode.Null);
    }

    [Fact]
    public async Task ARefusalWithAHint_ReturnsTheHintInTheProblemBody()
    {
        _sql.Failure = new MaskedAggregationException(MaskedAggregationException.UnknownTypeHint);

        var (status, body) = await PostAsync("""{"sql":"SELECT MAX(id) AS m FROM orders","maskedAggregates":"null"}""");

        status.ShouldBe(403);
        body!.Value.GetProperty("code").GetString().ShouldBe("AGGREGATION_ON_MASKED_COLUMN");
        body.Value.GetProperty("hint").GetString().ShouldBe(MaskedAggregationException.UnknownTypeHint);
    }

    /// <summary>Records every statement; a buffered read answers one value, as the count of a view needs.</summary>
    private sealed class RecordingSqlService : IGovernedSqlExecutionService
    {
        public List<GovernedSqlQueryRequest> Requests { get; } = [];

        public Exception? Failure { get; set; }

        public Task ExecuteGovernedQueryAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, Func<DbDataReader, CancellationToken, Task> rowWriter, CancellationToken ct = default)
        {
            Requests.Add(request);
            return Failure is null ? Task.CompletedTask : Task.FromException(Failure);
        }

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default)
        {
            Requests.Add(request);
            return Failure is null
                ? Task.FromResult(new GovernedSqlResult("q", ["n"], [new Dictionary<string, object?> { ["n"] = 1L }], 1, 1))
                : Task.FromException<GovernedSqlResult>(Failure);
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
