namespace Autheris.Tests.Unit.GraphQL;

using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Mcp;
using Autheris.Tests.Common;
using HotChocolate.Execution;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>A product load failure on the table fast path of an MCP tool answers with the product code, not EXECUTION_FAILED.</summary>
public sealed class McpProductLoadFastPathTests
{
    private static readonly TableIdentifier Product = new("sales", "public", "orders_product");

    private static async Task<JsonElement> RunAsync(Exception failure)
    {
        var gateway = Substitute.For<IGatewayExecutionService>();
        gateway.ExecuteTableQueryAsync(
                Arg.Any<ClaimsPrincipal?>(), Arg.Any<TableIdentifier>(), Arg.Any<int?>(), Arg.Any<int?>(),
                Arg.Any<IReadOnlyDictionary<string, object?>?>(), Arg.Any<IReadOnlyList<string>?>(),
                Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>())
            .Returns<Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)>>(_ => throw failure);

        var executor = new GatewayMcpQueryExecutor(
            Substitute.For<IRequestExecutorProvider>(),
            gateway,
            NullLogger<GatewayMcpQueryExecutor>.Instance,
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions()),
            new PersistedToolValidator());
        var session = new McpSessionContext("sess", "agent", "tenant-a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(5),
            UserSid: "S-1-5-21-1", Roles: [], GroupSids: []);
        var tool = new McpToolDefinition("query_orders_product", "d", """{"type":"object","properties":{}}""", string.Empty, Product);

        var json = await executor.ExecuteOperationAsync(tool, "{}", session);
        json.ShouldNotContain("secret-definer-table");
        return JsonDocument.Parse(json).RootElement.GetProperty("error").Clone();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task McpQueryDataset_ProductStale_AnswersProductStaleNotExecutionFailed()
    {
        var error = await RunAsync(new ProductLoadException(ProductErrorCodes.Stale));

        error.GetProperty("code").GetString().ShouldBe("PRODUCT_STALE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task McpQueryDataset_ProductUnavailable_WrappedInAggregate_KeepsCodeAndRetryAfter()
    {
        var error = await RunAsync(new AggregateException(new ProductLoadException(ProductErrorCodes.Unavailable, new InvalidOperationException("secret-definer-table"))));

        error.GetProperty("code").GetString().ShouldBe("PRODUCT_UNAVAILABLE");
        error.GetProperty("retryAfterSeconds").GetInt32().ShouldBe(5);
    }

    [Theory]
    [InlineData("PRODUCT_STALE", 5)]
    [InlineData("PRODUCT_UNAVAILABLE", 5)]
    [InlineData("PRODUCT_LOAD_IN_PROGRESS", 5)]
    [InlineData("PRODUCT_BASE_OBJECT_INACTIVE", 5)]
    [InlineData("PRODUCT_LOAD_FAILED", 5)]
    [InlineData("PRODUCT_LIMIT_EXCEEDED", null)]
    [InlineData("PRODUCT_DEFINITION_CHANGED", null)]
    [Trait("Category", "Security")]
    public void McpQuerySql_ProductLoadFailure_SurvivesEnvelopeNormalization(string code, int? retryAfter)
    {
        // The normalizer of the MCP server drops any code outside the catalogue to EXECUTION_FAILED.
        var mapped = GatewayMcpQueryExecutor.CreateMappedErrorResult("tenant_a", "query_sql", new ProductLoadException(code, new InvalidOperationException("secret-definer-table")));

        var normalized = McpToolError.Normalize(mapped, "query_sql");

        normalized.ShouldNotContain("secret-definer-table");
        var error = JsonDocument.Parse(normalized).RootElement.GetProperty("error");
        error.GetProperty("code").GetString().ShouldBe(code);
        error.GetProperty("message").GetString().ShouldNotBe(McpErrorCodes.FixedMessage(McpErrorCodes.ExecutionFailed));
        (error.TryGetProperty("retryAfterSeconds", out var retry) ? retry.GetInt32() : (int?)null).ShouldBe(retryAfter);
    }
}
