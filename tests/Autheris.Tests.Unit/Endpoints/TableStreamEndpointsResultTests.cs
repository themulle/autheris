namespace Autheris.Tests.Unit.Endpoints;

using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>The rows, masks, values and truncation signal of the bulk stream response.</summary>
public sealed class TableStreamEndpointsResultTests
{
    private static DefaultHttpContext CreateHttpContext()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "test-user"), new Claim("tenant", "default"), new Claim("sid", "S-1-5-21-test")], "Bearer"));
        var services = new ServiceCollection();
        services.AddSingleton<IOptions<GatewayOptions>>(Options.Create(new GatewayOptions()));
        context.RequestServices = services.BuildServiceProvider();
        return context;
    }

    private static TableMetadata CreateTableMetadata() => new()
    {
        Identifier = new TableIdentifier("sales", "dbo", "orders"),
        Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "sales", SourceType = "PostgreSQL" },
        PrimaryKeyColumns = ["id"],
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "integer" },
            new TableColumn { ColumnName = "item", DataType = "varchar" },
            new TableColumn { ColumnName = "price", DataType = "numeric" }
        ]
    };

    private static DataTable Rows(int rowCount)
    {
        var dt = new DataTable();
        dt.Columns.Add("id", typeof(int));
        dt.Columns.Add("item", typeof(string));
        dt.Columns.Add("price", typeof(decimal));
        for (int i = 1; i <= rowCount; i++)
        {
            dt.Rows.Add(i, $"Item {i}", (decimal)(i * 10.5));
        }

        return dt;
    }

    private static void SetJsonBody(DefaultHttpContext context, string json)
    {
        var bytes = Encoding.UTF8.GetBytes(json);
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentType = "application/json";
        context.Request.ContentLength = bytes.Length;
    }

    [Fact]
    public async Task Stream_ExecutorRowLimit_CoversTheSliceAndItsProbeRow()
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        GovernedSqlQueryRequest? captured = null;
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (req, _, writer, _) =>
            {
                captured = req;
                using var dataReader = Rows(1).CreateDataReader();
                await writer(dataReader, CancellationToken.None);
            }
        };
        SetJsonBody(context, "{\"limit\":2000}");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders", context, new InMemoryTableMetadataRepository(table), pdp, new GovernedTableReadPlanner(), sqlExecution,
            new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null, NullLoggerFactory.Instance, CancellationToken.None);

        captured.ShouldNotBeNull().RowLimit.ShouldNotBeNull().Effective(null).ShouldBe(2001);
    }

    [Fact]
    public async Task HandleBulkStreamAsync_ReaderReportingMoreRows_SetsHasMore()
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                using var dataReader = new Autheris.Application.Sql.RowLimitedDataReader(Rows(10).CreateDataReader(), 3);
                await writer(dataReader, CancellationToken.None);
            }
        };
        SetJsonBody(context, "{\"limit\":3}");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution, new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.Headers["X-Rows-Streamed"].ToString().ShouldBe("3");
        context.Response.Headers["X-Has-More"].ToString().ShouldBe("true");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(true, "Item 1")]
    [InlineData(false, null)]
    public async Task HandleBulkStreamAsync_MasksInMemoryOnlyWhenTheDatabaseDidNot(bool maskedInDatabase, string? expectedItem)
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel> { ["item"] = ColumnAccessLevel.Mask }, null, true));
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            InDbColumnMaskingExecuted = maskedInDatabase,
            OnStream = async (_, _, writer, _) =>
            {
                using var dataReader = Rows(1).CreateDataReader();
                await writer(dataReader, CancellationToken.None);
            }
        };

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution, new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.Body.Position = 0;
        var line = (await new StreamReader(context.Response.Body, Encoding.UTF8).ReadToEndAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries)[0];
        using var doc = JsonDocument.Parse(line);
        var item = doc.RootElement.GetProperty("item");
        if (expectedItem is null)
        {
            item.ValueKind.ShouldBe(JsonValueKind.Null);
        }
        else
        {
            item.GetString().ShouldBe(expectedItem);
        }
    }

    [Fact]
    public async Task HandleBulkStreamAsync_WritesDatesAndArraysLikeWebSql()
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                var dt = new DataTable();
                dt.Columns.Add("id", typeof(int));
                dt.Columns.Add("day", typeof(DateOnly));
                dt.Columns.Add("tags", typeof(int[]));
                dt.Columns.Add("ratio", typeof(double));
                dt.Rows.Add(1, new DateOnly(2026, 3, 4), new[] { 1, 2 }, double.NaN);
                using var dataReader = dt.CreateDataReader();
                await writer(dataReader, CancellationToken.None);
            }
        };

        var previous = System.Globalization.CultureInfo.CurrentCulture;
        System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("en-GB");
        try
        {
            await TableStreamEndpoints.HandleBulkStreamAsync(
                "sales", "dbo", "orders",
                context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution, new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null,
                NullLoggerFactory.Instance, CancellationToken.None);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentCulture = previous;
        }

        context.Response.Body.Position = 0;
        var line = (await new StreamReader(context.Response.Body, Encoding.UTF8).ReadToEndAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries)[0];
        using var doc = JsonDocument.Parse(line);
        doc.RootElement.GetProperty("day").GetString().ShouldBe("2026-03-04");
        doc.RootElement.GetProperty("tags").GetRawText().ShouldBe("[1,2]");
        doc.RootElement.GetProperty("ratio").GetString().ShouldBe("NaN");
    }
}
