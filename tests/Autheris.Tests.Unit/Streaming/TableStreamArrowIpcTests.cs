using System.Data;
using System.Data.Common;
using System.Security.Claims;
using System.Text;
using Apache.Arrow.Ipc;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Serialization;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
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

namespace Autheris.Tests.Unit.Streaming;

public sealed class TableStreamArrowIpcTests
{
    private static TableMetadata CreateOrdersTable() =>
        new()
        {
            Identifier = new TableIdentifier("sales", "dbo", "orders"),
            Table = new Table
            {
                TableName = "orders",
                SchemaName = "dbo",
                SourceName = "sales",
                SourceType = "PostgreSQL"
            },
            PrimaryKeyColumns = ["id"],
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "integer" },
                new TableColumn { ColumnName = "item", DataType = "varchar" },
                new TableColumn { ColumnName = "price", DataType = "numeric" }
            ]
        };

    private static DbDataReader CreateReader(int rowCount)
    {
        var dt = new DataTable();
        dt.Columns.Add("id", typeof(int));
        dt.Columns.Add("item", typeof(string));
        dt.Columns.Add("price", typeof(decimal));

        for (var i = 1; i <= rowCount; i++)
        {
            dt.Rows.Add(i, $"Item {i}", i * 10.5m);
        }

        return dt.CreateDataReader();
    }

    private static DefaultHttpContext CreateArrowRequestContext()
    {
        var context = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "alice")], "Bearer"))
        };
        var body = Encoding.UTF8.GetBytes("{\"format\":\"arrow\"}");
        context.Request.Body = new MemoryStream(body);
        context.Request.ContentType = "application/json";
        context.Request.ContentLength = body.Length;
        context.Response.Body = new MemoryStream();
        var options = Options.Create(new GatewayOptions());
        var services = new ServiceCollection();
        services.AddSingleton<IOptions<GatewayOptions>>(options);
        services.AddSingleton<IArrowExportService>(new ArrowExportService(options, NullLogger<ArrowExportService>.Instance));
        context.RequestServices = services.BuildServiceProvider();
        return context;
    }

    [Fact]
    public async Task HandleBulkStreamAsync_ArrowFormat_WritesRealSchemaWithoutInitColumnAndKeepsStreamOpen()
    {
        var context = CreateArrowRequestContext();
        var table = CreateOrdersTable();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ =>
            TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        var planner = new GovernedTableReadPlanner();
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                using var reader = CreateReader(3);
                await writer(reader, CancellationToken.None);
            }
        };
        var encoder = new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, planner, sqlExecution, encoder, StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        context.Response.Body.CanRead.ShouldBeTrue();
        context.Response.Body.CanSeek.ShouldBeTrue();

        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var arrowReader = new ArrowStreamReader(context.Response.Body, leaveOpen: true);
        var batch = await arrowReader.ReadNextRecordBatchAsync();
        batch.ShouldNotBeNull();
        using (batch)
        {
            batch.Schema.FieldsList.Select(f => f.Name).ShouldBe(["id", "item", "price"]);
            batch.Schema.FieldsList.Select(f => f.Name).ShouldNotContain("init");
            batch.Length.ShouldBe(3);
        }

        var end = await arrowReader.ReadNextRecordBatchAsync();
        end.ShouldBeNull();
        context.Response.Body.CanRead.ShouldBeTrue();
    }

    [Fact]
    public async Task HandleBulkStreamAsync_ArrowFormat_EmptyResult_WritesValidEmptyIpcStream()
    {
        var context = CreateArrowRequestContext();
        var table = CreateOrdersTable();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ =>
            TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        var planner = new GovernedTableReadPlanner();
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                using var reader = CreateReader(0);
                await writer(reader, CancellationToken.None);
            }
        };
        var encoder = new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, planner, sqlExecution, encoder, StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        context.Response.Body.CanRead.ShouldBeTrue();

        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var arrowReader = new ArrowStreamReader(context.Response.Body, leaveOpen: true);
        var batch = await arrowReader.ReadNextRecordBatchAsync();
        batch.ShouldBeNull();
        arrowReader.Schema.FieldsList.Select(f => f.Name).ShouldBe(["id", "item", "price"]);
        arrowReader.Schema.FieldsList.Select(f => f.Name).ShouldNotContain("init");
    }

    [Fact]
    public async Task HandleBulkStreamAsync_ArrowFormat_AllNullFirstMicroBatch_KeepsReaderTypesForEveryBatch()
    {
        // #2011 M-2: the first 256-row micro-batch is all-NULL in the typed columns; later batches carry values.
        var dt = new DataTable();
        dt.Columns.Add("id", typeof(int));
        dt.Columns.Add("qty", typeof(int));
        dt.Columns.Add("price", typeof(decimal));
        dt.Columns.Add("created", typeof(DateTime));
        for (var i = 1; i <= 300; i++)
        {
            if (i <= 256)
            {
                dt.Rows.Add(i, DBNull.Value, DBNull.Value, DBNull.Value);
            }
            else
            {
                dt.Rows.Add(i, i, i * 1.25m, new DateTime(2026, 12, 20, 8, 30, 0, DateTimeKind.Utc));
            }
        }

        var context = CreateArrowRequestContext();
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "orders"),
            Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "sales", SourceType = "PostgreSQL" },
            PrimaryKeyColumns = ["id"],
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "integer" },
                new TableColumn { ColumnName = "qty", DataType = "integer" },
                new TableColumn { ColumnName = "price", DataType = "numeric" },
                new TableColumn { ColumnName = "created", DataType = "timestamp" }
            ]
        };
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ =>
            TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                using var reader = dt.CreateDataReader();
                await writer(reader, CancellationToken.None);
            }
        };

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution,
            new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var arrowReader = new ArrowStreamReader(context.Response.Body, leaveOpen: true);
        var batches = new List<Apache.Arrow.RecordBatch>();
        while (await arrowReader.ReadNextRecordBatchAsync() is { } batch)
        {
            batches.Add(batch);
        }

        try
        {
            batches.Count.ShouldBe(2);
            var schema = arrowReader.Schema;
            schema.GetFieldByName("qty").DataType.ShouldBeOfType<Apache.Arrow.Types.Int32Type>();
            schema.GetFieldByName("price").DataType.ShouldBeOfType<Apache.Arrow.Types.Decimal128Type>();
            schema.GetFieldByName("created").DataType.ShouldBeOfType<Apache.Arrow.Types.TimestampType>();
            foreach (var batch in batches)
            {
                batch.Column("qty").ShouldBeOfType<Apache.Arrow.Int32Array>();
                batch.Column("price").ShouldBeOfType<Apache.Arrow.Decimal128Array>();
                batch.Column("created").ShouldBeOfType<Apache.Arrow.TimestampArray>();
            }

            batches[0].Column("qty").NullCount.ShouldBe(256);
            var last = batches[1];
            ((Apache.Arrow.Int32Array)last.Column("qty")).GetValue(0).ShouldBe(257);
            ((Apache.Arrow.Decimal128Array)last.Column("price")).GetValue(0).ShouldBe(257 * 1.25m);
            ((Apache.Arrow.TimestampArray)last.Column("created")).GetTimestamp(0)
                .ShouldBe(new DateTimeOffset(2026, 12, 20, 8, 30, 0, TimeSpan.Zero));
        }
        finally
        {
            foreach (var batch in batches)
            {
                batch.Dispose();
            }
        }
    }
}
