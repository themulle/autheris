using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Api.Mcp;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Products;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Interceptors;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using HotChocolate.Execution;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;

namespace Autheris.Tests.Unit.Products;

/// <summary>
/// A result with rows of a data product that could not be refreshed carries their load time on every channel. The execution behind the channel
/// reports it as the product reader does (<see cref="ProductAvailabilityTests"/> covers the reader); a current result carries nothing.
/// </summary>
public sealed class StaleReadsChannelTests
{
    private static readonly DateTimeOffset LoadedAt = new(2026, 12, 1, 8, 30, 0, TimeSpan.Zero);
    private const string Wire = "2026-12-01T08:30:00.0000000Z";
    private static readonly ClaimsPrincipal User = new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "alice"), new Claim("sub", "alice")], "Test"));

    [Fact]
    public async Task Collectors_nest_keep_the_oldest_time_and_do_not_mix_concurrent_calls()
    {
        using var outer = StaleReads.Collect();
        var other = Task.Run(async () =>
        {
            using var mine = StaleReads.Collect();
            await Task.Yield();
            return mine.AsOf;
        });
        using (var inner = StaleReads.Collect())
        {
            await ReportAsync(LoadedAt.AddMinutes(5));
            await ReportAsync(LoadedAt);
            await ReportAsync(null);
            inner.AsOf.ShouldBe(LoadedAt);
        }

        outer.AsOf.ShouldBe(LoadedAt);
        StaleReads.AsOf.ShouldBe(LoadedAt);
        (await other).ShouldBeNull();

        static async Task ReportAsync(DateTimeOffset? at)
        {
            await Task.Yield();
            StaleReads.Report(at);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Http_answer_has_the_header(bool stale)
    {
        var response = new StartableResponse();
        var context = new DefaultHttpContext();
        context.Features.Set<IHttpResponseFeature>(response);

        await new StaleReadsHeaderMiddleware(async _ => await ReadAsync(stale)).InvokeAsync(context);
        await response.StartAsync();

        response.Headers[StaleReads.HeaderName].ToString().ShouldBe(stale ? Wire : string.Empty);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WebSql_body_has_the_field(bool stale)
    {
        var context = new DefaultHttpContext { User = User };
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("""{"sql":"SELECT id FROM products.sales.orders_view"}"""));
        context.Response.Body = new MemoryStream();
        var options = Options.Create(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultMaxRows = 100, MaxAllowedRows = 1000 } });

        await new StaleReadsHeaderMiddleware(c => WebSqlEndpoints.HandleWebSqlRequest(c, new ProductSql(stale), options, NullLoggerFactory.Instance)).InvokeAsync(context);

        StaleAsOf(await BodyAsync(context)).ShouldBe(stale ? Wire : null);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Statement_keeps_the_time_for_every_later_poll(bool stale)
    {
        var services = new ServiceCollection().AddScoped<IGovernedSqlExecutionService>(_ => new ProductSql(stale)).BuildServiceProvider();
        using var manager = new WebSqlStatementManager(services.GetRequiredService<IServiceScopeFactory>());
        var submitted = await manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT id FROM products.sales.orders_view"), User, new Sid("alice"), TimeSpan.FromSeconds(10));

        var status = await manager.GetStatusOrWaitAsync(submitted.StatementId, User, new Sid("alice"), TimeSpan.FromSeconds(10));

        status.State.ShouldBe("FINISHED", status.ErrorMessage);
        status.StaleAsOf.ShouldBe(stale ? LoadedAt : null);
        using var poll = StaleReads.Collect();
        var webSql = Context();
        await WebSqlEndpoints.WriteWebSqlStatementResponseAsync(webSql, status, CancellationToken.None);
        StaleAsOf(await BodyAsync(webSql)).ShouldBe(stale ? Wire : null);
        poll.AsOf.ShouldBe(status.StaleAsOf, "the poll is a request of its own; its header comes from here");

        var trino = Context();
        await TrinoQueryResultsWriter.WriteAsync(trino, status, token: 0);
        var names = (await BodyAsync(trino)).TryGetProperty("warnings", out var warnings)
            ? warnings.EnumerateArray().Select(static w => w.GetProperty("warningCode").GetProperty("name").GetString()).ToArray()
            : [];
        names.ShouldBe(stale ? ["AUTHERIS_STALE_DATA"] : []);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Async_job_keeps_the_time_of_its_result(bool stale)
    {
        var directory = Path.Combine(Path.GetTempPath(), "autheris-stale-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            IAuditLogRepository audit = new InMemoryAuditLogRepository();
            var options = Options.Create(new GatewayOptions());
            var manager = new AsyncQueryJobManager(audit, environment: new TestHostEnvironment { ContentRootPath = directory }, options: options);
            var services = new ServiceCollection().AddScoped<IGovernedSqlExecutionService>(_ => new ProductSql(stale)).BuildServiceProvider();
            var worker = new AsyncQueryJobBackgroundWorker(
                manager, manager, services.GetRequiredService<IServiceScopeFactory>(), audit, NullLogger<AsyncQueryJobBackgroundWorker>.Instance, options);
            var submitted = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1", MaxRows: 10), User);
            await worker.StartAsync(CancellationToken.None);
            AsyncJobDescriptor? job = null;
            await WaitHelper.WaitUntil(
                async () => (job = await manager.GetJobAsync(submitted.JobId, "alice"))?.State == AsyncJobState.Completed,
                TimeSpan.FromSeconds(10),
                pollInterval: TimeSpan.FromMilliseconds(50));
            await worker.StopAsync(CancellationToken.None);

            job!.StaleAsOf.ShouldBe(stale ? LoadedAt : null);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task GraphQl_answer_has_the_extension(bool stale)
    {
        var executor = await new ServiceCollection()
            .AddGraphQLServer()
            .AddQueryType(d => d.Name("Query").Field("orders").Type<HotChocolate.Types.IntType>().Resolve(async _ =>
            {
                await ReadAsync(stale);
                return 1;
            }))
            .UseRequest<StaleReadsMiddleware>()
            .UseDefaultPipeline()
            .BuildRequestExecutorAsync();

        var result = (await executor.ExecuteAsync("{ orders }")).ExpectOperationResult();

        (result.Extensions is { } extensions && extensions.TryGetValue(StaleReads.FieldName, out var asOf) ? asOf : null).ShouldBe(stale ? Wire : null);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Mcp_result_has_the_field(bool stale)
    {
        var services = new ServiceCollection()
            .AddSingleton<IHttpContextAccessor>(new HttpContextAccessor
            {
                HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-USER")], "Bearer")) }
            })
            .AddSingleton(Options.Create(new GatewayOptions()))
            .AddSingleton<IAiDataGuardrailService>(new ProductTool(stale));
        await using var provider = services.BuildServiceProvider();

        var result = await GatewayMcpServer.CallGuardedToolAsync(provider, "query_sql", "{}", CancellationToken.None);

        result.IsError.ShouldBe(false);
        result.Meta![StaleReads.FieldName]?.GetValue<string>().ShouldBe(stale ? Wire : null);
        using var body = JsonDocument.Parse(((ModelContextProtocol.Protocol.TextContentBlock)result.Content[0]).Text);
        StaleAsOf(body.RootElement).ShouldBe(stale ? Wire : null);
        body.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(1);
    }

    [Theory]
    [InlineData("{}", "{\"staleAsOf\":\"" + Wire + "\"}")]
    [InlineData(" { \"rows\":[] }", "{\"staleAsOf\":\"" + Wire + "\",\"rows\":[] }")]
    [InlineData("[1]", "[1]")]
    [InlineData("", "")]
    public void Only_a_json_object_gets_the_field(string json, string expected) => StaleReads.Mark(json, LoadedAt).ShouldBe(expected);

    /// <summary>What a product read does: asynchronous work, then the report.</summary>
    private static async Task ReadAsync(bool stale)
    {
        await Task.Yield();
        StaleReads.Report(stale ? LoadedAt : null);
    }

    private static string? StaleAsOf(JsonElement body) => body.TryGetProperty(StaleReads.FieldName, out var value) ? value.GetString() : null;

    private static DefaultHttpContext Context()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static async Task<JsonElement> BodyAsync(HttpContext context)
    {
        context.Response.Body.Position = 0;
        using var document = await JsonDocument.ParseAsync(context.Response.Body);
        return document.RootElement.Clone();
    }

    private sealed class ProductTool(bool stale) : IAiDataGuardrailService
    {
        public async ValueTask<McpToolCallResult> ExecuteToolWithGuardrailAsync(McpToolCallRequest request, McpSessionContext sessionContext, CancellationToken cancellationToken = default)
        {
            await ReadAsync(stale);
            return new McpToolCallResult(true, """{"rows":[{"id":1}],"rowCount":1}""");
        }
    }

    private sealed class ProductSql(bool stale) : IGovernedSqlExecutionService
    {
        public async Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default)
        {
            await ReadAsync(stale);
            return new GovernedSqlResult(request.Sql, ["id"], [new Dictionary<string, object?> { ["id"] = 1 }], 1, 1);
        }

        public async Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter, CancellationToken ct = default)
        {
            await ReadAsync(stale);
            using var table = new DataTable();
            table.Columns.Add("id", typeof(int));
            table.Rows.Add(1);
            await using var reader = table.CreateDataReader();
            await rowWriter(reader, new GovernedResultInfo(SqlResultColumns.Describe(reader), ImmutableArray<bool>.Empty), ct);
        }

        public Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, Func<DbDataReader, CancellationToken, Task> rowWriter, CancellationToken ct = default) =>
            ExecuteGovernedQueryAsync(request, user, (reader, _, token) => rowWriter(reader, token), ct);

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class StartableResponse : HttpResponseFeature
    {
        private readonly List<Func<Task>> _starting = [];

        public override void OnStarting(Func<object, Task> callback, object state) => _starting.Add(() => callback(state));

        public async Task StartAsync()
        {
            foreach (var callback in _starting)
            {
                await callback();
            }
        }
    }
}
