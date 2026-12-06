namespace Autheris.Tests.Unit.Truncation;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Olap;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// #1556 C4: OLAP, WebSQL async statements and async jobs report a row-limit cut with a <c>truncated</c> flag and
/// <c>X-Autheris-Truncated: true</c>, like the synchronous WebSQL and procedure channels. The flag is a boolean only.
/// </summary>
public sealed class TruncationSignalTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "autheris-truncation-" + Guid.NewGuid().ToString("N"));

    public TruncationSignalTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static OlapQueryRequest FiveRows(int? limit)
    {
        var table = new TableIdentifier("sales", "public", "items");
        var meta = new TableMetadata { Identifier = table, Columns = [new TableColumn { ColumnName = "id", DataType = "int" }] };
        var rows = Enumerable.Range(1, 5)
            .Select(i => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?> { ["id"] = i })
            .ToList();
        return new OlapQueryRequest("SELECT id FROM items ORDER BY id", [new OlapTableSource(table, rows, meta)], Limit: limit);
    }

    private static DuckDbOlapEngine Engine() => new(
        new DuckDbOlapOptions { Enabled = true, MaxConcurrentQueries = 1, QueryTimeoutSeconds = 10, MaxMemory = "256MB", MaxStagedRowsPerTable = 100 },
        NullLogger<DuckDbOlapEngine>.Instance);

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(3, true)]
    [InlineData(5, false)]
    [InlineData(null, false)]
    public async Task Olap_Engine_FlagsTruncationOnlyWhenRowsBeyondTheLimitExist(int? limit, bool expected)
    {
        using var engine = Engine();

        var result = await engine.ExecuteOlapQueryAsync(FiveRows(limit));

        result.Rows.Count.ShouldBe(Math.Min(limit ?? 5, 5));
        result.Truncated.ShouldBe(expected);
    }

    private static DefaultHttpContext OlapContext()
    {
        var context = new DefaultHttpContext();
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("user_sid", "S-1-5-21-U")], "Bearer"));
        context.Items["SecurityPrincipalContext"] = new Autheris.Domain.Security.SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-U"),
            TenantId = new TenantId("tenant-1"),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer"
        };
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{\"sql\":\"SELECT 1\"}"));
        context.Response.Body = new MemoryStream();
        return context;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Olap_Endpoint_WritesTruncatedFlagAndHeader(bool truncated)
    {
        var staging = Substitute.For<IOlapStagingService>();
        staging.ExecuteAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<Autheris.Domain.Security.SecurityPrincipalContext>(), Arg.Any<OlapQueryCommand>(), Arg.Any<bool>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(new OlapStagingOutcome(200, Result: new OlapQueryResult(["id"], [new List<object?> { 1 }], 1, TimeSpan.Zero, truncated)));
        var context = OlapContext();

        await DuckDbOlapEndpoints.HandleOlapQueryAsync(
            context, staging, Options.Create(new GatewayOptions { DuckDbOlap = new DuckDbOlapOptions { Enabled = true } }), NullLoggerFactory.Instance);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        context.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(context.Response.Body);
        doc.RootElement.GetProperty("truncated").GetBoolean().ShouldBe(truncated);
        context.Response.Headers.ContainsKey("X-Autheris-Truncated").ShouldBe(truncated);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WebSqlStatement_Finished_WritesTruncatedFlagAndHeader(bool truncated)
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var status = new StatementExecutionStatus("stmt-1", "FINISHED", ["id"], [new List<object?> { 1 }], 5, Truncated: truncated);

        await WebSqlEndpoints.WriteWebSqlStatementResponseAsync(context, status, CancellationToken.None);

        context.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(context.Response.Body);
        doc.RootElement.GetProperty("truncated").GetBoolean().ShouldBe(truncated);
        context.Response.Headers.ContainsKey("X-Autheris-Truncated").ShouldBe(truncated);
    }

    [Fact]
    public async Task WebSqlStatement_Running_CarriesNoTruncationFlag()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();

        await WebSqlEndpoints.WriteWebSqlStatementResponseAsync(
            context, new StatementExecutionStatus("stmt-2", "RUNNING", null, null, 5), CancellationToken.None);

        context.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(context.Response.Body);
        doc.RootElement.TryGetProperty("truncated", out _).ShouldBeFalse();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AsyncJob_CompletedJob_KeepsTheTruncationOfItsResult(bool truncated)
    {
        var audit = Substitute.For<IAuditLogRepository>();
        var env = Substitute.For<IHostEnvironment>();
        env.ContentRootPath.Returns(_dir);
        var options = Options.Create(new GatewayOptions());
        var manager = new AsyncQueryJobManager(audit, environment: env, options: options);
        var sql = Substitute.For<IGovernedSqlExecutionService>();
        sql.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<TenantId>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GovernedSqlResult("s", ["id"], new List<IReadOnlyDictionary<string, object?>>(), 0, 1, Truncated: truncated)));
        var services = new ServiceCollection();
        services.AddScoped(_ => sql);
        var worker = new AsyncQueryJobBackgroundWorker(manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), audit, NullLogger<AsyncQueryJobBackgroundWorker>.Instance, options);
        var user = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "alice"), new Claim("sub", "alice"), new Claim("tenant_id", "t")], "Test"));

        var submitted = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1", MaxRows: 10), user, new TenantId("t"));
        await worker.StartAsync(CancellationToken.None);
        AsyncJobDescriptor? job = null;
        await WaitHelper.WaitUntil(
            async () => (job = await manager.GetJobAsync(submitted.JobId, new TenantId("t"), "alice"))?.State == AsyncJobState.Completed,
            TimeSpan.FromSeconds(10),
            pollInterval: TimeSpan.FromMilliseconds(50));
        await worker.StopAsync(CancellationToken.None);

        job.ShouldNotBeNull();
        job.Truncated.ShouldBe(truncated);
    }
}
