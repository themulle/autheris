namespace Autheris.Tests.Unit.Api;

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
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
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
            GroupSids = new HashSet<Sid>(),
            Roles = new HashSet<string>(),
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
        var staging = new FixedOlapStaging(new OlapStagingOutcome(200, Result: new OlapQueryResult(["id"], [new List<object?> { 1 }], 1, TimeSpan.Zero, truncated)));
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
        IAuditLogRepository audit = new InMemoryAuditLogRepository();
        var env = new TestHostEnvironment { ContentRootPath = _dir };
        var options = Options.Create(new GatewayOptions());
        var manager = new AsyncQueryJobManager(audit, environment: env, options: options);
        IGovernedSqlExecutionService sql = new FixedBufferedSql(new GovernedSqlResult("s", ["id"], new List<IReadOnlyDictionary<string, object?>>(), 0, 1, Truncated: truncated));
        var services = new ServiceCollection();
        services.AddScoped(_ => sql);
        var worker = new AsyncQueryJobBackgroundWorker(manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), audit, NullLogger<AsyncQueryJobBackgroundWorker>.Instance, options);
        var user = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "alice"), new Claim("sub", "alice"), new Claim("tenant_id", "t")], "Test"));

        var submitted = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1", MaxRows: 10), user);
        await worker.StartAsync(CancellationToken.None);
        AsyncJobDescriptor? job = null;
        await WaitHelper.WaitUntil(
            async () => (job = await manager.GetJobAsync(submitted.JobId, "alice"))?.State == AsyncJobState.Completed,
            TimeSpan.FromSeconds(30),
            pollInterval: TimeSpan.FromMilliseconds(50));
        await worker.StopAsync(CancellationToken.None);

        job.ShouldNotBeNull();
        job.Truncated.ShouldBe(truncated);
    }

    private sealed class FixedOlapStaging(OlapStagingOutcome outcome) : IOlapStagingService
    {
        public Task<OlapStagingOutcome> ExecuteAsync(
            ClaimsPrincipal user,
            Autheris.Domain.Security.SecurityPrincipalContext caller,
            OlapQueryCommand command,
            bool isDevelopment,
            string traceId,
            CancellationToken ct) => Task.FromResult(outcome);
    }

    private sealed class FixedBufferedSql(GovernedSqlResult result) : IGovernedSqlExecutionService
    {
        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default) =>
            Task.FromResult(result);

        public async Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            Func<System.Data.Common.DbDataReader, Autheris.Application.Sql.GovernedResultInfo, CancellationToken, Task> rowWriter,
            CancellationToken ct = default)
        {
            await using var reader = new TruncatingStubReader(result.Truncated);
            await rowWriter(reader, new Autheris.Application.Sql.GovernedResultInfo([new Autheris.Application.Sql.SqlResultColumn("id", typeof(int))], System.Collections.Immutable.ImmutableArray<bool>.Empty), ct);
        }

        public Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            Func<System.Data.Common.DbDataReader, CancellationToken, Task> rowWriter,
            CancellationToken ct = default) =>
            ExecuteGovernedQueryAsync(request, user, (reader, _, token) => rowWriter(reader, token), ct);

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class TruncatingStubReader(bool hasMoreRows) : System.Data.Common.DbDataReader, Autheris.Application.Sql.IRowLimitProbe
    {
        public bool HasMoreRows => hasMoreRows;
        public override int FieldCount => 1;
        public override int Depth => 0;
        public override bool HasRows => false;
        public override bool IsClosed => false;
        public override int RecordsAffected => 0;
        public override object this[int ordinal] => throw new NotSupportedException();
        public override object this[string name] => throw new NotSupportedException();
        public override string GetName(int ordinal) => "id";
        public override int GetOrdinal(string name) => 0;
        public override object GetValue(int ordinal) => throw new NotSupportedException();
        public override bool IsDBNull(int ordinal) => true;
        public override bool Read() => false;
        public override bool NextResult() => false;
        public override bool GetBoolean(int ordinal) => throw new NotSupportedException();
        public override byte GetByte(int ordinal) => throw new NotSupportedException();
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override char GetChar(int ordinal) => throw new NotSupportedException();
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override string GetDataTypeName(int ordinal) => "int";
        public override DateTime GetDateTime(int ordinal) => throw new NotSupportedException();
        public override decimal GetDecimal(int ordinal) => throw new NotSupportedException();
        public override double GetDouble(int ordinal) => throw new NotSupportedException();
        public override System.Collections.IEnumerator GetEnumerator() => throw new NotSupportedException();
        public override Type GetFieldType(int ordinal) => typeof(int);
        public override float GetFloat(int ordinal) => throw new NotSupportedException();
        public override Guid GetGuid(int ordinal) => throw new NotSupportedException();
        public override short GetInt16(int ordinal) => throw new NotSupportedException();
        public override int GetInt32(int ordinal) => throw new NotSupportedException();
        public override long GetInt64(int ordinal) => throw new NotSupportedException();
        public override string GetString(int ordinal) => throw new NotSupportedException();
        public override int GetValues(object[] values) => 0;
    }
}
