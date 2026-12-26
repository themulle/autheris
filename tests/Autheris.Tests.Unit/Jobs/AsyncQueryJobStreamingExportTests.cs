namespace Autheris.Tests.Unit.Jobs;

using System;
using System.Collections;
using System.Collections.Immutable;
using System.Data.Common;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class AsyncQueryJobStreamingExportTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "autheris-job-stream-" + Guid.NewGuid().ToString("N"));
    private readonly IHostEnvironment _env = Substitute.For<IHostEnvironment>();
    private readonly IAuditLogRepository _audit = Substitute.For<IAuditLogRepository>();

    public AsyncQueryJobStreamingExportTests()
    {
        Directory.CreateDirectory(_dir);
        _env.ContentRootPath.Returns(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private static ClaimsPrincipal User() => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, "alice"), new Claim("sub", "alice"), new Claim("tenant_id", "t")], "Test"));

    [Fact]
    public async Task Worker_StreamsCsvDirectlyFromReader_WithoutCallingBufferedExecution()
    {
        var manager = new AsyncQueryJobManager(_audit, environment: _env);
        var sql = Substitute.For<IGovernedSqlExecutionService>();
        sql.ExecuteGovernedQueryAsync(
                Arg.Any<GovernedSqlQueryRequest>(),
                Arg.Any<ClaimsPrincipal>(),
                Arg.Any<Func<DbDataReader, GovernedResultInfo, CancellationToken, Task>>(),
                Arg.Any<CancellationToken>())
            .Returns(async call =>
            {
                var writer = call.ArgAt<Func<DbDataReader, GovernedResultInfo, CancellationToken, Task>>(2);
                var ct = call.ArgAt<CancellationToken>(3);
                await using var reader = new StubDbDataReader(
                    ["id", "amount", "note"],
                    [[1, -12.34m, "=SUM(1,2)"], [2, 9.5m, "ok"]]);
                var info = new GovernedResultInfo(
                    [new SqlResultColumn("id", typeof(int)), new SqlResultColumn("amount", typeof(decimal)), new SqlResultColumn("note", typeof(string))],
                    ImmutableArray<bool>.Empty);
                await writer(reader, info, ct);
            });

        var services = new ServiceCollection();
        services.AddScoped(_ => sql);
        var worker = new AsyncQueryJobBackgroundWorker(
            manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), _audit,
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance);

        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT id, amount, note FROM t", Format: "csv"), User());
        await worker.StartAsync(CancellationToken.None);
        AsyncJobDescriptor? completed = null;
        await WaitHelper.WaitUntil(
            async () => (completed = await manager.GetJobAsync(job.JobId, "alice"))?.State == AsyncJobState.Completed,
            TimeSpan.FromSeconds(30),
            pollInterval: TimeSpan.FromMilliseconds(50));
        await worker.StopAsync(CancellationToken.None);

        completed.ShouldNotBeNull();
        completed.RowsProduced.ShouldBe(2);
        completed.BytesProduced.ShouldNotBeNull();
        completed.BytesProduced.Value.ShouldBeGreaterThan(0);

        var lines = await File.ReadAllLinesAsync(completed.ResultFilePath!);
        lines.Length.ShouldBe(3);
        lines[0].ShouldBe("id,amount,note");
        lines[1].ShouldBe("1,-12.34,\"'=SUM(1,2)\"");
        lines[2].ShouldBe("2,9.5,ok");

        await sql.DidNotReceive().ExecuteQueryBufferedAsync(
            Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Worker_StreamsJsonDirectlyFromReader_WithArrayOfObjectsShape()
    {
        var manager = new AsyncQueryJobManager(_audit, environment: _env);
        var sql = Substitute.For<IGovernedSqlExecutionService>();
        sql.ExecuteGovernedQueryAsync(
                Arg.Any<GovernedSqlQueryRequest>(),
                Arg.Any<ClaimsPrincipal>(),
                Arg.Any<Func<DbDataReader, GovernedResultInfo, CancellationToken, Task>>(),
                Arg.Any<CancellationToken>())
            .Returns(async call =>
            {
                var writer = call.ArgAt<Func<DbDataReader, GovernedResultInfo, CancellationToken, Task>>(2);
                var ct = call.ArgAt<CancellationToken>(3);
                await using var reader = new StubDbDataReader(
                    ["id", "name", "missing"],
                    [[1, "alpha", null], [2, "beta", true]]);
                var info = new GovernedResultInfo(
                    [new SqlResultColumn("id", typeof(int)), new SqlResultColumn("name", typeof(string)), new SqlResultColumn("missing", typeof(object))],
                    ImmutableArray<bool>.Empty);
                await writer(reader, info, ct);
            });

        var services = new ServiceCollection();
        services.AddScoped(_ => sql);
        var worker = new AsyncQueryJobBackgroundWorker(
            manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), _audit,
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance);

        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT id, name, missing FROM t", Format: "json"), User());
        await worker.StartAsync(CancellationToken.None);
        AsyncJobDescriptor? completed = null;
        await WaitHelper.WaitUntil(
            async () => (completed = await manager.GetJobAsync(job.JobId, "alice"))?.State == AsyncJobState.Completed,
            TimeSpan.FromSeconds(30),
            pollInterval: TimeSpan.FromMilliseconds(50));
        await worker.StopAsync(CancellationToken.None);

        completed.ShouldNotBeNull();
        completed.RowsProduced.ShouldBe(2);

        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(completed.ResultFilePath!));
        doc.RootElement.ValueKind.ShouldBe(JsonValueKind.Array);
        doc.RootElement.GetArrayLength().ShouldBe(2);
        doc.RootElement[0].GetProperty("id").GetInt32().ShouldBe(1);
        doc.RootElement[0].GetProperty("name").GetString().ShouldBe("alpha");
        doc.RootElement[0].GetProperty("missing").ValueKind.ShouldBe(JsonValueKind.Null);
        doc.RootElement[1].GetProperty("missing").GetBoolean().ShouldBeTrue();

        await sql.DidNotReceive().ExecuteQueryBufferedAsync(
            Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task WriteJsonAsync_StreamsPayloadOver64MiB_WithoutBuffering()
    {
        var filePath = Path.Combine(_dir, "large.json");
        var chunk = new string('x', 64 * 1024);
        const int rowCount = 1050; // ~65.6 MiB logical string bytes (> 64 MiB BufferedDefault)

        await using var reader = new RepeatingChunkDataReader(chunk, rowCount);
        var info = new GovernedResultInfo([new SqlResultColumn("payload", typeof(string))], ImmutableArray<bool>.Empty);

        using var allowance = AsyncJobScratchAllowance.ForLimit(long.MaxValue);
        var written = await AsyncJobResultStreamWriter.WriteJsonAsync(filePath, reader, info, allowance, CancellationToken.None);

        written.ShouldBe(rowCount);
        new FileInfo(filePath).Length.ShouldBeGreaterThan(64L * 1024 * 1024);
    }

    [Fact]
    public async Task Worker_WhenStreamIsCancelledMidWrite_DeletesPartialFile()
    {
        var manager = new AsyncQueryJobManager(_audit, environment: _env);
        var sql = Substitute.For<IGovernedSqlExecutionService>();
        sql.ExecuteGovernedQueryAsync(
                Arg.Any<GovernedSqlQueryRequest>(),
                Arg.Any<ClaimsPrincipal>(),
                Arg.Any<Func<DbDataReader, GovernedResultInfo, CancellationToken, Task>>(),
                Arg.Any<CancellationToken>())
            .Returns(async call =>
            {
                var writer = call.ArgAt<Func<DbDataReader, GovernedResultInfo, CancellationToken, Task>>(2);
                using var cancelCts = new CancellationTokenSource();
                await using var reader = new CancellingOnSecondRowReader(cancelCts);
                var info = new GovernedResultInfo([new SqlResultColumn("id", typeof(int))], ImmutableArray<bool>.Empty);
                await writer(reader, info, cancelCts.Token);
            });

        var services = new ServiceCollection();
        services.AddScoped(_ => sql);
        var worker = new AsyncQueryJobBackgroundWorker(
            manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), _audit,
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance);

        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT id FROM t", Format: "csv"), User());
        await worker.StartAsync(CancellationToken.None);
        AsyncJobDescriptor? cancelled = null;
        await WaitHelper.WaitUntil(
            async () => (cancelled = await manager.GetJobAsync(job.JobId, "alice"))?.State == AsyncJobState.Cancelled,
            TimeSpan.FromSeconds(30),
            pollInterval: TimeSpan.FromMilliseconds(50));
        await worker.StopAsync(CancellationToken.None);

        cancelled.ShouldNotBeNull();
        File.Exists(Path.Combine(manager.ScratchDirectory, $"{job.JobId}.csv")).ShouldBeFalse();
    }

    private sealed class RepeatingChunkDataReader(string chunk, int totalRows) : DbDataReader
    {
        private int _index;
        public override int FieldCount => 1;
        public override int Depth => 0;
        public override bool HasRows => totalRows > 0;
        public override bool IsClosed => false;
        public override int RecordsAffected => 0;
        public override object this[int ordinal] => chunk;
        public override object this[string name] => chunk;
        public override string GetName(int ordinal) => "payload";
        public override int GetOrdinal(string name) => 0;
        public override object GetValue(int ordinal) => chunk;
        public override bool IsDBNull(int ordinal) => false;
        public override bool Read() => _index++ < totalRows;
        public override Task<bool> ReadAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(_index++ < totalRows);
        }
        public override bool NextResult() => false;
        public override bool GetBoolean(int ordinal) => throw new NotSupportedException();
        public override byte GetByte(int ordinal) => throw new NotSupportedException();
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override char GetChar(int ordinal) => throw new NotSupportedException();
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override string GetDataTypeName(int ordinal) => "text";
        public override DateTime GetDateTime(int ordinal) => throw new NotSupportedException();
        public override decimal GetDecimal(int ordinal) => throw new NotSupportedException();
        public override double GetDouble(int ordinal) => throw new NotSupportedException();
        public override IEnumerator GetEnumerator() => throw new NotSupportedException();
        public override Type GetFieldType(int ordinal) => typeof(string);
        public override float GetFloat(int ordinal) => throw new NotSupportedException();
        public override Guid GetGuid(int ordinal) => throw new NotSupportedException();
        public override short GetInt16(int ordinal) => throw new NotSupportedException();
        public override int GetInt32(int ordinal) => throw new NotSupportedException();
        public override long GetInt64(int ordinal) => throw new NotSupportedException();
        public override string GetString(int ordinal) => chunk;
        public override int GetValues(object[] values) { values[0] = chunk; return 1; }
    }

    private sealed class CancellingOnSecondRowReader(CancellationTokenSource cts) : DbDataReader
    {
        private int _index;
        public override int FieldCount => 1;
        public override int Depth => 0;
        public override bool HasRows => true;
        public override bool IsClosed => false;
        public override int RecordsAffected => 0;
        public override object this[int ordinal] => _index;
        public override object this[string name] => _index;
        public override string GetName(int ordinal) => "id";
        public override int GetOrdinal(string name) => 0;
        public override object GetValue(int ordinal) => _index;
        public override bool IsDBNull(int ordinal) => false;
        public override bool Read() => ++_index == 1;
        public override Task<bool> ReadAsync(CancellationToken cancellationToken)
        {
            if (++_index == 1)
            {
                return Task.FromResult(true);
            }

            cts.Cancel();
            return Task.FromCanceled<bool>(cts.Token);
        }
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
        public override IEnumerator GetEnumerator() => throw new NotSupportedException();
        public override Type GetFieldType(int ordinal) => typeof(int);
        public override float GetFloat(int ordinal) => throw new NotSupportedException();
        public override Guid GetGuid(int ordinal) => throw new NotSupportedException();
        public override short GetInt16(int ordinal) => throw new NotSupportedException();
        public override int GetInt32(int ordinal) => _index;
        public override long GetInt64(int ordinal) => _index;
        public override string GetString(int ordinal) => _index.ToString();
        public override int GetValues(object[] values) { values[0] = _index; return 1; }
    }
}
