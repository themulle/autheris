namespace Autheris.Tests.Unit.Jobs;

using System;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>#2011: async job exports bound each value and the scratch bytes a job writes; running jobs count in the scratch quota.</summary>
[Trait("Category", "Security")]
public sealed class AsyncJobExportBoundsTests : IDisposable
{
    private const long OneMiB = 1024 * 1024;

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "autheris-job-bounds-" + Guid.NewGuid().ToString("N"));
    private readonly IAuditLogRepository _audit = new InMemoryAuditLogRepository();

    public AsyncJobExportBoundsTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private static ClaimsPrincipal User() => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, "alice"), new Claim("sub", "alice"), new Claim("tenant_id", "t")], "Test"));

    private static DbDataReader TextReader(string value, int rows)
    {
        var table = new DataTable();
        table.Columns.Add("payload", typeof(string));
        for (int i = 0; i < rows; i++)
        {
            table.Rows.Add(value);
        }

        return table.CreateDataReader();
    }

    private static GovernedResultInfo PayloadInfo() =>
        new([new SqlResultColumn("payload", typeof(string))], ImmutableArray<bool>.Empty);

    [Theory]
    [InlineData("csv")]
    [InlineData("json")]
    public async Task Writer_ValueOverStreamingValueLimit_FailsWithResultBytes(string format)
    {
        var filePath = Path.Combine(_dir, "big." + format);
        var oversized = new string('x', (int)(ResultByteBudget.StreamingValueDefault.MaxValueBytes / 2) + 1);
        await using var reader = TextReader(oversized, 1);
        using var allowance = AsyncJobScratchAllowance.ForLimit(long.MaxValue);

        var ex = await Should.ThrowAsync<SqlLimitExceededException>(() => format == "csv"
            ? AsyncJobResultStreamWriter.WriteCsvAsync(filePath, reader, PayloadInfo(), allowance, CancellationToken.None)
            : AsyncJobResultStreamWriter.WriteJsonAsync(filePath, reader, PayloadInfo(), allowance, CancellationToken.None));

        ex.Kind.ShouldBe(SqlLimitKind.ResultBytes);
        allowance.UsedBytes.ShouldBeLessThan(OneMiB);
    }

    [Theory]
    [InlineData("csv")]
    [InlineData("json")]
    public async Task Writer_TotalOverAllowance_FailsWithResultBytesAndStopsWriting(string format)
    {
        var filePath = Path.Combine(_dir, "total." + format);
        await using var reader = TextReader(new string('y', 8 * 1024), 512);
        using var allowance = AsyncJobScratchAllowance.ForLimit(OneMiB);

        var ex = await Should.ThrowAsync<SqlLimitExceededException>(() => format == "csv"
            ? AsyncJobResultStreamWriter.WriteCsvAsync(filePath, reader, PayloadInfo(), allowance, CancellationToken.None)
            : AsyncJobResultStreamWriter.WriteJsonAsync(filePath, reader, PayloadInfo(), allowance, CancellationToken.None));

        ex.Kind.ShouldBe(SqlLimitKind.ResultBytes);
        new FileInfo(filePath).Length.ShouldBeLessThanOrEqualTo(OneMiB);
    }

    [Fact]
    public void Allowance_ForLimit_RefusesBytesBeyondTheLimit()
    {
        using var allowance = AsyncJobScratchAllowance.ForLimit(10);
        allowance.Consume(10);
        Should.Throw<SqlLimitExceededException>(() => allowance.Consume(1)).Kind.ShouldBe(SqlLimitKind.ResultBytes);
    }

    [Fact]
    public void ManagerAllowances_ShareTheScratchQuota_AndReleaseOnDispose()
    {
        var manager = CreateManager(maxScratchBytes: 6 * OneMiB);
        using (var first = manager.OpenScratchAllowance())
        {
            first.Consume(4 * OneMiB);
            using var second = manager.OpenScratchAllowance();
            second.Consume(2 * OneMiB);
            Should.Throw<SqlLimitExceededException>(() => second.Consume(1));
            manager.RunningScratchBytes.ShouldBe(6 * OneMiB);
        }

        manager.RunningScratchBytes.ShouldBe(0);
    }

    [Fact]
    public async Task Submit_CountsBytesOfRunningJobsInTheScratchQuota()
    {
        var manager = CreateManager(maxScratchBytes: 8 * OneMiB);
        var running = manager.OpenScratchAllowance();
        running.Consume(8 * OneMiB);

        await Should.ThrowAsync<AsyncJobQueueLimitExceededException>(
            () => manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1", Format: "csv"), User()));

        running.Dispose();
        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1", Format: "csv"), User());
        job.ShouldNotBeNull();
    }

    [Fact]
    public async Task Worker_ExportOverScratchQuota_FailsJobAndDeletesPartialFile()
    {
        var jobOptions = JobOptions(OneMiB);
        var manager = new AsyncQueryJobManager(_audit, jobOptions: jobOptions);
        var sql = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, ct) =>
            {
                await using var reader = TextReader(new string('z', 8 * 1024), 512);
                await writer(reader, ct);
            }
        };

        var services = new ServiceCollection();
        services.AddScoped<IGovernedSqlExecutionService>(_ => sql);
        var worker = new AsyncQueryJobBackgroundWorker(
            manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), _audit,
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance, jobOptions: jobOptions);

        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT payload FROM t", Format: "csv"), User());
        await worker.StartAsync(CancellationToken.None);
        AsyncJobDescriptor? failed = null;
        await WaitHelper.WaitUntil(
            async () => (failed = await manager.GetJobAsync(job.JobId, "alice"))?.State == AsyncJobState.Failed,
            TimeSpan.FromSeconds(10),
            pollInterval: TimeSpan.FromMilliseconds(50));
        await worker.StopAsync(CancellationToken.None);

        failed.ShouldNotBeNull();
        failed.ErrorCode.ShouldBe(GovernedSqlErrorCodes.LimitExceeded);
        failed.ResultFilePath.ShouldBeNull();
        File.Exists(Path.Combine(manager.ScratchDirectory, $"{job.JobId}.csv")).ShouldBeFalse();
        manager.RunningScratchBytes.ShouldBe(0);
    }

    private IOptions<AsyncJobOptions> JobOptions(long maxScratchBytes) =>
        Options.Create(new AsyncJobOptions { ScratchDirectory = _dir, MaxScratchBytes = maxScratchBytes });

    private AsyncQueryJobManager CreateManager(long maxScratchBytes) => new(_audit, jobOptions: JobOptions(maxScratchBytes));
}
