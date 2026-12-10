using Autheris.Tests.Common;
namespace Autheris.Tests.Unit.Jobs;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.Security;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// A step-up challenge raised by an async job is a failed job with the code <c>STEP_UP_REQUIRED</c> and the ticket on the owner's status; the
/// ticket supplied with the submit (<c>X-Autheris-HitL-Ticket</c>) reaches the worker scope so the approved retry can run.
/// </summary>
public sealed class AsyncJobStepUpTests : IDisposable
{
    private const string Ticket = "tkt-0005abcd";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "autheris-job-stepup-" + Guid.NewGuid().ToString("N"));
    private readonly TestHostEnvironment _env;
    private readonly InMemoryAuditLogRepository _audit = new();

    public AsyncJobStepUpTests()
    {
        Directory.CreateDirectory(_dir);
        _env = new TestHostEnvironment { ContentRootPath = _dir };
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private static ClaimsPrincipal User(string sid) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, sid), new Claim("sub", sid), new Claim("tenant_id", "t")], "Test"));

    private async Task<(AsyncQueryJobManager Manager, AsyncJobDescriptor Job, string? SeenTicket)> RunJobAsync(
        AsyncQueryJobRequest request,
        Func<string?, GovernedSqlResult> execute)
    {
        var options = Options.Create(new GatewayOptions());
        var manager = new AsyncQueryJobManager(_audit, environment: _env, options: options);
        string? seenTicket = null;
        var executed = false;
        var services = new ServiceCollection();
        services.AddScoped<IHitLStepUpTicketContext, HitLStepUpTicketContext>();
        services.AddScoped<IGovernedSqlExecutionService>(sp =>
        {
            var ticketContext = sp.GetRequiredService<IHitLStepUpTicketContext>();
            return new StubGovernedSqlExecutionService
            {
                OnBuffered = (_, _, _, _) =>
                {
                    seenTicket = ticketContext.SuppliedTicketId;
                    executed = true;
                    return Task.FromResult(execute(seenTicket));
                },
            };
        });
        var worker = new AsyncQueryJobBackgroundWorker(
            manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), _audit,
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance, options);

        var submitted = await manager.SubmitJobAsync(request, User("alice"), new TenantId("t"));
        await worker.StartAsync(CancellationToken.None);
        AsyncJobDescriptor? terminal = null;
        await WaitHelper.WaitUntil(async () =>
        {
            var job = await manager.GetJobAsync(submitted.JobId, new TenantId("t"), "alice");
            terminal = job?.State is AsyncJobState.Failed or AsyncJobState.Completed ? job : null;
            return terminal is not null;
        }, TimeSpan.FromSeconds(10), pollInterval: TimeSpan.FromMilliseconds(50));
        await worker.StopAsync(CancellationToken.None);
        executed.ShouldBeTrue();
        return (manager, terminal!, seenTicket);
    }

    private static GovernedSqlResult Rows() =>
        new("s", ["id"], new List<IReadOnlyDictionary<string, object?>> { new Dictionary<string, object?> { ["id"] = 1 } }, 1, 1);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Worker_StepUp_FailsJobWithCodeAndTicketAndNoResult()
    {
        var (_, job, _) = await RunJobAsync(new AsyncQueryJobRequest("SELECT salary FROM pg.hr.salaries"),
            _ => throw new HitLStepUpRequiredException(Ticket, new TableIdentifier("pg", "hr", "salaries")));

        job.State.ShouldBe(AsyncJobState.Failed);
        job.ErrorCode.ShouldBe(HitLStepUpRequiredException.Code);
        job.StepUpTicketId.ShouldBe(Ticket);
        job.ErrorMessage.ShouldBe(HitLStepUpRequiredException.FixedMessage);
        job.ResultFilePath.ShouldBeNull();
        job.RowsProduced.ShouldBeNull();
        Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories).Where(f => f.Contains(job.JobId, StringComparison.Ordinal)).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Status_OtherUser_DoesNotExposeTicket()
    {
        var (manager, job, _) = await RunJobAsync(new AsyncQueryJobRequest("SELECT salary FROM pg.hr.salaries"),
            _ => throw new HitLStepUpRequiredException(Ticket, new TableIdentifier("pg", "hr", "salaries")));

        (await manager.GetJobAsync(job.JobId, new TenantId("t"), "bob")).ShouldBeNull();

        var ownerContext = StatusContext("alice");
        await (await AsyncJobEndpoints.GetJobStatusHandler(job.JobId, manager, ownerContext, CancellationToken.None)).ExecuteAsync(ownerContext);
        ownerContext.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var body = await ReadAsync(ownerContext);
        body.GetProperty("errorCode").GetString().ShouldBe(HitLStepUpRequiredException.Code);
        body.GetProperty("ticketId").GetString().ShouldBe(Ticket);

        var otherContext = StatusContext("bob");
        await (await AsyncJobEndpoints.GetJobStatusHandler(job.JobId, manager, otherContext, CancellationToken.None)).ExecuteAsync(otherContext);
        otherContext.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
        otherContext.Response.Body.Position = 0;
        (await new StreamReader(otherContext.Response.Body).ReadToEndAsync()).ShouldNotContain(Ticket);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Worker_SuppliedTicket_ReachesWorkerScope()
    {
        var (_, job, seen) = await RunJobAsync(new AsyncQueryJobRequest("SELECT 1") { StepUpTicketId = Ticket }, _ => Rows());

        seen.ShouldBe(Ticket);
        job.State.ShouldBe(AsyncJobState.Completed);
        job.StepUpTicketId.ShouldBeNull();
        job.ErrorCode.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Submit_BodyCannotSupplyStepUpTicket()
    {
        // The body member is ignored; only the request's ticket header (through the ticket context) reaches the queued request.
        var fromBody = JsonSerializer.Deserialize<AsyncQueryJobRequest>(
            """{"query":"SELECT 1","stepUpTicketId":"tkt-body-0001","StepUpTicketId":"tkt-body-0002"}""", JsonSerializerOptions.Web)!;
        fromBody.StepUpTicketId.ShouldBeNull();

        var manager = new RecordingJobManager();

        var withoutHeader = StatusContext("alice", ticketHeader: null);
        await AsyncJobEndpoints.SubmitJobHandler(fromBody, manager, withoutHeader, CancellationToken.None);
        manager.Received.ShouldNotBeNull();
        manager.Received.StepUpTicketId.ShouldBeNull();

        var withHeader = StatusContext("alice", ticketHeader: Ticket);
        await AsyncJobEndpoints.SubmitJobHandler(fromBody with { StepUpTicketId = "tkt-forged-0003" }, manager, withHeader, CancellationToken.None);
        manager.Received!.StepUpTicketId.ShouldBe(Ticket);
    }

    /// <summary>Records the submitted request; every other member is unused by the submit handler.</summary>
    private sealed class RecordingJobManager : IAsyncQueryJobManager
    {
        public AsyncQueryJobRequest? Received { get; private set; }

        public Task<AsyncJobDescriptor> SubmitJobAsync(
            AsyncQueryJobRequest request, ClaimsPrincipal user, TenantId tenantId, DataSourceTransportFlags ingress = DataSourceTransportFlags.None, CancellationToken ct = default)
        {
            Received = request;
            return Task.FromResult(new AsyncJobDescriptor("job-1", "t", "alice", "SELECT 1", "json", AsyncJobState.Queued, DateTimeOffset.UtcNow));
        }

        public Task<AsyncJobDescriptor?> GetJobAsync(string jobId, TenantId tenantId, string userSid, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<Stream?> GetJobResultStreamAsync(
            string jobId, TenantId tenantId, ClaimsPrincipal user, IAccessDecisionPoint decisionPoint, ITableMetadataRepository metadataRepository,
            TrinoSqlEngine.ISqlEngine? sqlEngine = null, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<System.Collections.Generic.IReadOnlyList<AsyncJobDescriptor>> ListOwnJobsAsync(TenantId tenantId, string userSid, CancellationToken ct = default) =>

            throw new NotSupportedException();


        public Task<bool> CancelJobAsync(string jobId, TenantId tenantId, string userSid, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task PurgeExpiredJobsAsync(TimeSpan retentionPeriod, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private static DefaultHttpContext StatusContext(string sid, string? ticketHeader = null)
    {
        var context = new DefaultHttpContext();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddScoped<IHitLStepUpTicketContext>(_ => new HitLStepUpTicketContext(() => context.Request.Headers[HitLStepUpTicketContext.TicketHeaderName].ToString()));
        context.RequestServices = services.BuildServiceProvider();
        context.User = User(sid);
        if (ticketHeader is not null)
        {
            context.Request.Headers[HitLStepUpTicketContext.TicketHeaderName] = ticketHeader;
        }

        context.Response.Body = new MemoryStream();
        return context;
    }

    private static async Task<JsonElement> ReadAsync(HttpContext context)
    {
        context.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(context.Response.Body);
        return doc.RootElement.Clone();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Worker_ProductLoadFailure_PersistsProductCodeAndFixedMessage()
    {
        var (_, job, _) = await RunJobAsync(new AsyncQueryJobRequest("SELECT * FROM p.sales.stale_product"),
            _ => throw new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.Stale, new System.Security.SecurityException("secret-definer-table")));

        job.State.ShouldBe(AsyncJobState.Failed);
        job.ErrorCode.ShouldBe("PRODUCT_STALE");
        job.ErrorMessage.ShouldNotBeNullOrWhiteSpace();
        job.ErrorMessage.ShouldNotContain("secret-definer-table");
        job.ErrorCode.ShouldNotBe("SQL_POLICY_VIOLATION");
    }
}
