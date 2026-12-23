namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.Security;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1556 (B3): an MCP <c>submit_query_job</c> raises the step-up challenge its job will accept and carries the caller's ticket to the
/// job worker the way <c>POST /api/v1/jobs/query</c> carries <c>X-Autheris-HitL-Ticket</c>; the worker binds it to the caller and statement.
/// </summary>
public sealed class McpQueryJobStepUpTests : IDisposable
{
    private const string Ticket = "tkt-0007mcpjob";
    private const string SalariesSql = "SELECT id, salary FROM pg.hr.salaries";
    private const string OtherSalariesSql = "SELECT id, salary FROM pg.hr.salaries WHERE id = 1";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "autheris-mcp-job-stepup-" + Guid.NewGuid().ToString("N"));

    public McpQueryJobStepUpTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    /// <summary>An agent session: its token scope <c>Agent.Read</c> is restricted, so the job worker enforces step-up for it too.</summary>
    private static McpSessionContext AgentSession(string user = "agent-alice") =>
        new("sess-" + user, user, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: user, Roles: ["reader"],
            AdditionalClaims: new Dictionary<string, string> { ["scp"] = "Agent.Read" });

    private static McpToolDefinition Tool(string name) => McpDatasetTools.Definitions().Single(t => t.Name == name);

    private static string Args(string sql, string? ticket = null) =>
        ticket is null ? JsonSerializer.Serialize(new { sql }) : JsonSerializer.Serialize(new { sql, approvalTicketId = ticket });

    private static RecordingAsyncQueryJobManager RecordingJobs() =>
        new(request => new AsyncJobDescriptor(Guid.NewGuid().ToString("D"), "agent-alice", request.Query, "json", AsyncJobState.Queued, DateTimeOffset.UtcNow));

    /// <summary>The MCP pipeline of one tool call: guardrail, then the tool handler, sharing the request's ticket context.</summary>
    private static AiDataGuardrailService Pipeline(
        IAsyncQueryJobManager jobs,
        IHitLStepUpEnforcer enforcer,
        IHitLStepUpTicketContext ticketContext,
        IOptions<GatewayOptions>? options = null,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint? pdp = null,
        ITableMetadataRepository? metadata = null,
        StubMcpQueryExecutor? executor = null)
    {
        var handler = McpParityTestDoubles.Handler(jobManager: jobs, stepUpTicketContext: ticketContext);
        executor ??= new StubMcpQueryExecutor((tool, args, session) => handler.ExecuteToolAsync(tool, args, session).GetAwaiter().GetResult());
        var registry = new McpToolRegistry();
        registry.RegisterTool(Tool(McpDatasetTools.SubmitQueryJob));
        options ??= Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true }, HitLStepUp = new HitLStepUpOptions { Enabled = true } });
        return new AiDataGuardrailService(
            registry,
            options,
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            queryExecutor: executor,
            decisionPoint: pdp ?? Autheris.Tests.Unit.TestSupport.PdpTestDoubles.From(r =>
                TableAccessDecision.Allowed(r.Object.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)),
            tableMetadataRepository: metadata ?? Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AnyTable(),
            stepUpEnforcer: enforcer,
            stepUpTicketContext: ticketContext);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_BindsStepUpToStatement_AndTicketReachesWorkerRequest()
    {
        var jobs = RecordingJobs();
        var enforcer = new RecordingStepUpEnforcer();
        var ticketContext = new HitLStepUpTicketContext();
        var handler = McpParityTestDoubles.Handler(jobManager: jobs, stepUpTicketContext: ticketContext);
        var executor = new StubMcpQueryExecutor((tool, args, session) => handler.ExecuteToolAsync(tool, args, session).GetAwaiter().GetResult());
        var guardrail = Pipeline(jobs, enforcer, ticketContext, executor: executor);

        var fromArgument = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, Args(SalariesSql, Ticket)), AgentSession());
        var fromMeta = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, Args(SalariesSql), ApprovalTicketId: Ticket), AgentSession());

        fromArgument.IsSuccess.ShouldBeTrue(fromArgument.ContentJson);
        fromMeta.IsSuccess.ShouldBeTrue(fromMeta.ContentJson);
        jobs.Submissions.Count.ShouldBe(2);
        jobs.Submissions.ShouldAllBe(s => s.Request.StepUpTicketId == Ticket && s.Request.Query == SalariesSql);

        // Same binding as the worker's governed SQL check: SQL surface, raw statement, the session principal; consumed by the worker.
        enforcer.Requests.Count.ShouldBe(2);
        enforcer.Requests.ShouldAllBe(r =>
            r.Surface == HitLStepUpEnforcer.SqlSurface && r.CanonicalPayload == JobPayload(SalariesSql, null) && r.SuppliedTicketId == Ticket &&
            r.RequesterSid == "agent-alice" && r.Principal != null && !r.ConsumeTickets);
        executor.Calls.ShouldAllBe(c => !c.ArgumentsJson.Contains(Ticket));
    }

    private static string JobPayload(string sql, int? maxRows)
    {
        var options = new GatewayOptions { Mcp = new McpOptions { Enabled = true }, HitLStepUp = new HitLStepUpOptions { Enabled = true } };
        var rows = Autheris.Application.Runtime.Jobs.Services.AsyncJobLimits.ResolveRowLimit(new AsyncQueryJobRequest(sql) { MaxRows = maxRows ?? 100_000 }, options).DefaultMaxRows;
        return HitLStepUpOperationPayload.ForSql(sql, null, null, null, SqlTransports.AsyncJob, null, rows);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_ApprovalPayloadCoversTheRowLimit_AndMatchesTheWorkerPayload()
    {
        var enforcer = new RecordingStepUpEnforcer();
        var guardrail = Pipeline(RecordingJobs(), enforcer, new HitLStepUpTicketContext());

        await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, JsonSerializer.Serialize(new { sql = SalariesSql, maxRows = 10 })), AgentSession());
        await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, Args(SalariesSql)), AgentSession());

        enforcer.Requests.Count.ShouldBe(2);
        enforcer.Requests[0].CanonicalPayload.ShouldBe(JobPayload(SalariesSql, 10));
        enforcer.Requests[1].CanonicalPayload.ShouldBe(JobPayload(SalariesSql, null));
        enforcer.Requests[0].CanonicalPayload.ShouldNotBe(enforcer.Requests[1].CanonicalPayload);

        // the worker binds the statement it runs with the same limit
        new GovernedSqlQueryRequest(SalariesSql, RowLimit: new SqlRowLimit(10, 10), Transport: SqlTransports.AsyncJob).StepUpPayload()
            .ShouldBe(enforcer.Requests[0].CanonicalPayload);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_TicketInJobArguments_DoesNotReachWorkerRequest()
    {
        var jobs = RecordingJobs();
        var ticketContext = new HitLStepUpTicketContext();
        var guardrail = Pipeline(jobs, new RecordingStepUpEnforcer(), ticketContext);

        // The job body member the HTTP contract ignores is ignored here too.
        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, """{"sql":"SELECT 1","stepUpTicketId":"tkt-body-0001","StepUpTicketId":"tkt-body-0002"}"""),
            AgentSession());
        result.IsSuccess.ShouldBeTrue(result.ContentJson);

        // The handler never reads a ticket from its arguments: only the server-side ticket context feeds the job request.
        await McpParityTestDoubles.Handler(jobManager: jobs, stepUpTicketContext: new HitLStepUpTicketContext()).ExecuteToolAsync(
            Tool(McpDatasetTools.SubmitQueryJob), """{"sql":"SELECT 1","approvalTicketId":"tkt-arg-0003","approvalId":"tkt-arg-0004"}""", AgentSession());

        jobs.Submissions.Count.ShouldBe(2);
        jobs.Submissions.ShouldAllBe(s => s.Request.StepUpTicketId == null);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_TicketForAnotherStatement_IsRejectedAtExecution()
    {
        var fx = new HitLHttpTestFixture();
        var audit = new InMemoryAuditLogRepository();
        var manager = new AsyncQueryJobManager(audit, environment: new TestHostEnvironment { ContentRootPath = _dir }, options: fx.Options);
        var services = new ServiceCollection();
        services.AddScoped<IHitLStepUpTicketContext, HitLStepUpTicketContext>();
        services.AddScoped<IGovernedSqlExecutionService>(sp => fx.CreateSqlService(sp.GetRequiredService<IHitLStepUpTicketContext>()));
        var worker = new AsyncQueryJobBackgroundWorker(
            manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), audit,
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance, fx.Options);
        await worker.StartAsync(CancellationToken.None);
        try
        {
            // 0. A job without a ticket fails with the worker's challenge, which get_query_job shows to its owner only.
            var plain = McpParityTestDoubles.Handler(jobManager: manager, stepUpTicketContext: Supplied(null));
            var failed = await SubmitAndWaitAsync(manager, plain, SalariesSql);
            failed.State.ShouldBe(AsyncJobState.Failed);
            failed.ErrorCode.ShouldBe(HitLStepUpRequiredException.Code);
            var workerTicket = failed.StepUpTicketId.ShouldNotBeNull();
            var ownStatus = await plain.ExecuteToolAsync(Tool(McpDatasetTools.GetQueryJob), JsonSerializer.Serialize(new { jobId = failed.JobId }), AgentSession());
            var foreignStatus = await plain.ExecuteToolAsync(Tool(McpDatasetTools.GetQueryJob), JsonSerializer.Serialize(new { jobId = failed.JobId }), AgentSession("agent-bob"));
            using (var status = JsonDocument.Parse(ownStatus))
            {
                status.RootElement.GetProperty("errorCode").GetString().ShouldBe(HitLStepUpRequiredException.Code);
                status.RootElement.GetProperty("ticketId").GetString().ShouldBe(workerTicket);
            }

            foreignStatus.ShouldNotContain(workerTicket);

            // 1. The submit raises the challenge its job accepts (the same pending ticket); no job is queued.
            var challenge = await SubmitThroughGuardrailAsync(fx, manager, SalariesSql, ticket: null);
            McpErrorEnvelopeAssert.Code(challenge).ShouldBe(McpErrorCodes.StepUpRequired);
            string ticket;
            using (var body = JsonDocument.Parse(challenge.ContentJson))
            {
                ticket = body.RootElement.GetProperty("error").GetProperty("ticketId").GetString()!;
            }

            ticket.ShouldBe(workerTicket);
            (await fx.ApproveAsync(ticket, "approver-dave")).IsApproved.ShouldBeTrue();

            // 2. Without the guardrail's check, a job for another statement carrying the approved ticket is refused by the worker.
            var bypassed = await SubmitAndWaitAsync(manager, McpParityTestDoubles.Handler(jobManager: manager, stepUpTicketContext: Supplied(ticket)), OtherSalariesSql);
            bypassed.State.ShouldBe(AsyncJobState.Failed);
            bypassed.ResultFilePath.ShouldBeNull();
            bypassed.RowsProduced.ShouldBeNull();
            (await SubmitThroughGuardrailAsync(fx, manager, OtherSalariesSql, ticket)).IsSuccess.ShouldBeFalse();

            // 3. Neither refusal consumed it: the approved statement runs once, and the worker consumes the ticket.
            var approved = await SubmitThroughGuardrailAsync(fx, manager, SalariesSql, ticket);
            approved.IsSuccess.ShouldBeTrue(approved.ContentJson);
            var job = await WaitAsync(manager, JobIdOf(approved.ContentJson));
            job.State.ShouldBe(AsyncJobState.Completed, job.ErrorCode);

            (await SubmitThroughGuardrailAsync(fx, manager, SalariesSql, ticket)).IsSuccess.ShouldBeFalse();
        }
        finally
        {
            await worker.StopAsync(CancellationToken.None);
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_CallerWithoutRestrictedScope_WorkerEnforcesAndConsumesOnce()
    {
        // Step-up applies to every caller (#1720): the worker enforces it for a caller without a restricted scope too, so the submit only
        // validates the ticket and the worker consumes it once. One approval runs one job; the others fail closed without a result.
        var fx = new HitLHttpTestFixture();
        var audit = new InMemoryAuditLogRepository();
        var manager = new AsyncQueryJobManager(audit, environment: new TestHostEnvironment { ContentRootPath = _dir }, options: fx.Options);
        var worker = StartWorker(fx, manager, audit);
        var session = AgentSession() with { AdditionalClaims = null };
        try
        {
            var ticket = TicketOf(await SubmitThroughGuardrailAsync(fx, manager, SalariesSql, ticket: null, session));
            (await fx.ApproveAsync(ticket, "approver-dave")).IsApproved.ShouldBeTrue();

            var handles = new List<McpToolCallResult>();
            for (var i = 0; i < 2; i++)
            {
                handles.Add(await SubmitThroughGuardrailAsync(fx, manager, SalariesSql, ticket, session));
            }

            handles.ShouldAllBe(h => h.IsSuccess);
            await worker.StartAsync(CancellationToken.None);
            var jobs = new List<AsyncJobDescriptor>();
            foreach (var handle in handles)
            {
                jobs.Add(await WaitAsync(manager, JobIdOf(handle.ContentJson)));
            }

            jobs.Count(j => j.State == AsyncJobState.Completed).ShouldBe(1);
            jobs.Where(j => j.State != AsyncJobState.Completed).ShouldAllBe(j =>
                j.State == AsyncJobState.Failed && j.ResultFilePath == null && j.RowsProduced == null);
        }
        finally
        {
            await worker.StopAsync(CancellationToken.None);
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_OneApprovedTicket_ManyJobsSubmitted_OnlyOneRuns()
    {
        // The submit of a restricted-scope caller validates the ticket without consuming it, so several submits pass; the workers consume
        // it once and every other job fails closed without a result.
        var fx = new HitLHttpTestFixture();
        var audit = new InMemoryAuditLogRepository();
        var manager = new AsyncQueryJobManager(audit, environment: new TestHostEnvironment { ContentRootPath = _dir }, options: fx.Options);
        var worker = StartWorker(fx, manager, audit);
        try
        {
            var challenge = await SubmitThroughGuardrailAsync(fx, manager, SalariesSql, ticket: null);
            var ticket = TicketOf(challenge);
            (await fx.ApproveAsync(ticket, "approver-dave")).IsApproved.ShouldBeTrue();

            // All jobs are queued before any worker runs, so each submit sees the approved, unconsumed ticket.
            var handles = new List<McpToolCallResult>();
            for (var i = 0; i < 3; i++)
            {
                handles.Add(await SubmitThroughGuardrailAsync(fx, manager, SalariesSql, ticket));
            }

            handles.ShouldAllBe(h => h.IsSuccess);
            await worker.StartAsync(CancellationToken.None);
            var jobs = new List<AsyncJobDescriptor>();
            foreach (var handle in handles)
            {
                jobs.Add(await WaitAsync(manager, JobIdOf(handle.ContentJson)));
            }

            jobs.Count(j => j.State == AsyncJobState.Completed).ShouldBe(1);
            jobs.Where(j => j.State != AsyncJobState.Completed).ShouldAllBe(j =>
                j.State == AsyncJobState.Failed && j.ResultFilePath == null && j.RowsProduced == null);
        }
        finally
        {
            await worker.StopAsync(CancellationToken.None);
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_AnotherPrincipalsApprovedTicket_IsRejectedAndNotBurned()
    {
        var fx = new HitLHttpTestFixture();
        var audit = new InMemoryAuditLogRepository();
        var manager = new AsyncQueryJobManager(audit, environment: new TestHostEnvironment { ContentRootPath = _dir }, options: fx.Options);
        var worker = StartWorker(fx, manager, audit);
        await worker.StartAsync(CancellationToken.None);
        try
        {
            var aliceTicket = TicketOf(await SubmitThroughGuardrailAsync(fx, manager, SalariesSql, ticket: null));
            (await fx.ApproveAsync(aliceTicket, "approver-dave")).IsApproved.ShouldBeTrue();

            // Bob presents Alice's approved ticket through every source the guardrail reads (argument, _meta) and directly to the job.
            var bob = AgentSession("agent-bob");
            foreach (var request in new[]
            {
                new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, Args(SalariesSql, aliceTicket)),
                new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, Args(SalariesSql), ApprovalTicketId: aliceTicket),
            })
            {
                var ticketContext = new HitLStepUpTicketContext();
                var guardrail = Pipeline(manager, fx.CreateEnforcer(ticketContext), ticketContext, fx.Options, fx.Pdp, fx.MetadataRepo);
                (await guardrail.ExecuteToolWithGuardrailAsync(request, bob)).IsSuccess.ShouldBeFalse();
            }

            var direct = await McpParityTestDoubles.Handler(jobManager: manager, stepUpTicketContext: Supplied(aliceTicket)).ExecuteToolAsync(
                Tool(McpDatasetTools.SubmitQueryJob), Args(SalariesSql), bob);
            var bobJob = await WaitAsync(manager, JobIdOf(direct), "agent-bob");
            bobJob.State.ShouldBe(AsyncJobState.Failed);
            bobJob.ResultFilePath.ShouldBeNull();

            // None of Bob's attempts consumed Alice's approval.
            var approved = await SubmitThroughGuardrailAsync(fx, manager, SalariesSql, aliceTicket);
            approved.IsSuccess.ShouldBeTrue(approved.ContentJson);
            (await WaitAsync(manager, JobIdOf(approved.ContentJson))).State.ShouldBe(AsyncJobState.Completed);
        }
        finally
        {
            await worker.StopAsync(CancellationToken.None);
        }
    }

    private static AsyncQueryJobBackgroundWorker StartWorker(HitLHttpTestFixture fx, AsyncQueryJobManager manager, InMemoryAuditLogRepository audit)
    {
        var services = new ServiceCollection();
        services.AddScoped<IHitLStepUpTicketContext, HitLStepUpTicketContext>();
        services.AddScoped<IGovernedSqlExecutionService>(sp => fx.CreateSqlService(sp.GetRequiredService<IHitLStepUpTicketContext>()));
        return new AsyncQueryJobBackgroundWorker(
            manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), audit,
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance, fx.Options);
    }

    private static string TicketOf(McpToolCallResult challenge)
    {
        McpErrorEnvelopeAssert.Code(challenge).ShouldBe(McpErrorCodes.StepUpRequired);
        using var body = JsonDocument.Parse(challenge.ContentJson);
        return body.RootElement.GetProperty("error").GetProperty("ticketId").GetString()!;
    }

    private static HitLStepUpTicketContext Supplied(string? ticket)
    {
        var context = new HitLStepUpTicketContext();
        context.SetSuppliedTicketId(ticket);
        return context;
    }

    private static ValueTask<McpToolCallResult> SubmitThroughGuardrailAsync(
        HitLHttpTestFixture fx, AsyncQueryJobManager manager, string sql, string? ticket, McpSessionContext? session = null)
    {
        var ticketContext = new HitLStepUpTicketContext();
        var guardrail = Pipeline(manager, fx.CreateEnforcer(ticketContext), ticketContext, fx.Options, fx.Pdp, fx.MetadataRepo);
        return guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, Args(sql, ticket)), session ?? AgentSession());
    }

    private static string JobIdOf(string handleJson)
    {
        using var handle = JsonDocument.Parse(handleJson);
        return handle.RootElement.GetProperty("jobId").GetString()!;
    }

    private static async Task<AsyncJobDescriptor> SubmitAndWaitAsync(AsyncQueryJobManager manager, McpToolExecutionHandler handler, string sql) =>
        await WaitAsync(manager, JobIdOf(await handler.ExecuteToolAsync(Tool(McpDatasetTools.SubmitQueryJob), Args(sql), AgentSession())));

    private static async Task<AsyncJobDescriptor> WaitAsync(AsyncQueryJobManager manager, string jobId, string owner = "agent-alice")
    {
        AsyncJobDescriptor? terminal = null;
        await WaitHelper.WaitUntil(async () =>
        {
            var job = await manager.GetJobAsync(jobId, owner);
            terminal = job?.State is AsyncJobState.Failed or AsyncJobState.Completed ? job : null;
            return terminal is not null;
        }, TimeSpan.FromSeconds(10), pollInterval: TimeSpan.FromMilliseconds(50));
        return terminal!;
    }

    /// <summary>Records the guardrail's step-up requests and allows them.</summary>
    private sealed class RecordingStepUpEnforcer : IHitLStepUpEnforcer
    {
        public List<HitLStepUpRequest> Requests { get; } = [];

        public ValueTask<bool> IsTableStepUpRestrictedAsync(TableIdentifier table, TableAccessDecision? decision, TableMetadata? metadata, CancellationToken ct = default) =>
            ValueTask.FromResult(true);

        public ValueTask<HitLStepUpOutcome> EnforceAsync(HitLStepUpRequest request, CancellationToken ct = default)
        {
            Requests.Add(request);
            return ValueTask.FromResult(HitLStepUpOutcome.Allow);
        }
    }
}
