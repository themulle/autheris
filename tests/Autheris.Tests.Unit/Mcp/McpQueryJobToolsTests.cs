namespace Autheris.Tests.Unit.Mcp;

using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Issue #1556 (B3): the MCP async query job tools return handles only and keep jobs owner-only.</summary>
public sealed class McpQueryJobToolsTests : IDisposable
{
    private const string Tenant = "tenant-a";
    private readonly string _scratch = Path.Combine(Path.GetTempPath(), $"autheris_mcp_jobs_{Guid.NewGuid():N}");

    public McpQueryJobToolsTests() => Directory.CreateDirectory(_scratch);

    public void Dispose()
    {
        try { Directory.Delete(_scratch, recursive: true); } catch (IOException) { }
    }

    private AsyncQueryJobManager NewManager() =>
        new(global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance, jobOptions: Options.Create(new AsyncJobOptions { ScratchDirectory = _scratch }));

    private static McpToolExecutionHandler Handler(IAsyncQueryJobManager? jobs, IReadPathSwitches? switches = null) =>
        McpParityTestDoubles.Handler(jobManager: jobs, switches: switches);

    private static McpSessionContext Session(string user, string tenant = Tenant) =>
        new("sess-" + user, user, tenant, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: user, Roles: ["Viewer"]);

    private static McpToolDefinition Tool(string name) =>
        McpDatasetTools.Definitions().Single(t => t.Name == name);

    private static Task<string> Call(McpToolExecutionHandler handler, string tool, object args, McpSessionContext session) =>
        handler.ExecuteToolAsync(Tool(tool), JsonSerializer.Serialize(args), session);

    private static string ErrorCode(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.TryGetProperty("error", out var e) ? e.GetProperty("code").GetString()! : string.Empty;
    }

    private static async Task<string> SubmitAsync(McpToolExecutionHandler handler, McpSessionContext session)
    {
        var json = await Call(handler, McpDatasetTools.SubmitQueryJob, new { sql = "SELECT id, email FROM sales.public.customers" }, session);
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("jobId").GetString()!;
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_ReturnsHandleWithoutRows()
    {
        var handler = Handler(NewManager());

        var json = await Call(handler, McpDatasetTools.SubmitQueryJob, new { sql = "SELECT id, email FROM sales.public.customers" }, Session("user-a"));

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var jobId = root.GetProperty("jobId").GetString()!;
        Guid.TryParseExact(jobId, "D", out _).ShouldBeTrue();
        root.GetProperty("state").GetString().ShouldBe("QUEUED");
        root.GetProperty("resultDownloadUrl").GetString().ShouldBe($"/api/v1/jobs/{jobId}/result");
        root.GetProperty("statusUrl").GetString().ShouldBe($"/api/v1/jobs/{jobId}");
        root.EnumerateObject().Select(p => p.Name)
            .ShouldBe(["jobId", "state", "createdAt", "statusUrl", "resultDownloadUrl", "next"], ignoreOrder: true);
        json.ShouldNotContain("customers");
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_UsesMcpIngressAndSessionPrincipal()
    {
        var jobs = new RecordingAsyncQueryJobManager(request => new AsyncJobDescriptor(Guid.NewGuid().ToString("D"), Tenant, "user-a", request.Query, "json", AsyncJobState.Queued, DateTimeOffset.UtcNow));
        var handler = Handler(jobs);

        await Call(handler, McpDatasetTools.SubmitQueryJob, new { sql = "SELECT 1", format = "csv", maxRows = 500 }, Session("user-a"));

        var submission = jobs.Submissions.ShouldHaveSingleItem();
        submission.Request.Query.ShouldBe("SELECT 1");
        submission.Request.Format.ShouldBe("csv");
        submission.Request.MaxRows.ShouldBe(500);
        AsyncJobOwner.Resolve(submission.User).ShouldBe("user-a");
        submission.TenantId.ShouldBe(new TenantId(Tenant));
        submission.Ingress.ShouldBe(DataSourceTransportFlags.Mcp);
    }

    [Theory]
    [InlineData("{\"sql\":\"\"}")]
    [InlineData("{\"sql\":\"SELECT 1\",\"format\":\"parquet\"}")]
    [InlineData("{\"sql\":\"SELECT 1\",\"maxRows\":0}")]
    public async Task SubmitQueryJob_InvalidArguments_AnswerInvalidParamsAndSubmitNothing(string args)
    {
        var jobs = new RecordingAsyncQueryJobManager();
        var handler = Handler(jobs);

        var json = await handler.ExecuteToolAsync(Tool(McpDatasetTools.SubmitQueryJob), args, Session("user-a"));

        ErrorCode(json).ShouldBe(McpErrorCodes.InvalidParams);
        jobs.Submissions.ShouldBeEmpty();
    }

    [Fact]
    public async Task SubmitQueryJob_QueueLimit_AnswersJobQueueLimitWithRetryAfter()
    {
        var jobs = new RecordingAsyncQueryJobManager(_ => throw new AsyncJobQueueLimitExceededException(5));
        var handler = Handler(jobs);

        var json = await Call(handler, McpDatasetTools.SubmitQueryJob, new { sql = "SELECT 1" }, Session("user-a"));

        ErrorCode(json).ShouldBe(McpErrorCodes.JobQueueLimitExceeded);
        json.ShouldContain("\"retryAfterSeconds\":30");
    }

    [Theory]
    [InlineData(AsyncJobState.Queued)]
    [InlineData(AsyncJobState.Running)]
    [InlineData(AsyncJobState.Completed)]
    [InlineData(AsyncJobState.Failed)]
    [InlineData(AsyncJobState.Cancelled)]
    public void JobState_OnMcp_IsTheRestWireValue(AsyncJobState state)
    {
        // GET /api/v1/jobs/{id} serializes the state with the API's enum converter; the MCP job tools answer the same UPPER_SNAKE value.
        var rest = JsonSerializer.Serialize(state, Autheris.Api.Serialization.ApiJson.Apply(new JsonSerializerOptions())).Trim('"');

        state.ToWire().ShouldBe(rest);
        rest.ShouldBe(rest.ToUpperInvariant());
    }

    [Fact]
    public async Task GetQueryJob_Owner_SeesStatusWithoutDownloadUntilCompleted()
    {
        var handler = Handler(NewManager());
        var owner = Session("user-a");
        var jobId = await SubmitAsync(handler, owner);

        var json = await Call(handler, McpDatasetTools.GetQueryJob, new { jobId }, owner);

        using var doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("jobId").GetString().ShouldBe(jobId);
        doc.RootElement.GetProperty("state").GetString().ShouldBe("QUEUED");
        doc.RootElement.TryGetProperty("resultDownloadUrl", out _).ShouldBeFalse();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task GetQueryJob_OtherOwner_AnswersJobNotFound()
    {
        var handler = Handler(NewManager());
        var jobId = await SubmitAsync(handler, Session("user-a"));

        var otherUser = await Call(handler, McpDatasetTools.GetQueryJob, new { jobId }, Session("user-b"));
        var otherTenant = await Call(handler, McpDatasetTools.GetQueryJob, new { jobId }, Session("user-a", "tenant-b"));
        var unknown = await Call(handler, McpDatasetTools.GetQueryJob, new { jobId = Guid.NewGuid().ToString("D") }, Session("user-b"));
        var malformed = await Call(handler, McpDatasetTools.GetQueryJob, new { jobId = "../" + jobId }, Session("user-b"));

        ErrorCode(otherUser).ShouldBe(McpErrorCodes.JobNotFound);
        otherTenant.ShouldBe(otherUser);
        unknown.ShouldBe(otherUser);
        malformed.ShouldBe(otherUser);
        otherUser.ShouldNotContain(jobId);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task CancelQueryJob_OtherOwner_DoesNotCancel()
    {
        var manager = NewManager();
        var handler = Handler(manager);
        var jobId = await SubmitAsync(handler, Session("user-a"));

        var foreign = await Call(handler, McpDatasetTools.CancelQueryJob, new { jobId }, Session("user-b"));

        ErrorCode(foreign).ShouldBe(McpErrorCodes.JobNotFound);
        (await manager.GetJobAsync(jobId, new TenantId(Tenant), "user-a"))!.State.ShouldBe(AsyncJobState.Queued);

        var own = await Call(handler, McpDatasetTools.CancelQueryJob, new { jobId }, Session("user-a"));

        using var doc = JsonDocument.Parse(own);
        doc.RootElement.GetProperty("cancelled").GetBoolean().ShouldBeTrue();
        doc.RootElement.GetProperty("state").GetString().ShouldBe("CANCELLED");
    }

    [Fact]
    public async Task JobTools_WithoutJobManager_AnswerToolNotAvailable()
    {
        var handler = Handler(jobs: null);

        var json = await Call(handler, McpDatasetTools.GetQueryJob, new { jobId = Guid.NewGuid().ToString("D") }, Session("user-a"));

        ErrorCode(json).ShouldBe(McpErrorCodes.ToolNotAvailable);
    }

    [Fact]
    public void JobTools_AreRegisteredAndClassified()
    {
        foreach (var name in new[] { McpDatasetTools.SubmitQueryJob, McpDatasetTools.GetQueryJob, McpDatasetTools.CancelQueryJob })
        {
            McpDatasetTools.IsDatasetTool(name).ShouldBeTrue(name);
            McpToolGroups.Of(name).ShouldBe(McpToolGroup.Query, name);
            McpToolAnnotations.IsClassified(name).ShouldBeTrue(name);
            Handler(null).CanHandle(name).ShouldBeTrue(name);
        }

        McpDatasetTools.ReadsRows(McpDatasetTools.SubmitQueryJob).ShouldBeTrue();
        McpDatasetTools.ReadsRows(McpDatasetTools.GetQueryJob).ShouldBeFalse();
        McpDatasetTools.TargetTable(McpDatasetTools.GetQueryJob, "{}").ShouldBe(McpDatasetTools.QueryJobTable);
        McpDatasetTools.TargetTable(McpDatasetTools.SubmitQueryJob, "{\"sql\":\"SELECT 1\"}").ShouldBeNull();
        McpErrorCodes.TargetDeniedCode(McpDatasetTools.SubmitQueryJob).ShouldBe("SQL_POLICY_DENIED");
        McpToolAnnotations.For(McpDatasetTools.GetQueryJob, false, false).ReadOnly.ShouldBeTrue();
        McpToolAnnotations.For(McpDatasetTools.SubmitQueryJob, false, false).Destructive.ShouldBeFalse();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task GuardrailSubmitQueryJob_DeniedTable_DoesNotSubmit()
    {
        var registry = new McpToolRegistry();
        registry.RegisterTool(Tool(McpDatasetTools.SubmitQueryJob));
        var executor = new StubMcpQueryExecutor();
        var pdp = Autheris.Tests.Unit.TestSupport.PdpTestDoubles.From(r =>
            r.Object.Identifier.TableName == "payroll"
                ? TableAccessDecision.Denied(r.Object.Identifier, "denied")
                : TableAccessDecision.Allowed(r.Object.Identifier, new System.Collections.Generic.Dictionary<string, Autheris.Domain.Interfaces.ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true));
        var guardrail = new AiDataGuardrailService(
            registry,
            Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true } }),
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            queryExecutor: executor,
            decisionPoint: pdp,
            tableMetadataRepository: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AnyTable());

        var denied = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, JsonSerializer.Serialize(new { sql = "SELECT salary FROM hr.public.payroll" })),
            Session("user-a"));
        var call = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.SubmitQueryJob, JsonSerializer.Serialize(new { sql = "CALL hr.raise(@p)" })),
            Session("user-a"));

        denied.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(denied).ShouldBe("SQL_POLICY_DENIED");
        McpErrorEnvelopeAssert.Code(call).ShouldBe(McpErrorCodes.InvalidParams);
        executor.Calls.ShouldBeEmpty();
    }
}
