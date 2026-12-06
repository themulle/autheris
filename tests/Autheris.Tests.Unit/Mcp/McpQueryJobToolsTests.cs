namespace Autheris.Tests.Unit.Mcp;

using System;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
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
        new(Substitute.For<IAuditLogRepository>(), jobOptions: Options.Create(new AsyncJobOptions { ScratchDirectory = _scratch }));

    private static McpToolExecutionHandler Handler(IAsyncQueryJobManager? jobs, IReadPathSwitches? switches = null) =>
        new(
            Substitute.For<IGovernedSqlExecutionService>(),
            Substitute.For<IGovernedDataQueryService>(),
            Substitute.For<ICatalogDiscoveryService>(),
            Substitute.For<IApiDispatcherService>(),
            Substitute.For<ILineageGraphStore>(),
            new InMemoryTableMetadataRepository(),
            switches: switches,
            jobManager: jobs);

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
        root.GetProperty("state").GetString().ShouldBe("Queued");
        root.GetProperty("resultDownloadUrl").GetString().ShouldBe($"/api/v1/jobs/{jobId}/result");
        root.GetProperty("statusUrl").GetString().ShouldBe($"/api/v1/jobs/{jobId}/status");
        root.EnumerateObject().Select(p => p.Name)
            .ShouldBe(["jobId", "state", "createdAt", "statusUrl", "resultDownloadUrl", "next"], ignoreOrder: true);
        json.ShouldNotContain("customers");
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SubmitQueryJob_UsesMcpIngressAndSessionPrincipal()
    {
        var jobs = Substitute.For<IAsyncQueryJobManager>();
        jobs.SubmitJobAsync(Arg.Any<AsyncQueryJobRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<TenantId>(), Arg.Any<DataSourceTransportFlags>(), Arg.Any<CancellationToken>())
            .Returns(ci => new AsyncJobDescriptor(Guid.NewGuid().ToString("D"), Tenant, "user-a", ci.Arg<AsyncQueryJobRequest>().Query, "json", AsyncJobState.Queued, DateTimeOffset.UtcNow));
        var handler = Handler(jobs);

        await Call(handler, McpDatasetTools.SubmitQueryJob, new { sql = "SELECT 1", format = "csv", maxRows = 500 }, Session("user-a"));

        await jobs.Received(1).SubmitJobAsync(
            Arg.Is<AsyncQueryJobRequest>(r => r.Query == "SELECT 1" && r.Format == "csv" && r.MaxRows == 500),
            Arg.Is<ClaimsPrincipal>(p => AsyncJobOwner.Resolve(p) == "user-a"),
            new TenantId(Tenant),
            DataSourceTransportFlags.Mcp,
            Arg.Any<CancellationToken>());
    }

    [Theory]
    [InlineData("{\"sql\":\"\"}")]
    [InlineData("{\"sql\":\"SELECT 1\",\"format\":\"parquet\"}")]
    [InlineData("{\"sql\":\"SELECT 1\",\"maxRows\":0}")]
    public async Task SubmitQueryJob_InvalidArguments_AnswerInvalidParamsAndSubmitNothing(string args)
    {
        var jobs = Substitute.For<IAsyncQueryJobManager>();
        var handler = Handler(jobs);

        var json = await handler.ExecuteToolAsync(Tool(McpDatasetTools.SubmitQueryJob), args, Session("user-a"));

        ErrorCode(json).ShouldBe(McpErrorCodes.InvalidParams);
        await jobs.DidNotReceiveWithAnyArgs().SubmitJobAsync(default!, default!, default, default, default);
    }

    [Fact]
    public async Task SubmitQueryJob_QueueLimit_AnswersJobQueueLimitWithRetryAfter()
    {
        var jobs = Substitute.For<IAsyncQueryJobManager>();
        jobs.SubmitJobAsync(Arg.Any<AsyncQueryJobRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<TenantId>(), Arg.Any<DataSourceTransportFlags>(), Arg.Any<CancellationToken>())
            .Returns<AsyncJobDescriptor>(_ => throw new AsyncJobQueueLimitExceededException(5));
        var handler = Handler(jobs);

        var json = await Call(handler, McpDatasetTools.SubmitQueryJob, new { sql = "SELECT 1" }, Session("user-a"));

        ErrorCode(json).ShouldBe(McpErrorCodes.JobQueueLimitExceeded);
        json.ShouldContain("\"retryAfterSeconds\":30");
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
        doc.RootElement.GetProperty("state").GetString().ShouldBe("Queued");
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
        doc.RootElement.GetProperty("state").GetString().ShouldBe("Cancelled");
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
        var executor = Substitute.For<IMcpQueryExecutor>();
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
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }
}
