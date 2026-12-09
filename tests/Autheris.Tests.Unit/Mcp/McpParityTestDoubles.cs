namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Changes;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;

/// <summary>Hand-written test doubles for the MCP parity tests (async query jobs, get_changes, invoke_api routes).</summary>
internal static class McpParityTestDoubles
{
    /// <summary>Builds a handler whose core services are inert doubles; only the optional services under test are wired.</summary>
    public static McpToolExecutionHandler Handler(
        IAsyncQueryJobManager? jobManager = null,
        IGovernedChangeDetectionService? changeDetection = null,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? gatewayOptions = null,
        Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? scopeGuard = null,
        IReadPathSwitches? switches = null,
        Autheris.Application.Security.IHitLStepUpTicketContext? stepUpTicketContext = null) =>
        new(
            StubGovernedSqlExecutionService.Empty,
            new RecordingDataQueryService(),
            new StubCatalogDiscoveryService(),
            new UnusedApiDispatcherService(),
            new InMemoryLineageGraphStore(),
            new InMemoryTableMetadataRepository(),
            gatewayOptions: gatewayOptions,
            scopeGuard: scopeGuard,
            switches: switches,
            jobManager: jobManager,
            changeDetection: changeDetection,
            stepUpTicketContext: stepUpTicketContext);
}

/// <summary>Records dataset queries and answers an empty envelope.</summary>
internal sealed class RecordingDataQueryService : IGovernedDataQueryService
{
    public List<DatasetQueryRequest> Requests { get; } = [];

    public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, RequestContext context, CancellationToken ct = default)
    {
        Requests.Add(request);
        return Task.FromResult(new DatasetQueryEnvelope(request.Table.ToString(), 0, 0, request.Limit, false, [], []));
    }
}

/// <summary>An API dispatcher that must not be reached.</summary>
internal sealed class UnusedApiDispatcherService : IApiDispatcherService
{
    public Task<string> DescribeApiAsync(string endpoint, string? method = null, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<string> InvokeApiAsync(string endpoint, string method, IReadOnlyDictionary<string, object?>? parameters = null, object? body = null, RequestContext? context = null, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<string> GetOpenApiJsonAsync(CancellationToken ct = default) => throw new NotSupportedException();
    public Task<string> GetEndpointsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
    public Task<string> GetMcpToolsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
    public Task<string> GetQueryGuideDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
}

/// <summary>Records changesSince requests and answers through <see cref="OnChangesSince"/>.</summary>
internal sealed class StubChangeDetectionService(Func<ChangesSinceRequest, ChangesSinceResponse> onChangesSince) : IGovernedChangeDetectionService
{
    public List<ChangesSinceRequest> Requests { get; } = [];

    public Func<ChangesSinceRequest, ChangesSinceResponse> OnChangesSince { get; } = onChangesSince;

    public Task<ChangeCheckResult> CheckTableModifiedAsync(TableIdentifier table, ClaimsPrincipal user, TenantId tenantId, string? ifNoneMatchToken = null, string? clientIp = null, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public string IssueCursor(TableIdentifier table, ClaimsPrincipal user, TenantId tenantId, long syncVersion, DateTimeOffset? issuedAtUtc = null) =>
        throw new NotSupportedException();

    public ChangesSinceCursorPayload ValidateCursor(string cursor, TableIdentifier expectedTable, ClaimsPrincipal user, TenantId tenantId, long? minValidVersion = null) =>
        throw new NotSupportedException();

    public Task<ChangesSinceResponse> GetChangesSinceAsync(ChangesSinceRequest request, CancellationToken ct = default)
    {
        Requests.Add(request);
        return Task.FromResult(OnChangesSince(request));
    }
}

/// <summary>Records job submissions and answers through <see cref="OnSubmit"/>; the other operations must not be reached.</summary>
internal sealed class RecordingAsyncQueryJobManager(Func<AsyncQueryJobRequest, AsyncJobDescriptor>? onSubmit = null) : IAsyncQueryJobManager
{
    public List<(AsyncQueryJobRequest Request, ClaimsPrincipal User, TenantId TenantId, DataSourceTransportFlags Ingress)> Submissions { get; } = [];

    public Func<AsyncQueryJobRequest, AsyncJobDescriptor>? OnSubmit { get; } = onSubmit;

    public Task<AsyncJobDescriptor> SubmitJobAsync(AsyncQueryJobRequest request, ClaimsPrincipal user, TenantId tenantId, DataSourceTransportFlags ingress = DataSourceTransportFlags.None, CancellationToken ct = default)
    {
        Submissions.Add((request, user, tenantId, ingress));
        return OnSubmit is null ? throw new NotSupportedException() : Task.FromResult(OnSubmit(request));
    }

    public Task<AsyncJobDescriptor?> GetJobAsync(string jobId, TenantId tenantId, string userSid, CancellationToken ct = default) => throw new NotSupportedException();

    public Task<Stream?> GetJobResultStreamAsync(string jobId, TenantId tenantId, ClaimsPrincipal user, IAccessDecisionPoint decisionPoint, ITableMetadataRepository metadataRepository, TrinoSqlEngine.ISqlEngine? sqlEngine = null, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public Task<System.Collections.Generic.IReadOnlyList<AsyncJobDescriptor>> ListOwnJobsAsync(TenantId tenantId, string userSid, CancellationToken ct = default) =>

        throw new NotSupportedException();


    public Task<bool> CancelJobAsync(string jobId, TenantId tenantId, string userSid, CancellationToken ct = default) => throw new NotSupportedException();

    public Task PurgeExpiredJobsAsync(TimeSpan retentionPeriod, CancellationToken ct = default) => throw new NotSupportedException();
}
