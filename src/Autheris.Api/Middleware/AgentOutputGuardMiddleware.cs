namespace Autheris.Api.Middleware;

using System;
using System.Diagnostics;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Security;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Applies the MCP output guardrails (prompt-injection sanitizing, PII scrubbing) to all data-bearing endpoint responses
/// for agent tokens (GraphQL, WebSQL, Trino, REST data, change detection, procedures, analytics, OLAP, OData, async jobs,
/// and sample rows) so protection depends on the token scope and not on the transport.
/// Fail closed: every non-allowlisted route is guarded for agent callers, responses that cannot be inspected (streaming,
/// bulk/stream routes, non-JSON, above the buffer cap) are withheld (406/413), and Arrow export is refused (403).
/// App tokens are not touched.
/// </summary>
public sealed class AgentOutputGuardMiddleware
{
    internal const int MaxGuardedBytes = 16 * 1024 * 1024;

    internal enum AgentRouteDisposition
    {
        AllowListPassThrough,
        GuardJson,
        RejectStreaming,
        RefuseBinaryExport
    }

    private readonly RequestDelegate _next;
    private readonly AgentOutputGuard _guard;
    private readonly GatewayOptions _options;
    private readonly ILogger<AgentOutputGuardMiddleware> _logger;
    private readonly string _graphQlPath;
    private readonly string _mcpBasePath;

    public AgentOutputGuardMiddleware(
        RequestDelegate next,
        AgentOutputGuard guard,
        IOptions<GatewayOptions> options,
        ILogger<AgentOutputGuardMiddleware> logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _guard = guard ?? throw new ArgumentNullException(nameof(guard));
        _options = (options ?? throw new ArgumentNullException(nameof(options))).Value;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _graphQlPath = _options.GraphQL.EndpointPath.StartsWith('/', StringComparison.Ordinal)
            ? _options.GraphQL.EndpointPath
            : "/" + _options.GraphQL.EndpointPath;
        _mcpBasePath = McpPathResolver.Resolve(_options);
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (!IsAgentCaller(context.User, _options))
        {
            await _next(context);
            return;
        }

        switch (ClassifyRoute(context))
        {
            case AgentRouteDisposition.AllowListPassThrough:
                await _next(context);
                return;

            case AgentRouteDisposition.RefuseBinaryExport:
                // The binary export format cannot be inspected or scrubbed, so agent tokens never receive it.
                await ApiProblems.WriteAsync(
                    context, StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied,
                    "Binary exports are not available to agent tokens because they cannot be inspected; use a JSON endpoint.",
                    context.RequestAborted);
                return;

            case AgentRouteDisposition.RejectStreaming:
                await ApiProblems.WriteAsync(
                    context, StatusCodes.Status406NotAcceptable, ApiErrorCodes.NotAcceptable,
                    "Streaming responses are not available to agent tokens because they cannot be inspected; request a plain JSON response.",
                    context.RequestAborted);
                return;
        }

        var original = context.Response.Body;
        var buffer = new CappedBufferStream(MaxGuardedBytes);
        context.Response.Body = buffer;
        try
        {
            await _next(context);
        }
        finally
        {
            context.Response.Body = original;
        }

        if (context.Response.HasStarted)
        {
            // The inner pipeline bypassed the buffer; nothing can be withheld any more.
            _logger.LogError("Agent output guard could not inspect a response that had already started.");
            return;
        }

        if (buffer.Overflowed)
        {
            ResetResponse(context);
            await ApiProblems.WriteAsync(
                context, StatusCodes.Status413PayloadTooLarge, ApiErrorCodes.PayloadTooLarge,
                "The result is too large to be inspected for an agent token; narrow the query or lower the row limit.",
                context.RequestAborted);
            return;
        }

        if (buffer.Length == 0)
        {
            return;
        }

        if (!IsJson(context.Response.ContentType))
        {
            ResetResponse(context);
            await ApiProblems.WriteAsync(
                context, StatusCodes.Status406NotAcceptable, ApiErrorCodes.NotAcceptable,
                "Only JSON responses are available to agent tokens because other formats cannot be inspected.",
                context.RequestAborted);
            return;
        }

        AgentOutputGuardResult result;
        try
        {
            // A paged WebSQL body offers its continuation: the rows are cut to the inspection budget instead of losing the tail and next.
            result = _guard.Apply(context.Request.Path.Value ?? "agent-output", Encoding.UTF8.GetString(buffer.WrittenSpan), context.Features.Get<AgentPageResume>());
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Agent output guard failed; the response is withheld.");
            ResetResponse(context);
            await ApiProblems.WriteAsync(
                context, StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError,
                "The response could not be inspected and was withheld.", context.RequestAborted);
            return;
        }

        if (result.Modified)
        {
            RecordTelemetry(context, result);
        }

        if (result.RowsKept is { } rowsKept)
        {
            _logger.LogInformation("Agent output guard cut a WebSQL page to {RowsKept} rows to stay within the inspection budget.", rowsKept);
        }

        var bytes = Encoding.UTF8.GetBytes(result.Body);
        context.Response.ContentLength = bytes.Length;
        await original.WriteAsync(bytes, context.RequestAborted);
    }

    /// <summary>True when the token carries a configured agent scope or a scope mapped to the AutonomousAgents tier.</summary>
    internal static bool IsAgentCaller(ClaimsPrincipal? principal, GatewayOptions options)
    {
        if (principal is null)
        {
            return false;
        }

        var agentScopes = options.Mcp.GetEffectiveAgentScopes();
        var scopeTiers = options.ResourceGroups?.ScopeTiers;
        foreach (var claim in principal.Claims)
        {
            if (!string.Equals(claim.Type, "scp", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(claim.Type, "http://schemas.microsoft.com/identity/claims/scope", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(claim.Type, "scope", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var raw in claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                foreach (var configured in agentScopes)
                {
                    if (TokenAccessScope.IsSameScope(configured, raw))
                    {
                        return true;
                    }
                }

                if (scopeTiers is { Count: > 0 })
                {
                    foreach (var (configuredScope, tier) in scopeTiers)
                    {
                        if (tier == ResourceGroupTier.AutonomousAgents && TokenAccessScope.IsSameScope(configuredScope, raw))
                        {
                            return true;
                        }
                    }
                }
            }
        }

        return false;
    }

    internal AgentRouteDisposition ClassifyRoute(HttpContext context)
    {
        if (IsRefusedRoute(context))
        {
            return AgentRouteDisposition.RefuseBinaryExport;
        }

        if (IsStreamingDataRoute(context))
        {
            return AgentRouteDisposition.RejectStreaming;
        }

        if (IsAllowListedNonDataRoute(context))
        {
            return AgentRouteDisposition.AllowListPassThrough;
        }

        if (GatewayExtensibilityMiddleware.IsStreamingRequest(context))
        {
            return AgentRouteDisposition.RejectStreaming;
        }

        return AgentRouteDisposition.GuardJson;
    }

    private static bool IsRefusedRoute(HttpContext context) =>
        context.Request.Path.StartsWithSegments("/api/v1/export/arrow", StringComparison.OrdinalIgnoreCase);

    private static bool IsStreamingDataRoute(HttpContext context)
    {
        if (!HttpMethods.IsPost(context.Request.Method))
        {
            return false;
        }

        if (!context.Request.Path.StartsWithSegments("/api/v1/data", StringComparison.OrdinalIgnoreCase, out var remaining) ||
            !remaining.HasValue)
        {
            return false;
        }

        var segments = remaining.Value.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return segments.Length == 4 &&
               (string.Equals(segments[3], "stream", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(segments[3], "bulk", StringComparison.OrdinalIgnoreCase));
    }

    private bool IsAllowListedNonDataRoute(HttpContext context)
    {
        var path = context.Request.Path;
        if (GatewayEndpointMetadata.HasTransport(context, DataSourceTransportFlags.Mcp) ||
            path.StartsWithSegments(_mcpBasePath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (GatewayEndpointMetadata.IsHealthProbe(context) ||
            GatewayEndpointMetadata.IsMetricsEndpoint(context) ||
            GatewayEndpointMetadata.IsPublicDocument(context))
        {
            return true;
        }

        var isSafeRead = HttpMethods.IsGet(context.Request.Method) || HttpMethods.IsHead(context.Request.Method);
        if (isSafeRead && IsSafeReadOpenApiOrListingRoute(path))
        {
            return true;
        }

        if (GatewayEndpointMetadata.HasTransport(context, DataSourceTransportFlags.GraphQL) ||
            GatewayEndpointMetadata.HasTransport(context, DataSourceTransportFlags.WebSql) ||
            GatewayEndpointMetadata.HasTransport(context, DataSourceTransportFlags.Trino) ||
            path.StartsWithSegments(_graphQlPath, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return path.StartsWithSegments("/.well-known", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments("/ui", StringComparison.OrdinalIgnoreCase) ||
               path.Equals("/swagger", StringComparison.OrdinalIgnoreCase) ||
               path.Equals("/docs", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.Auth, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.MeSession, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.Dev, StringComparison.OrdinalIgnoreCase) ||
               IsExemptConsentsRoute(path) ||
               path.StartsWithSegments(ApiRoutes.Governance, StringComparison.OrdinalIgnoreCase) ||
               (path.StartsWithSegments("/api/v1/catalog", StringComparison.OrdinalIgnoreCase) &&
                !IsCatalogSamplePath(path)) ||
               path.StartsWithSegments(ApiRoutes.MeUsage, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.Me2fa, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.MeLimits, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.MeInbox, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments("/api/v1/usage", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments("/api/v1/products", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments("/api/v1/authz", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments("/api/v1/grants", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments("/api/v1/tenants", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.Admin, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.Webhooks, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments("/api/v1/envoy", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments("/scim", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.DbtIntegration, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.Lineage, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments(ApiRoutes.Cdc, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWithSegments("/modules", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The consents root is exempt except the bulk route, which stays guarded.</summary>
    private static bool IsExemptConsentsRoute(PathString path) =>
        path.StartsWithSegments(ApiRoutes.Consents, StringComparison.OrdinalIgnoreCase) &&
        !path.StartsWithSegments(ApiRoutes.ConsentsBulk, StringComparison.OrdinalIgnoreCase);

    private static bool IsSafeReadOpenApiOrListingRoute(PathString path)
    {
        if (path.StartsWithSegments("/api/v1/openapi", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/v1/sql/openapi.json", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/v1/queries/openapi.json", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/v1/procedures/openapi.json", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/v1/queries", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/v1/queries/", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/v1/procedures", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/v1/procedures/", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/v1/analytics/metrics", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (path.Equals("/odata/v4", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/odata/v4/", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/odata/v4/$metadata", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWithSegments("/odata/v4/$openapi", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static bool IsCatalogSamplePath(PathString path)
    {
        var value = path.Value;
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        var segments = value.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (var seg in segments)
        {
            if (string.Equals(seg, "samples", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(seg, "sample-rows", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsJson(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType))
        {
            return false;
        }

        var media = contentType.Split(';', 2)[0].Trim();
        return media.Equals("application/json", StringComparison.OrdinalIgnoreCase) ||
               media.EndsWith("+json", StringComparison.OrdinalIgnoreCase);
    }

    private static void ResetResponse(HttpContext context)
    {
        context.Response.ContentLength = null;
        context.Response.ContentType = null;
        context.Response.Headers.Remove("Content-Encoding");
        context.Response.Headers.Remove("Content-Disposition");
    }

    private static void RecordTelemetry(HttpContext context, AgentOutputGuardResult result)
    {
        var details = context.Features.Get<AuditContext>()?.AdditionalDetails;
        if (details is not null)
        {
            details["agentOutputInjectionWithheld"] = result.InjectionWithheld;
            details["agentOutputPiiScrubbed"] = result.PiiScrubbed;
            if (result.RowsKept is { } rowsKept)
            {
                details["agentOutputRowsKept"] = rowsKept;
            }
        }

        Activity.Current?.SetTag("autheris.agent_output_guard.modified", true);
    }

    /// <summary>Write-only buffer that stops collecting above its cap and reports the overflow instead of growing.</summary>
    private sealed class CappedBufferStream : Stream
    {
        private readonly MemoryStream _buffer = new();
        private readonly long _cap;

        public CappedBufferStream(long cap) => _cap = cap;

        public bool Overflowed { get; private set; }

        public ReadOnlySpan<byte> WrittenSpan =>
            _buffer.TryGetBuffer(out var seg) ? seg.AsSpan(0, (int)_buffer.Length) : _buffer.ToArray();

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _buffer.Length;
        public override long Position { get => _buffer.Length; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (Overflowed)
            {
                return;
            }

            if (_buffer.Length + buffer.Length > _cap)
            {
                Overflowed = true;
                _buffer.SetLength(0);
                return;
            }

            _buffer.Write(buffer);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Write(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }
    }
}
