using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Api.Middleware;

/// <summary>
/// Central access audit middleware providing comprehensive, fail-closed audit by default (AUDIT §3.1).
/// Guarantees exactly one audit completion log entry per request unless explicitly exempted.
/// </summary>
public sealed class AccessAuditMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<AccessAuditMiddleware> _logger;
    private readonly IAuthFailureAggregator? _authFailureAggregator;
    private readonly AuditBufferBudget _bufferBudget;
    private readonly int _maxAuditResponseBufferBytes;
    private const int MaxTargetLength = 256;
    private const int DefaultMaxAuditResponseBufferBytes = 16 * 1024 * 1024;
    private const int UnroutedLogSampleInterval = 100;
    private static long _unroutedLogSequence;

    public AccessAuditMiddleware(
        RequestDelegate next,
        IOptions<GatewayOptions> options,
        ILogger<AccessAuditMiddleware> logger,
        IAuthFailureAggregator? authFailureAggregator = null)
        : this(next, options, logger, authFailureAggregator, AuditBufferBudget.Default, DefaultMaxAuditResponseBufferBytes)
    {
    }

    internal AccessAuditMiddleware(
        RequestDelegate next,
        IOptions<GatewayOptions> options,
        ILogger<AccessAuditMiddleware> logger,
        IAuthFailureAggregator? authFailureAggregator,
        AuditBufferBudget bufferBudget,
        int maxAuditResponseBufferBytes = DefaultMaxAuditResponseBufferBytes)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _authFailureAggregator = authFailureAggregator;
        _bufferBudget = bufferBudget ?? throw new ArgumentNullException(nameof(bufferBudget));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxAuditResponseBufferBytes);
        _maxAuditResponseBufferBytes = maxAuditResponseBufferBytes;
    }

    public async Task InvokeAsync(HttpContext context, IAuditWriter auditWriter, AuditContext auditContext)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(auditWriter);
        ArgumentNullException.ThrowIfNull(auditContext);

        context.Features.Set(auditContext);

        var path = context.Request.Path.Value ?? "/";
        auditContext.Channel = ResolveChannel(path, context);
        auditContext.SourceIp = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        auditContext.TraceId = Activity.Current?.TraceId.ToString() ?? context.TraceIdentifier;

        BoundedResponseBufferStream? bufferStream = null;
        IHttpResponseBodyFeature? originalBodyFeature = null;
        BufferedAuditResponseBodyFeature? bufferedBodyFeature = null;
        Stream? originalBodyStream = null;

        if (ShouldBufferForRequiredAudit(context))
        {
            ValueTask OnBeforePassThroughAsync(string reason, CancellationToken _) =>
                new(RecordPassThroughIntentAuditAsync(context, auditWriter, auditContext, reason));

            originalBodyFeature = context.Features.Get<IHttpResponseBodyFeature>();
            if (originalBodyFeature is null)
            {
                _ = context.Response.Body;
                originalBodyFeature = context.Features.Get<IHttpResponseBodyFeature>();
            }

            if (originalBodyFeature is not null)
            {
                bufferStream = new BoundedResponseBufferStream(
                    originalBodyFeature.Stream,
                    _maxAuditResponseBufferBytes,
                    context.Response,
                    OnBeforePassThroughAsync,
                    _bufferBudget);
                bufferedBodyFeature = new BufferedAuditResponseBodyFeature(originalBodyFeature, bufferStream);
                context.Features.Set<IHttpResponseBodyFeature>(bufferedBodyFeature);
            }
            else
            {
                originalBodyStream = context.Response.Body;
                bufferStream = new BoundedResponseBufferStream(
                    originalBodyStream,
                    _maxAuditResponseBufferBytes,
                    context.Response,
                    OnBeforePassThroughAsync,
                    _bufferBudget);
                context.Response.Body = bufferStream;
            }
        }

        var exceptionOccurred = false;
        int? exceptionStatus = null;
        try
        {
            await _next(context).ConfigureAwait(false);
        }
        catch (AuditUnavailableException) when (bufferStream is not null && bufferStream.IntentAuditFailed && !context.Response.HasStarted && !bufferStream.IsPassThrough)
        {
            bufferStream.DiscardBufferedBytes();
            ResetResponseBodyHeadersForFailClosed(context.Response);
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            context.Response.Headers.RetryAfter = "5";
            auditContext.MarkHandled();
            exceptionOccurred = true;
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            exceptionOccurred = true;
            exceptionStatus = GatewayExceptionStatusMapper.ClientClosedRequest;
            if (!auditContext.IsHandled)
            {
                auditContext.Error("CLIENT_ABORTED", AuditEventTypes.QueryExecutionError);
            }
            throw;
        }
        catch (Exception ex)
        {
            exceptionOccurred = true;
            exceptionStatus = GatewayExceptionStatusMapper.Resolve(ex);
            if (!auditContext.IsHandled)
            {
                auditContext.Error(AuditExceptionCode.For(ex), AuditEventTypes.QueryExecutionError);
            }
            throw;
        }
        finally
        {
            if (bufferedBodyFeature is not null)
            {
                if (bufferStream?.IntentAuditFailed != true)
                {
                    await bufferedBodyFeature.FlushWriterAsync(CancellationToken.None).ConfigureAwait(false);
                }

                bufferedBodyFeature.Dispose();
                context.Features.Set<IHttpResponseBodyFeature>(originalBodyFeature!);
            }
            else if (originalBodyStream is not null)
            {
                context.Response.Body = originalBodyStream;
            }

            var shouldFlushBuffer = await FinalizeAuditAsync(context, auditWriter, auditContext, exceptionOccurred, exceptionStatus, bufferStream).ConfigureAwait(false);
            if (shouldFlushBuffer
                && !exceptionOccurred
                && bufferStream is not null
                && !bufferStream.IsPassThrough
                && bufferStream.BufferedLength > 0)
            {
                var targetStream = originalBodyFeature?.Stream ?? originalBodyStream!;
                await targetStream.WriteAsync(bufferStream.WrittenMemory, CancellationToken.None).ConfigureAwait(false);
            }

            bufferStream?.Dispose();
        }
    }

    private async Task<bool> FinalizeAuditAsync(
        HttpContext context,
        IAuditWriter auditWriter,
        AuditContext auditContext,
        bool exceptionOccurred,
        int? statusOverride = null,
        BoundedResponseBufferStream? bufferStream = null)
    {
        if (auditContext.IsHandled)
        {
            return true;
        }

        var endpoint = context.GetEndpoint();
        var exemption = endpoint?.Metadata.GetMetadata<AuditExemption>();
        if (exemption != null)
        {
            return true;
        }

        var policy = endpoint?.Metadata.GetMetadata<AuditPolicy>();
        int statusCode = statusOverride ?? context.Response.StatusCode;

        // Router-produced 4xx (404/405/400...) on unrouted paths are scanner noise: never persist a chain row with a
        // client-chosen target. 401/403/429 and any exception/5xx path keep the regular audit behaviour (fail-closed).
        if (endpoint == null
            && !exceptionOccurred
            && statusCode >= StatusCodes.Status400BadRequest
            && statusCode < StatusCodes.Status500InternalServerError
            && statusCode is not (StatusCodes.Status401Unauthorized or StatusCodes.Status403Forbidden or StatusCodes.Status429TooManyRequests))
        {
            RecordUnroutedRequest(context, auditContext, statusCode);
            auditContext.MarkHandled();
            return true;
        }
        var isDelegated = policy?.Level == AuditLevel.Delegated;
        if (isDelegated && !exceptionOccurred && statusCode < StatusCodes.Status400BadRequest)
        {
            // Delegated routes audit their successful path in the domain layer (which calls MarkHandled).
            // Denials, failures and exceptions are never delegated away: they are finalized here (fail-closed).
            return true;
        }

        ResolveSecurityContext(context, auditContext);

        if (statusCode == StatusCodes.Status401Unauthorized)
        {
            auditContext.Deny(auditContext.ReasonCode ?? "UNAUTHORIZED", AuditEventTypes.AuthFailed);
        }
        else if (statusCode == StatusCodes.Status403Forbidden)
        {
            auditContext.Deny(auditContext.ReasonCode ?? "FORBIDDEN", AuditEventTypes.AuthzEndpointDenied);
        }
        else if (statusCode == StatusCodes.Status429TooManyRequests)
        {
            auditContext.Deny(auditContext.ReasonCode ?? "RATE_LIMIT_EXCEEDED", AuditEventTypes.RateLimitExceeded);
        }
        else if (statusCode >= 500 && auditContext.Decision != "DENY")
        {
            if (string.IsNullOrEmpty(auditContext.ReasonCode))
            {
                auditContext.Error($"HTTP_{statusCode}", AuditEventTypes.QueryExecutionError);
            }
        }
        else if (isDelegated && statusCode >= StatusCodes.Status400BadRequest && statusCode < 500 && auditContext.Decision == "ALLOW")
        {
            auditContext.Deny($"HTTP_{statusCode}", AuditEventTypes.AuthzEndpointDenied);
        }

        var eventType = auditContext.EventType ?? policy?.EventType ?? (auditContext.Decision == "DENY" ? AuditEventTypes.AuthzEndpointDenied : AuditEventTypes.TableQuery);
        var rawTarget = string.IsNullOrWhiteSpace(auditContext.Target) ? context.Request.Path.Value ?? "/" : auditContext.Target;
        var target = Truncate(rawTarget, MaxTargetLength);

        var detailsBuilder = new AuditDetailsBuilder()
            .WithField("channel", auditContext.Channel)
            .WithField("sourceIp", auditContext.SourceIp)
            .WithField("method", context.Request.Method)
            .WithField("path", context.Request.Path.Value)
            .WithField("statusCode", statusCode)
            .WithField("reasonCode", auditContext.ReasonCode);

        if (auditContext.Rows.HasValue) detailsBuilder.WithField("rows", auditContext.Rows.Value);
        if (auditContext.Bytes.HasValue) detailsBuilder.WithField("bytes", auditContext.Bytes.Value);

        foreach (var (k, v) in auditContext.AdditionalDetails)
        {
            detailsBuilder.WithField(k, v);
        }

        // DT-A-6: callers without a resolved tenant (anonymous, invalid claim) are audited in the platform bucket.
        var auditTenant = auditContext.TenantId.Value is null ? TenantId.Platform : auditContext.TenantId;
        var entry = new AuditLogEntry
        {
            TenantId = auditTenant,
            EventType = eventType,
            ActorSid = auditContext.ActorSid,
            TargetTable = target,
            Decision = auditContext.Decision,
            TraceId = auditContext.TraceId,
            DetailsJson = detailsBuilder.Build()
        };

        if (statusCode == StatusCodes.Status401Unauthorized && _authFailureAggregator != null)
        {
            await _authFailureAggregator.RecordFailureAsync(
                auditContext.SourceIp ?? "unknown",
                auditContext.ReasonCode ?? "AUTH_FAILED",
                auditContext.ActorSid.Value,
                auditTenant.Value).ConfigureAwait(false);
        }
        else if (statusCode == StatusCodes.Status429TooManyRequests && _authFailureAggregator != null)
        {
            await _authFailureAggregator.RecordRateLimitAsync(
                auditContext.SourceIp ?? "unknown",
                auditContext.ActorSid.Value,
                auditTenant.Value).ConfigureAwait(false);
        }
        else if (statusCode == StatusCodes.Status403Forbidden && _authFailureAggregator != null)
        {
            await _authFailureAggregator.RecordForbiddenAsync(
                entry,
                context.Request.Path.Value ?? "/",
                CancellationToken.None).ConfigureAwait(false);
        }
        else
        {
            // Denials never depend on the audit outcome: a DENY is written best-effort (failures are logged and counted by
            // the writer), whereas non-denial outcomes use required audit and fail closed via AuditUnavailableException.
            // Required-audit REST/attributed routes buffer their response body so RecordRequiredAsync completes before
            // response bytes reach the client; non-buffered or pass-through fallback writes record with CancellationToken.None.
            if (auditContext.Decision == "DENY")
            {
                await auditWriter.RecordBestEffortAsync(entry, CancellationToken.None).ConfigureAwait(false);
            }
            else
            {
                var responseAlreadyStarted = context.Response.HasStarted || (bufferStream?.IsPassThrough == true);
                if (responseAlreadyStarted)
                {
                    GatewayDiagnostics.AuditResponseAlreadyStartedCounter.Add(
                        1,
                        new KeyValuePair<string, object?>("channel", auditContext.Channel),
                        new KeyValuePair<string, object?>("status_code", statusCode));
                    _logger.LogWarning(
                        "Required audit running after response already started for {Method} {Path} (StatusCode={StatusCode}, Reason={Reason})",
                        LogSanitizer.Sanitize(context.Request.Method),
                        Truncate(LogSanitizer.Sanitize(context.Request.Path.Value ?? "/"), 128),
                        statusCode,
                        bufferStream?.PassThroughReason ?? "ResponseStarted");
                }

                try
                {
                    await auditWriter.RecordRequiredAsync(entry, CancellationToken.None).ConfigureAwait(false);
                }
                catch (AuditUnavailableException) when (!exceptionOccurred && bufferStream is not null && !responseAlreadyStarted)
                {
                    bufferStream.DiscardBufferedBytes();
                    ResetResponseBodyHeadersForFailClosed(context.Response);
                    context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                    context.Response.Headers.RetryAfter = "5";
                    auditContext.MarkHandled();
                    return false;
                }
            }
        }

        auditContext.MarkHandled();
        return true;
    }

    private bool ShouldBufferForRequiredAudit(HttpContext context)
    {
        var endpoint = context.GetEndpoint();
        if (endpoint is null || endpoint.Metadata.GetMetadata<AuditExemption>() is not null)
        {
            return false;
        }

        var policy = endpoint.Metadata.GetMetadata<AuditPolicy>();
        if (policy is not { Level: AuditLevel.Full or AuditLevel.Summarized })
        {
            return false;
        }

        if (context.WebSockets.IsWebSocketRequest ||
            ResourceGroupMiddleware.IsPersistentConnectionRequest(context, _options.Value))
        {
            return false;
        }

        return true;
    }

    private static Task RecordPassThroughIntentAuditAsync(
        HttpContext context,
        IAuditWriter auditWriter,
        AuditContext auditContext,
        string passThroughReason)
    {
        ResolveSecurityContext(context, auditContext);

        var endpoint = context.GetEndpoint();
        var policy = endpoint?.Metadata.GetMetadata<AuditPolicy>();
        var statusCode = context.Response.StatusCode;
        var eventType = auditContext.EventType ?? policy?.EventType ?? AuditEventTypes.TableQuery;
        var rawTarget = string.IsNullOrWhiteSpace(auditContext.Target)
            ? context.Request.Path.Value ?? "/"
            : auditContext.Target;
        var target = Truncate(rawTarget, MaxTargetLength);

        var detailsBuilder = new AuditDetailsBuilder()
            .WithField("channel", auditContext.Channel)
            .WithField("sourceIp", auditContext.SourceIp)
            .WithField("method", context.Request.Method)
            .WithField("path", context.Request.Path.Value)
            .WithField("statusCode", statusCode)
            .WithField("intent", true)
            .WithField("passThroughReason", passThroughReason);

        if (!string.IsNullOrEmpty(auditContext.ReasonCode))
        {
            detailsBuilder.WithField("reasonCode", auditContext.ReasonCode);
        }

        foreach (var (k, v) in auditContext.AdditionalDetails)
        {
            detailsBuilder.WithField(k, v);
        }

        var auditTenant = auditContext.TenantId.Value is null ? TenantId.Platform : auditContext.TenantId;
        var intentEntry = new AuditLogEntry
        {
            TenantId = auditTenant,
            EventType = eventType,
            ActorSid = auditContext.ActorSid,
            TargetTable = target,
            Decision = AuditDecisions.Pending,
            TraceId = auditContext.TraceId,
            DetailsJson = detailsBuilder.Build()
        };

        return auditWriter.RecordRequiredAsync(intentEntry, CancellationToken.None);
    }

    private static void ResetResponseBodyHeadersForFailClosed(HttpResponse response)
    {
        response.ContentLength = null;
        response.ContentType = null;
        response.Headers.Remove("Content-Encoding");
        response.Headers.Remove("Content-Disposition");
        response.Headers.Remove("ETag");
        response.Headers.Remove("Transfer-Encoding");
    }

    private void RecordUnroutedRequest(HttpContext context, AuditContext auditContext, int statusCode)
    {
        GatewayDiagnostics.UnroutedRequestCounter.Add(
            1,
            new KeyValuePair<string, object?>("status_code", statusCode),
            new KeyValuePair<string, object?>("channel", auditContext.Channel));

        if (Interlocked.Increment(ref _unroutedLogSequence) % UnroutedLogSampleInterval == 1)
        {
            _logger.LogInformation(
                "Unrouted request answered with {StatusCode} (sampled 1/{SampleInterval}): {Method} {Path}",
                statusCode,
                UnroutedLogSampleInterval,
                LogSanitizer.Sanitize(context.Request.Method),
                Truncate(LogSanitizer.Sanitize(context.Request.Path.Value ?? "/"), 128));
        }
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];

    internal static void ResolveSecurityContext(HttpContext context, AuditContext auditContext)
    {
        if (context.User?.Identity?.IsAuthenticated == true)
        {
            var sidClaim = context.User.FindFirst("sid")?.Value
                ?? context.User.FindFirst(ClaimTypes.PrimarySid)?.Value
                ?? context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value
                ?? context.User.FindFirst("sub")?.Value;

            if (!string.IsNullOrWhiteSpace(sidClaim))
            {
                auditContext.ActorSid = new Sid(sidClaim);
            }

            // Tenant attribution uses the same precedence as the rest of the pipeline: the resolved SecurityPrincipalContext
            // first, then the canonical claim resolution. An invalid claim never fails the audit finalizer (that
            // surfaced as a 500); the entry goes to the platform bucket (DT-A-6), is flagged, and never records the raw claim value.
            if (context.Items.TryGetValue(SecurityPrincipalContext.ItemKey, out var item) && item is SecurityPrincipalContext principalContext)
            {
                if (principalContext.ResolvedTenant is { } resolvedTenant && resolvedTenant.Value is not null)
                {
                    auditContext.TenantId = resolvedTenant;
                    if (principalContext.TenantSelectedByHeader)
                    {
                        // Only the fact of the override and the validated home tenant are recorded; never the raw header.
                        auditContext.AdditionalDetails["tenantOverride"] = true;
                        auditContext.AdditionalDetails["homeTenant"] = (principalContext.HomeTenant ?? TenantId.Platform).Value;
                    }
                }
                else if (principalContext.TenantClaimInvalid)
                {
                    auditContext.AdditionalDetails["tenantClaim"] = "INVALID";
                }
            }
            else
            {
                try
                {
                    auditContext.TenantId = context.User.GetTenantId();
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or Autheris.Domain.Exceptions.GatewaySecurityException)
                {
                    auditContext.AdditionalDetails["tenantClaim"] = "INVALID";
                }
            }
        }
    }

    private string ResolveChannel(string path, HttpContext context)
    {
        if (context.Request.Path.StartsWithSegments(GatewayApplicationBuilderExtensions.ResolveGraphQlPath(_options.Value), StringComparison.OrdinalIgnoreCase))
            return "GraphQL";
        if (McpPathResolver.IsMcpRequest(context.Request.Path, _options.Value)) return "MCP";
        return ResolvePathChannel(path);
    }

    /// <summary>Audit channel derived from the path prefix alone (GraphQL and MCP are resolved from configuration before this).</summary>
    internal static string ResolvePathChannel(string path)
    {
        if (path.StartsWith("/odata", StringComparison.OrdinalIgnoreCase)) return "OData";
        if (path.StartsWith("/api/v1/websql", StringComparison.OrdinalIgnoreCase) || path.StartsWith("/api/v1/sql", StringComparison.OrdinalIgnoreCase)) return "WebSQL";
        if (path.StartsWith("/api/v1/lakehouse", StringComparison.OrdinalIgnoreCase)) return "Iceberg";
        if (path.StartsWith("/api/v1/duckdb", StringComparison.OrdinalIgnoreCase)) return "DuckDB";
        if (path.StartsWith("/api/v1/envoy", StringComparison.OrdinalIgnoreCase)) return "Envoy";
        if (path.StartsWith(ApiRoutes.Webhooks, StringComparison.OrdinalIgnoreCase)) return "Webhook";
        return "REST";
    }
}
