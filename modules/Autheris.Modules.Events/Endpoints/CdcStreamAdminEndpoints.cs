namespace Autheris.Api.Endpoints;

using System;
using System.Text.Json;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Streaming;
using Autheris.Application.Streaming.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Modules.Abstractions;
using Autheris.Modules.Events;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// 99 D-A14 / administration of the governed CDC streams. Global governance administrators only; never returns
/// payloads, fingerprints, wrapped keys or key material. Unknown and malformed ids answer identically (404).
/// </summary>
public static class CdcStreamAdminEndpoints
{
    internal static void MapEndpoints(RouteGroupBuilder app)
    {
        app.MapGet("/streams", (HttpContext context, CdcStreamAdminService service, CancellationToken ct) => ListAsync(context, service, ct))
            .RequireAuthorization(GovernanceAdminPolicy)
            .WithModuleClusterWideScope(StreamsAreGlobal)
            .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        app.MapPost("/streams/{id}/resync", (
                string id, bool? discardUnreadable, string? confirmStreamId, HttpContext context, CdcStreamAdminService service, IAuditWriter audit, CancellationToken ct)
            => ResyncAsync(id, discardUnreadable ?? false, confirmStreamId, context, service, audit, ct))
            .RequireAuthorization(GovernanceAdminPolicy)
            .WithModuleClusterWideScope(StreamsAreGlobal)
            .WithModuleAudit(AuditLevel.Full, AuditEventTypes.CdcStreamResync);

        app.MapPost("/streams/{id}/rotate-image-key", (
                string id, HttpContext context, CdcStreamAdminService service, IAuditWriter audit, CancellationToken ct)
            => RotateImageKeyAsync(id, context, service, audit, ct))
            .RequireAuthorization(GovernanceAdminPolicy)
            .WithModuleClusterWideScope(StreamsAreGlobal)
            .WithModuleAudit(AuditLevel.Full, AuditEventTypes.CdcStreamKeyRotated);

        app.MapPost("/streams/{id}/reset-watermark", (
                string id, ResetWatermarkRequest request, HttpContext context, CdcStreamAdminService service, IAuditWriter audit, CancellationToken ct)
            => ResetWatermarkAsync(id, request, context, service, audit, ct))
            .RequireAuthorization(GovernanceAdminPolicy)
            .WithModuleClusterWideScope(StreamsAreGlobal)
            .WithModuleAudit(AuditLevel.Full, AuditEventTypes.CdcStreamWatermarkReset);
    }

    /// <summary>The governed CDC streams belong to no tenant, so a ClusterAdmin administers them without selecting one.</summary>
    internal const string StreamsAreGlobal = "The governed CDC streams are global and belong to no tenant.";

    /// <summary>Name of the host policy that admits global governance administrators (equal to the host policy constant).</summary>
    internal const string GovernanceAdminPolicy = "GovernanceAdmin";

    private static bool IsAuthorizedAdmin(HttpContext context)
    {
        return ClusterAdminPolicy.IsCanonicalClusterAdmin(context.User);
    }

    internal static async Task<IResult> ListAsync(HttpContext context, CdcStreamAdminService service, CancellationToken ct)
    {
        if (!IsAuthorizedAdmin(context))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var listing = await service.ListAsync(ct).ConfigureAwait(false);
        return Results.Ok(new { streams = listing.Streams, keyCountsByKek = listing.WrappedKeysByKek });
    }

    internal static async Task<IResult> ResyncAsync(
        string id, bool discardUnreadable, string? confirmStreamId, HttpContext context, CdcStreamAdminService service, IAuditWriter audit, CancellationToken ct)
    {
        if (!IsAuthorizedAdmin(context))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        if (!CdcStreamId.TryParse(id, out var streamId))
        {
            return Results.NotFound();
        }

        // the destructive variant needs an explicit confirmation naming the stream.
        if (discardUnreadable && !string.Equals(confirmStreamId, streamId.Value, StringComparison.Ordinal))
        {
            return EventsProblems.BadRequest(ModuleErrorCodes.BadRequest, "discardUnreadable requires confirmStreamId equal to the stream id.", context);
        }

        var outcome = await service.ResyncAsync(streamId, discardUnreadable, ct).ConfigureAwait(false);
        if (outcome.Status == CdcResyncStatus.NotFound)
        {
            return Results.NotFound();
        }

        // The resync (and a discard) is already committed: the audit write never takes the request token.
        if (outcome.Status is CdcResyncStatus.Done or CdcResyncStatus.KeyUnavailable || outcome.DiscardedEvents > 0)
        {
            var keyRefused = outcome.Status == CdcResyncStatus.KeyUnavailable;
            await RecordAsync(context, audit, AuditEventTypes.CdcStreamResync, keyRefused
                ? (object)new
                {
                    streamId = streamId.Value,
                    discardUnreadable,
                    discardedEvents = 0,
                    restarted = false,
                    refused = CdcActivationCodes.KeyUnavailable
                }
                : new
                {
                    streamId = streamId.Value,
                    discardUnreadable,
                    discardedEvents = outcome.DiscardedEvents,
                    restarted = outcome.Status == CdcResyncStatus.Done
                }).ConfigureAwait(false);
        }

        return outcome.Status switch
        {
            CdcResyncStatus.Done => Results.Ok(new { streamId = streamId.Value, discardedEvents = outcome.DiscardedEvents }),
            CdcResyncStatus.KeyUnavailable => EventsProblems.Problem(StatusCodes.Status503ServiceUnavailable, CdcActivationCodes.KeyUnavailable, "The stream encryption key is unavailable.", context),
            CdcResyncStatus.Unavailable => EventsProblems.RequestContext(context).Problem(StatusCodes.Status503ServiceUnavailable, ModuleErrorCodes.ServiceUnavailable, "The stream could not be restarted now; retry later.", context,
                new Dictionary<string, object?> { ["discardedEvents"] = outcome.DiscardedEvents }),
            _ => throw new InvalidOperationException("Unhandled CDC resync status.")
        };
    }

    internal static async Task<IResult> RotateImageKeyAsync(
        string id, HttpContext context, CdcStreamAdminService service, IAuditWriter audit, CancellationToken ct)
    {
        if (!IsAuthorizedAdmin(context))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        if (!CdcStreamId.TryParse(id, out var streamId) || !await service.RotateImageKeyAsync(streamId, ct).ConfigureAwait(false))
        {
            return Results.NotFound();
        }

        await RecordAsync(context, audit, AuditEventTypes.CdcStreamKeyRotated, new { streamId = streamId.Value, purpose = "image" }).ConfigureAwait(false);
        return Results.Ok(new { streamId = streamId.Value });
    }

    internal static async Task<IResult> ResetWatermarkAsync(
        string id, ResetWatermarkRequest request, HttpContext context, CdcStreamAdminService service, IAuditWriter audit, CancellationToken ct)
    {
        if (!IsAuthorizedAdmin(context))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        if (!CdcStreamId.TryParse(id, out var streamId))
        {
            return Results.NotFound();
        }

        if (request is null || string.IsNullOrWhiteSpace(request.Justification) || request.Dimensions is null)
        {
            return EventsProblems.BadRequest(ModuleErrorCodes.BadRequest, "Justification and Dimensions are required.", context);
        }

        if (!await service.ResetWatermarkAsync(streamId, request.Dimensions, request.Justification, ct).ConfigureAwait(false))
        {
            return Results.NotFound();
        }

        await RecordAsync(context, audit, AuditEventTypes.CdcStreamWatermarkReset, new
        {
            streamId = streamId.Value,
            justification = request.Justification,
            dimensions = request.Dimensions
        }).ConfigureAwait(false);

        return Results.Ok(new { streamId = streamId.Value, status = "reset" });
    }

    private static async Task RecordAsync(HttpContext context, IAuditWriter audit, string eventType, object details)
    {
        TenantId tenant;
        try
        {
            tenant = EventsProblems.RequestContext(context).GetRequestTenant(context);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or Autheris.Domain.Exceptions.GatewaySecurityException)
        {
            tenant = TenantId.Platform; // audit-only record of a caller without a tenant (DT-A-6)
        }

        await audit.RecordAsync(new AuditLogEntry
        {
            TenantId = tenant,
            EventType = eventType,
            ActorSid = context.User.GetUserSid() ?? new Sid("S-1-5-21-UNKNOWN"),
            TargetTable = string.Empty,
            Decision = "ALLOW",
            TraceId = context.TraceIdentifier,
            DetailsJson = JsonSerializer.Serialize(details)
        }, CancellationToken.None).ConfigureAwait(false);
        context.Features.Get<AuditContext>()?.MarkHandled();
    }
}

public sealed record ResetWatermarkRequest(IReadOnlyDictionary<string, string> Dimensions, string Justification);

