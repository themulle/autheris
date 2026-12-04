namespace Autheris.GraphQL.Subscriptions;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Catalog;
using HotChocolate;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

/// <summary>
/// Subscribe-time Human-in-the-Loop step-up gate for realtime table streams. It runs strictly after the table
/// authorization of the CDC governor, so callers without access keep the generic denial and never see step-up state.
/// </summary>
internal static class SubscriptionStepUpGuard
{
    public const string Surface = "graphql:subscription";

    /// <summary>HttpContext item carrying the ticket id supplied in the WebSocket connection_init payload.</summary>
    public const string ConnectionTicketItemKey = "autheris.hitl.ticket";

    public const string ConnectionTicketPayloadKey = "hitlTicket";

    public static async Task EnforceAsync(
        IServiceProvider services,
        ClaimsPrincipal principal,
        TableIdentifier? table,
        string topic,
        CancellationToken ct)
    {
        if (table is null)
        {
            // All-tables stream: per-event approval is impossible, so a restricted-scope token is refused fail-closed.
            if (HoldsRestrictedScope(services, principal))
            {
                throw new GraphQLException(
                    ErrorBuilder.New()
                        .SetMessage("Forbidden: subscription to this topic is not permitted.")
                        .SetCode("FORBIDDEN")
                        .Build());
            }

            return;
        }

        var enforcer = services.GetService<IHitLStepUpEnforcer>();
        if (enforcer is null)
        {
            return;
        }

        var ticketContext = services.GetService<IHitLStepUpTicketContext>();
        var handedOverTicket = false;
        var httpContext = services.GetService<IHttpContextAccessor>()?.HttpContext;
        if (ticketContext is not null &&
            httpContext?.Items.TryGetValue(ConnectionTicketItemKey, out var connectionTicket) == true &&
            connectionTicket is string connectionTicketId)
        {
            // One-shot: the connection_init ticket serves a single subscribe and is never reused by later ones.
            httpContext.Items.Remove(ConnectionTicketItemKey);
            ticketContext.SetSuppliedTicketId(connectionTicketId);
            handedOverTicket = true;
        }

        var tenant = principal.GetTenantId().Value;
        var sid = principal.GetUserSid()?.Value;
        var request = new HitLStepUpRequest(
            Surface,
            principal,
            tenant,
            sid,
            [new HitLStepUpTableTarget(table.Value)],
            SuppliedTicketId: ticketContext?.SuppliedTicketId,
            CanonicalPayload: JsonSerializer.Serialize(new { table = topic, tenantId = tenant }),
            RequireRestrictedScope: true,
            ThrowOnDeny: true);

        try
        {
            await enforcer.EnforceAsync(request, ct).ConfigureAwait(false);
        }
        catch (HitLStepUpRequiredException ex)
        {
            throw AggregateErrors.StepUpRequired(ex.TicketId);
        }
        catch (GatewayForbiddenException)
        {
            throw new GraphQLException(ErrorBuilder.New().SetMessage("Access denied.").SetCode("ACCESS_DENIED").Build());
        }
        finally
        {
            if (handedOverTicket)
            {
                ticketContext!.SetSuppliedTicketId(null);
            }
        }
    }

    private static bool HoldsRestrictedScope(IServiceProvider services, ClaimsPrincipal principal)
    {
        var options = services.GetService<IOptions<GatewayOptions>>()?.Value;
        if (options?.HitLStepUp is not { Enabled: true })
        {
            return false;
        }

        var policy = services.GetService<IRestrictedScopePolicy>() ?? RestrictedScopePolicy.Default;
        return policy.HeldBy(TokenAccessScope.GetScopeSet(principal.Claims)).Count > 0;
    }

    /// <summary>Reads the optional ticket id from a connection_init payload (normalized, absent when malformed).</summary>
    public static string? ReadTicket(IReadOnlyDictionary<string, object?>? payload) =>
        payload is not null && payload.TryGetValue(ConnectionTicketPayloadKey, out var value) && value is string s
            ? HitLStepUpTicketContext.NormalizeTicketId(s)
            : null;

    public static string? ReadTicket(JsonElement payload) =>
        payload.ValueKind == JsonValueKind.Object &&
        payload.TryGetProperty(ConnectionTicketPayloadKey, out var prop) &&
        prop.ValueKind == JsonValueKind.String
            ? HitLStepUpTicketContext.NormalizeTicketId(prop.GetString())
            : null;
}
