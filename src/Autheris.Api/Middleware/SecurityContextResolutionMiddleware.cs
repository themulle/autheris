namespace Autheris.Api.Middleware;

using Autheris.Api.Errors;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins.Auth;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Plugins.Auth;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Architecture Phase 1: Ingress middleware establishing an immutable SecurityPrincipalContext.
/// Subsumes identity resolution and the control-plane role enrichment.
/// </summary>
public sealed class SecurityContextResolutionMiddleware(RequestDelegate next)
{
    public const string GroupsUnresolvedCode = "identity.groups_unresolved";

    private static Task WriteJsonAsync(HttpContext context, int status, string message, string code) =>
        status == StatusCodes.Status429TooManyRequests
            ? ApiProblems.WriteTooManyRequests(context, code, message, 60, context.RequestAborted)
            : ApiProblems.WriteAsync(context, status, code, message, context.RequestAborted);

    public async Task InvokeAsync(HttpContext context)
    {
        SecurityPrincipalContext securityContext;
        try
        {
            securityContext = SecurityContextFactory.CreateFromHttpContext(context);
        }
        catch (SecurityException)
        {
            await ApiProblems.WriteAsync(context, StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied,
                "Access denied.", context.RequestAborted).ConfigureAwait(false);
            return;
        }
        catch (UnauthorizedAccessException)
        {
            // RV-02: authenticated principal without canonical SID – never fall back to a display name.
            await ApiProblems.WriteAsync(context, StatusCodes.Status401Unauthorized, ApiErrorCodes.UnauthorizedNoSid,
                "Authenticated user lacks a valid SID claim.", context.RequestAborted).ConfigureAwait(false);
            return;
        }

        // A caller whose groups are unknown reaches no data transport (identity self-info endpoints carry no transport).
        if (securityContext.IsAuthenticated &&
            securityContext.GroupResolutionStatus != GroupResolutionStatus.Complete &&
            context.GetEndpoint()?.Metadata.GetMetadata<Autheris.Api.Endpoints.IngressTransportMetadata>() is not null)
        {
            await WriteJsonAsync(context, StatusCodes.Status403Forbidden, GroupsUnresolvedCode + ": the groups of the caller could not be resolved.", GroupsUnresolvedCode).ConfigureAwait(false);
            return;
        }

        // Extension Point 1A: Role & Group SID Enrichment
        var authPluginHost = context.RequestServices?.GetService<IAuthPluginHost>();
        var authOptions = context.RequestServices?.GetService<IOptions<GatewayOptions>>()?.Value.Plugins.Auth;

        if (securityContext.IsAuthenticated &&
            authOptions?.Enabled == true &&
            authOptions.AllowRoleEnrichment &&
            authPluginHost != null &&
            authPluginHost.HasRoleProviders)
        {
            var pluginContext = new PluginSecurityContext
            {
                UserSid = securityContext.UserSid,
                GroupSids = securityContext.GroupSids,
                ExistingRoles = securityContext.Roles,
                Claims = securityContext.Claims?.ToList() ?? (IReadOnlyList<Claim>)context.User.Claims.ToList(),
                ClientIp = securityContext.ClientIp,
                AuthenticationScheme = securityContext.AuthenticationScheme
            };

            var enrichment = await authPluginHost.EnrichRolesAsync(pluginContext, context.RequestAborted).ConfigureAwait(false);
            if (!enrichment.IsSuccess)
            {
                await ApiProblems.WriteAsync(context, StatusCodes.Status403Forbidden,
                    string.Equals(enrichment.ErrorCode, ApiErrorCodes.AuthPluginTimeout, StringComparison.Ordinal) ? ApiErrorCodes.AuthPluginTimeout : ApiErrorCodes.AuthPluginFailed,
                    "Authentication plugin execution failed.", context.RequestAborted).ConfigureAwait(false);
                return;
            }

            // Enrichment is control-plane input only. Its roles and SIDs never join the data-plane GroupSids or Roles.
            securityContext = securityContext with { ControlPlaneEnrichment = BuildControlPlaneEnrichment(enrichment.Result, authOptions) };
        }

        context.Items[SecurityPrincipalContext.ItemKey] = securityContext;

        // Issue #447: a transport denial is audited while the request runs, before the access audit finalizer attributes the
        // request; the caller is therefore recorded on the audit context as soon as they are resolved.
        if (context.RequestServices?.GetService<Autheris.Domain.Audit.AuditContext>() is { } requestAuditContext)
        {
            AccessAuditMiddleware.ResolveSecurityContext(context, requestAuditContext);
        }

        await next(context).ConfigureAwait(false);
    }

    private static ControlPlaneEnrichment BuildControlPlaneEnrichment(PluginRoleEnrichmentResult result, Autheris.Domain.Options.Plugins.AuthPluginOptions options)
    {
        var maxSids = Math.Clamp(options.MaxEnrichedGroupSidsPerCaller, 1, 1024);
        var sids = new HashSet<Sid>();
        var dropped = 0;
        foreach (var sid in result.AddedGroupSids)
        {
            if (!SidFormat.IsGroupSid(sid.Value) || sids.Count >= maxSids)
            {
                dropped++;
                continue;
            }

            sids.Add(sid);
        }

        if (dropped > 0)
        {
            Autheris.Application.Identity.IdentityGroupMetrics.RecordRejected(Autheris.Application.Identity.IdentityGroupMetrics.SourcePlugin, dropped);
        }

        return new ControlPlaneEnrichment(new HashSet<string>(result.AddedRoles, StringComparer.OrdinalIgnoreCase), sids);
    }
}
