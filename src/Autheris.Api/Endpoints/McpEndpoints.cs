namespace Autheris.Api.Endpoints;

using Autheris.Api.Errors;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Identity.Attributes;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Api.Middleware;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Autheris.Api.Mcp;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

public static class McpEndpoints
{
    // SEC M-09: Hard body limit for JSON-RPC messages (independent of Content-Length / chunked encoding).
    internal const long MaxMcpMessageBytes = 1024 * 1024;

    /// <summary>
    /// SEC H-16: Identity of the current MCP caller, derived per request from the authenticated principal.
    /// </summary>
    internal sealed record McpCaller(
        string PrincipalId,
        string? UserSid,
        IReadOnlyList<string> Roles,
        IReadOnlyList<string> GroupSids,
        string? ClientIp = null,
        bool IsReadOnly = false,
        IReadOnlyDictionary<string, string>? AdditionalClaims = null,
        DateTimeOffset? GroupsExpireAt = null,
        bool GroupsDegraded = false,
        Autheris.Domain.Identity.IdentityFacts? IdentityFacts = null)
    {
        /// <summary>Issue #1990: the restricted scopes the gateway marked on an admitted agent identity (init-only, #1858).</summary>
        public IReadOnlyList<string>? AgentRestrictedScopes { get; init; }

        /// <summary>Issue #1990: the explicit opt-out of the agent identity's blueprint (init-only, #1858).</summary>
        public bool AgentUnrestricted { get; init; }
    }

    /// <summary>
    /// Autheris is a protected resource gateway, not an authorization server or OIDC provider: the two discovery
    /// documents answer an anonymous 404 (so the fallback policy does not turn them into a 401), nothing else under
    /// <c>/.well-known</c> is matched by this route.
    /// </summary>
    internal static IEndpointRouteBuilder MapWellKnownDiscoveryStubs(this IEndpointRouteBuilder app)
    {
        app.MapGet("/.well-known/{doc:regex(^(oauth-authorization-server|openid-configuration)$)}", () => Results.NotFound())
            .AllowAnonymous()
            .WithAuditExemption("Public 404 AS and OIDC discovery stub");
        return app;
    }

    public static IEndpointRouteBuilder MapMcpEndpoints(
        this IEndpointRouteBuilder app,
        GatewayOptions gatewayOptions,
        IHostEnvironment? env = null)
    {
        if (!gatewayOptions.Mcp.Enabled)
        {
            return app;
        }

        var mcpBasePath = Autheris.Api.Security.McpPathResolver.Resolve(gatewayOptions);

        // Streamable HTTP on the official MCP SDK (GatewayMcpServer); stateless, so there are no session endpoints.
        var endpoint = app.MapMcp(mcpBasePath)
            .WithIngressTransport(Autheris.Domain.Options.DataSources.DataSourceTransportFlags.Mcp) // Issue #447
            .WithReadOnlyTokenAccess(HttpMethods.Post)
            .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery)
            // Applied by the routing middleware, before any middleware reads the body (the step-up binding digests it).
            .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(MaxMcpMessageBytes));

        // SEC M-09: hard body limit for JSON-RPC messages and MCP >= 2025-06-18 batch rejection.
        endpoint.Add(builder =>
        {
            var inner = builder.RequestDelegate!;
            builder.RequestDelegate = context => ExecuteBatchGuardAsync(context, inner);
        });

        var hostEnv = env ?? app.ServiceProvider?.GetService<IHostEnvironment>();
        bool isDev = hostEnv?.IsDevelopment() ?? false;

        // Developer CORS policy is scoped strictly to the /mcp endpoint
        if (isDev && gatewayOptions.Mcp.EnableDeveloperCors)
        {
            endpoint.RequireCors("McpDeveloperCors");
        }

        // SEC H-02: Only the explicit (production-blocked) MCP auth bypass allows anonymous MCP.
        if (gatewayOptions.IsMcpAuthBypassed)
        {
            endpoint.AllowAnonymous();
        }
        else
        {
            // The MCP scheme adds the OAuth protected resource metadata link to 401 responses (RFC 9728), so clients
            // find the authorization server; the gateway schemes authenticate the request.
            endpoint.RequireAuthorization(new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
            {
                AuthenticationSchemes = GatewayMcpOAuth.IsEnabled(gatewayOptions)
                    // Order matters: the MCP challenge only sets its header; the gateway challenge then writes the body.
                    ? $"{ModelContextProtocol.AspNetCore.Authentication.McpAuthenticationDefaults.AuthenticationScheme},{Autheris.Api.Security.GatewayAuthSchemes.DefaultScheme}"
                    : Autheris.Api.Security.GatewayAuthSchemes.DefaultScheme
            });
        }

        if (GatewayMcpOAuth.CanDiscover(gatewayOptions))
        {
            // RFC 9728: Root Protected Resource Metadata Fallback -> redirects to /mcp
            // Always anonymously accessible whenever MCP-OAuth is configured (even outside Development).
            app.MapGet("/.well-known/oauth-protected-resource", (HttpContext context) =>
            {
                context.Response.Headers.CacheControl = "public, max-age=3600";
                var target = $"{context.Request.PathBase}/.well-known/oauth-protected-resource{mcpBasePath}";
                return Results.Redirect(target, permanent: false);
            })
            .AllowAnonymous()
            .WithPublicDocument()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        }

        // Variant A (RFC 8414) & OIDC Discovery: Autheris is a Protected Resource Gateway, not an AS or OIDC Provider.
        // Explicitly return 404 to anonymous clients so FallbackPolicy does not return 401 Unauthorized.
        app.MapWellKnownDiscoveryStubs();

        return app;
    }

    /// <summary>
    /// SEC H-16: Resolves subject (<c>GetUserSid()</c>) and authorization attributes
    /// of the current request.
    /// </summary>
    private static bool IsAppOnlyIdentity(ClaimsPrincipal principal, string userSid) =>
        Autheris.Application.Catalog.External.AppOnlyPrincipal.Is(principal) ||
        principal.HasClaim(c =>
            string.Equals(c.Type, "autheris:subject_kind", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(c.Issuer, IdentityClaimIssuers.Pipeline, StringComparison.Ordinal) &&
            string.Equals(c.Value, "sp", StringComparison.OrdinalIgnoreCase)) ||
        string.Equals(principal.FindFirst("idtyp")?.Value, "app", StringComparison.OrdinalIgnoreCase) ||
        new[] { "client_id", "appid", "azp" }.Any(t =>
            string.Equals(principal.FindFirst(t)?.Value, userSid, StringComparison.OrdinalIgnoreCase));

    // Without a security context the raw role claims are used. The session principal is rebuilt with the "MCP" authentication type, which
    // loses the ForwardAuth marker that GatewayAdminPolicy needs, so a GatewayAdmin claim of a non-canonical identity (forward-auth proxy
    // headers) is dropped here, exactly as SecurityContextFactory builds the roles.
    private static List<string> RolesWithoutUntrustedGatewayAdmin(ClaimsPrincipal principal)
    {
        var isGatewayAdmin = GatewayAdminPolicy.IsGatewayAdmin(principal);
        return principal.GetUserRoles()
            .Where(r => isGatewayAdmin || !GatewayAdminPolicy.IsGatewayAdminRole(r))
            .ToList();
    }

    private static string MergeScopeValues(IEnumerable<string> values) =>
        string.Join(' ', values
            .SelectMany(v => v.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Distinct(StringComparer.Ordinal));

    internal static McpCaller ResolveCaller(HttpContext context, bool allowOpenMcp, CallerAttributeOptions? attributeOptions = null)
    {
        var principal = context.User;
        var isAuthenticated = principal.Identity?.IsAuthenticated == true;
        var securityContext = EndpointSecurity.GetSecurityContext(context);

        var principalId = (isAuthenticated
                ? principal.FindFirst("client_id")?.Value
                  ?? principal.FindFirst("appid")?.Value
                  ?? principal.FindFirst("azp")?.Value
                  ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value
                  ?? principal.FindFirst("sub")?.Value
                  ?? principal.FindFirst("oid")?.Value
                  ?? principal.FindFirst(ClaimTypes.PrimarySid)?.Value
                  ?? principal.Identity?.Name
                : null)
            ?? (allowOpenMcp ? "anonymous-ai-agent" : "unknown-agent");
        var userSid = isAuthenticated ? (securityContext != null ? securityContext.UserSid.Value : principal.GetUserSid()?.Value) : null;
        // SR-M-08: a token without a user identity (app-only; the "user" SID resolved to the client id) carries no user SID, so the
        // session principal stays an application identity and no user-level consent applies.
        if (userSid != null && isAuthenticated && IsAppOnlyIdentity(principal, userSid))
        {
            userSid = null;
        }

        var roles = isAuthenticated
            ? (securityContext != null ? securityContext.Roles.ToList() : RolesWithoutUntrustedGatewayAdmin(principal))
            : new List<string>();
        // SR-M-08: group SIDs are user-level grants; an app-only identity (no user SID) carries none on any MCP path.
        var groupSids = isAuthenticated && !string.IsNullOrWhiteSpace(userSid)
            ? (securityContext != null ? securityContext.GroupSids.Select(s => s.Value).ToList() : principal.GetGroupSids().Select(s => s.Value).ToList())
            : new List<string>();
        var clientIp = securityContext?.ClientIp?.ToString()
                        ?? (context.RequestServices?.GetService<Autheris.Application.Common.Interfaces.IClientIpResolver>()?.ResolveClientIp()
                            ?? context.Connection.RemoteIpAddress)?.ToString();

        var isReadOnly = principal.IsReadOnly();
        var additionalClaims = isAuthenticated
            ? principal.Claims
                .Where(c => c.Type != ClaimTypes.NameIdentifier &&
                            c.Type != "sub" &&
                            c.Type != "tenant_id" &&
                            c.Type != ClaimTypes.PrimarySid &&
                            c.Type != ClaimTypes.Role &&
                            c.Type != ClaimTypes.GroupSid &&
                            c.Type != Autheris.Domain.Security.TokenAccessScope.ClaimType &&
                            c.Type != CallerAttributeSchemeGate.MarkerClaimType &&
                            // SR-M-08: raw role/group claims ("roles", "groups", "wids", ...) stay out; the session carries the vetted ones.
                            Autheris.Application.Mcp.Services.McpProtocolHandler.IsAllowedAdditionalClaimType(c.Type))
                .GroupBy(c => c.Type, StringComparer.Ordinal)
                // Token claim order is IdP-controlled, so first-wins could widen an attribute policy. A scalar attribute
                // with several different values is treated as Ambiguous (same as REST/GraphQL): unavailable, never an arbitrary pick.
                // Scope claims are the exception: a multi-valued scope claim (for example an array "scp") keeps every scope, merged into one
                // space-separated value, so the session principal never carries fewer scopes than the token.
                .Select(g => (g.Key, Values: g.Select(c => c.Value).ToList()))
                .Where(g => Autheris.Domain.Security.TokenAccessScope.IsScopeClaimType(g.Key) || g.Values.Distinct(StringComparer.Ordinal).Count() == 1)
                .ToDictionary(
                    g => g.Key,
                    g => Autheris.Domain.Security.TokenAccessScope.IsScopeClaimType(g.Key) ? MergeScopeValues(g.Values) : g.Values[0],
                    StringComparer.Ordinal)
            : null;
        if (additionalClaims is not null && CallerAttributeSchemeGate.HasAllowedOriginalScheme(principal, attributeOptions ?? new CallerAttributeOptions()))
        {
            // BC-129-01: only the gateway sets this marker, and only for an original identity of an allowed scheme.
            additionalClaims[CallerAttributeSchemeGate.MarkerClaimType] = "1";
        }

        var groupsDegraded = isAuthenticated && Autheris.Domain.Identity.GroupResolutionClaims.Read(principal) != Autheris.Domain.Identity.GroupResolutionStatus.Complete;
        var identityFacts = isAuthenticated ? Autheris.Application.Security.IdentityFactsReader.ReadStamped(principal.Claims) : null;
        // Issue #1990: the gateway's agent-identity markers travel as typed fields (never as additional claims), so the session principal
        // re-issues them with the gateway issuer; a session without them is restricted by the agent-identity fallback.
        var agentRestrictedScopes = isAuthenticated ? Autheris.Domain.Security.TokenAccessScope.GetRestrictedScopeMarkers(principal.Claims) : null;
        var agentUnrestricted = isAuthenticated && Autheris.Domain.Security.TokenAccessScope.IsAgentUnrestricted(principal.Claims);
        return new McpCaller(principalId, userSid, roles, groupSids, clientIp, isReadOnly, additionalClaims,
            Autheris.Domain.Identity.GroupResolutionClaims.ReadExpiresAt(principal), groupsDegraded, identityFacts)
        {
            AgentRestrictedScopes = agentRestrictedScopes is { Count: > 0 } ? agentRestrictedScopes : null,
            AgentUnrestricted = agentUnrestricted,
        };
    }

    internal static async Task ExecuteBatchGuardAsync(HttpContext context, RequestDelegate next)
    {
        if (context.Request.ContentLength > MaxMcpMessageBytes)
        {
            await ApiProblems.WriteAsync(context, StatusCodes.Status413PayloadTooLarge, ApiErrorCodes.PayloadTooLarge, "MCP message exceeds maximum allowed size (1 MB).", context.RequestAborted).ConfigureAwait(false);
            return;
        }

        var sizeFeature = context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>();
        if (sizeFeature is { IsReadOnly: false })
        {
            sizeFeature.MaxRequestBodySize = MaxMcpMessageBytes;
        }

        // Check for JSON-RPC batch arrays (MCP >= 2025-06-18 specification removal of batching)
        if (HttpMethods.IsPost(context.Request.Method))
        {
            context.Request.EnableBuffering();
            if (await IsBatchPayloadAsync(context.Request.Body, context.RequestAborted).ConfigureAwait(false))
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                context.Response.ContentType = "application/json";
                var batchError = new
                {
                    jsonrpc = "2.0",
                    id = (object?)null,
                    error = new
                    {
                        code = -32600,
                        message = "JSON-RPC batching is not supported (MCP \u2265 2025-06-18)"
                    }
                };
                await context.Response.WriteAsJsonAsync(batchError, context.RequestAborted).ConfigureAwait(false);
                return;
            }
        }

        await next(context).ConfigureAwait(false);
    }

    internal static async Task<bool> IsBatchPayloadAsync(Stream bodyStream, CancellationToken cancellationToken = default)
    {
        if (bodyStream == null || !bodyStream.CanRead)
        {
            return false;
        }

        long initialPosition = bodyStream.CanSeek ? bodyStream.Position : 0;
        try
        {
            byte[] buffer = new byte[512];
            long totalBytesInspected = 0;
            bool isFirstChunk = true;

            while (totalBytesInspected < MaxMcpMessageBytes)
            {
                int toRead = (int)Math.Min(buffer.Length, MaxMcpMessageBytes - totalBytesInspected);
                int bytesRead = await bodyStream.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                if (bytesRead == 0)
                {
                    break;
                }

                int startIndex = 0;
                if (isFirstChunk)
                {
                    isFirstChunk = false;
                    if (bytesRead >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
                    {
                        startIndex = 3;
                    }
                    else if (bytesRead < 3 && buffer[0] == 0xEF)
                    {
                        int bomRead = bytesRead;
                        while (bomRead < 3)
                        {
                            int more = await bodyStream.ReadAsync(buffer.AsMemory(bomRead, 3 - bomRead), cancellationToken).ConfigureAwait(false);
                            if (more == 0)
                            {
                                break;
                            }
                            bomRead += more;
                        }
                        bytesRead = bomRead;
                        if (bytesRead >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
                        {
                            startIndex = 3;
                        }
                    }
                }

                for (int i = startIndex; i < bytesRead; i++)
                {
                    char c = (char)buffer[i];
                    if (!char.IsWhiteSpace(c))
                    {
                        return c == '[';
                    }
                }

                totalBytesInspected += bytesRead;
            }

            return false;
        }
        finally
        {
            if (bodyStream.CanSeek)
            {
                bodyStream.Position = initialPosition;
            }
        }
    }
}
