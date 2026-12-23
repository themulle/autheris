namespace Autheris.Domain.Security;

using System;
using System.Security.Claims;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>
/// Decides whether a principal is an agent caller: an agent identity token that is a restricted caller (<see cref="TokenAccessScope.IsRestrictedAgentIdentity"/>, a blueprint with <c>Restricted=false</c> is exempt), or a scope claim (<c>scp</c>, the Microsoft scope URI or <c>scope</c>) names a
/// configured MCP agent scope or a scope mapped to the <see cref="ResourceGroupTier.AutonomousAgents"/> tier. Shared by the HTTP agent
/// output guard and the WebSocket <c>connection_init</c> authentication, so both decide on the same rule.
/// </summary>
public static class AgentCallerClassifier
{
    public static bool IsAgentCaller(ClaimsPrincipal? principal, GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (principal is null)
        {
            return false;
        }

        // An admitted agent identity is an agent whatever scopes it carries: its scope claims are replaced by the restricted-scope marker.
        if (TokenAccessScope.IsRestrictedAgentIdentity(principal.Claims))
        {
            return true;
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
}
