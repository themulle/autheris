namespace Autheris.Application.Security;

using Autheris.Application.Policy.Pdp;

/// <summary>
/// The one place that decides whether step-up looks at the restricted scope of the caller, per transport.
/// Today a caller over HTTP is only subject to step-up when its token holds a restricted scope, while a caller over MCP is
/// subject to it on every step-up table. Enforcement (the enforcer and the MCP guardrail) and the decision trace both read these
/// values, so a change of the rule here changes enforcement and the explanation together.
/// </summary>
public static class HitLStepUpApplicability
{
    /// <summary>HTTP read paths: step-up applies only to callers that hold a restricted scope.</summary>
    public const bool HttpRequiresRestrictedScope = true;

    /// <summary>MCP: step-up applies to every caller on a step-up table.</summary>
    public const bool McpRequiresRestrictedScope = false;

    /// <summary>Whether the restricted-scope gate applies to callers of <paramref name="transport"/>.</summary>
    public static bool RequiresRestrictedScope(AccessTransport transport) =>
        transport == AccessTransport.Mcp ? McpRequiresRestrictedScope : HttpRequiresRestrictedScope;
}
