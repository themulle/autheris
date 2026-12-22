namespace Autheris.Domain.Common;

/// <summary>
/// Route prefixes of the versioned HTTP API. Every prefix matcher, link builder and <c>Location</c> header uses these
/// constants so a prefix exists in exactly one place. Endpoint mappings keep full literal paths so they stay searchable.
/// </summary>
public static class ApiRoutes
{
    /// <summary>Root of the versioned REST API.</summary>
    public const string V1 = "/api/v1";

    /// <summary>Governance administration and workflow routes.</summary>
    public const string Governance = V1 + "/governance";

    /// <summary>System metrics, health and resource-group routes of the governance area.</summary>
    public const string GovernanceSystem = Governance + "/system";

    /// <summary>Cluster administration routes (token revocation, trusted documents).</summary>
    public const string Admin = V1 + "/admin";

    /// <summary>Login, logout and other credential exchange routes.</summary>
    public const string Auth = V1 + "/auth";

    /// <summary>Inbound provider webhooks (signature verified, anonymous).</summary>
    public const string Webhooks = V1 + "/webhooks";

    /// <summary>Development-only helper routes (mapped only while development features are on).</summary>
    public const string Dev = V1 + "/dev";

    /// <summary>Routes that describe the calling principal.</summary>
    public const string Me = V1 + "/me";

    /// <summary>The effective session of the caller.</summary>
    public const string MeSession = Me + "/session";

    /// <summary>The login exchange route (exact path, no sub-paths).</summary>
    public const string AuthLogin = Auth + "/login";

    /// <summary>dbt integration module routes.</summary>
    public const string DbtIntegration = V1 + "/integrations/dbt";

    /// <summary>Data products module routes (ODCS data contracts and ODPS data products).</summary>
    public const string DataProducts = V1 + "/integrations/data-products";

    /// <summary>OpenLineage module routes.</summary>
    public const string Lineage = V1 + "/lineage";

    /// <summary>Change data capture module routes.</summary>
    public const string Cdc = V1 + "/cdc";

    /// <summary>Consent requests, grants, self-grants, events and bundled consent requests.</summary>
    public const string Consents = V1 + "/consents";

    /// <summary>Declarative consent manifest apply and proposal routes.</summary>
    public const string ConsentManifests = Governance + "/consent-manifests";

    /// <summary>Bulk consent route (data stewards; not part of the consent-only token scope).</summary>
    public const string ConsentsBulk = Consents + "/bulk";

    /// <summary>Bundled consent request route (not part of the consent-only token scope).</summary>
    public const string ConsentsBundle = Consents + "/bundle";

    /// <summary>The usage report of the caller.</summary>
    public const string MeUsage = Me + "/usage";

    /// <summary>Two-factor self-service routes of the caller.</summary>
    public const string Me2fa = Me + "/2fa";

    /// <summary>The rate-limit and quota overview of the caller.</summary>
    public const string MeLimits = Me + "/limits";

    /// <summary>The approval inbox of the caller.</summary>
    public const string MeInbox = Me + "/inbox";

    /// <summary>The access overview of the caller (MCP <c>invoke_api</c> pseudo route).</summary>
    public const string MeAccess = Me + "/access";
}
