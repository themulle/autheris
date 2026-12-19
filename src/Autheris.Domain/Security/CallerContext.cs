namespace Autheris.Domain.Security;

/// <summary>
/// Value object capturing caller application provenance for audit logs and usage attribution.
/// Supplied via optional request headers (X-Caller-Application, X-Caller-Version, X-Caller-Query-Name).
/// </summary>
public sealed record CallerContext(string? Application = null, string? Version = null, string? QueryName = null, string? ClientId = null)
{
    /// <summary>True when any label came from a request header: the client says so itself and nothing authorizes on it. <see cref="ClientId"/> is token-derived only.</summary>
    public bool IsClientAsserted { get; init; }

    /// <summary>
    /// Issue #1990: <c>agent</c> when the token is an Entra Agent ID agent identity (token-derived only); then <see cref="ClientId"/> is the agent
    /// identity's application id and <see cref="AgentBlueprintAppId"/> its parent blueprint. Null for every other caller.
    /// </summary>
    public string? SubjectKind { get; init; }

    /// <summary>Issue #1990: the application id of the agent identity's parent blueprint (<c>xms_par_app_azp</c>), token-derived only.</summary>
    public string? AgentBlueprintAppId { get; init; }

    /// <summary>The <see cref="SubjectKind"/> value of an agent identity.</summary>
    public const string AgentSubjectKind = "agent";

    public bool IsEmpty => string.IsNullOrWhiteSpace(Application) &&
                           string.IsNullOrWhiteSpace(Version) &&
                           string.IsNullOrWhiteSpace(QueryName) &&
                           string.IsNullOrWhiteSpace(ClientId);
}
