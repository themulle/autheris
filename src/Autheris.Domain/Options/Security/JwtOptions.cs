using System.ComponentModel.DataAnnotations;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Domain.Options;

public sealed class AuthenticationOptions
{
    [Required] public string Domain { get; init; } = "CORP.LOCAL";
    [Required] public string ServicePrincipalName { get; init; } = "HTTP/gql-gateway.corp.local";

    /// <summary>When true, rejects non-Kerberos authentication schemes when Kerberos is enabled.</summary>
    public bool RequireKerberosOnly { get; init; } = true;

    /// <summary>Enables Windows Negotiate/Kerberos authentication.</summary>
    public bool EnableKerberos { get; init; } = false;

    public bool IsKerberosConfigured => EnableKerberos;

    /// <summary>Enables the synthetic test authentication handler (non-Production test hosts only).</summary>
    public bool EnableTestAuthHandler { get; init; }

    /// <summary>
    /// Deployment mode. Unset (<c>Unset</c>) behaves as <c>Direct</c> but is rejected
    /// at startup when <c>ForwardAuth:Enabled</c> is true: a ForwardAuth deployment must name its mode explicitly.
    /// </summary>
    public AuthenticationMode Mode { get; init; } = AuthenticationMode.Unset;

    /// <summary>The mode that applies to requests; an unset mode never selects ForwardAuth.</summary>
    public AuthenticationMode EffectiveMode => Mode == AuthenticationMode.Unset ? AuthenticationMode.Direct : Mode;

    /// <summary>
    /// Lifetime of a cached group resolution in minutes (1..60). Group changes at the directory become effective for a
    /// cached user after at most this time; the invalidation event of a SCIM write only accelerates it. Token-borne groups
    /// change at token refresh.
    /// </summary>
    public int GroupCacheTtlMinutes { get; init; } = 5;

    /// <summary>
    /// Upper bound of the group SIDs of one caller (1..4096). A larger set makes the resolution degraded with an empty
    /// set (never truncated: a dropped group could carry a deny).
    /// </summary>
    public int MaxGroupSidsPerCaller { get; init; } = 1024;

    /// <summary>HTTP Basic authentication settings (<c>Gateway:Authentication:BasicAuth</c>).</summary>
    public BasicAuthOptions BasicAuth { get; init; } = new();

    /// <summary>Microsoft Entra ID OIDC/JWT authentication settings (<c>Gateway:Authentication:EntraId</c>).</summary>
    public EntraIdAuthOptions EntraId { get; init; } = new();

    /// <summary>Active Directory Federation Services (AD FS) OIDC/JWT settings (<c>Gateway:Authentication:Adfs</c>).</summary>
    public AdfsAuthOptions Adfs { get; init; } = new();

    /// <summary>Upstream reverse-proxy ForwardAuth header authentication settings (<c>Gateway:Authentication:ForwardAuth</c>).</summary>
    public ForwardAuthOptions ForwardAuth { get; init; } = new();
}

/// <summary>How callers reach Autheris: with their own credential, through a trusted upstream proxy, or both (never mixed per request).</summary>
public enum AuthenticationMode
{
    Unset = 0,
    Direct = 1,
    Upstream = 2,
    Both = 3
}

/// <summary>Where the groups of a ForwardAuth caller come from.</summary>
public enum ForwardAuthGroupSource
{
    /// <summary>The group header is ignored; the realm provider chain resolves the groups by user key.</summary>
    Resolver = 0,

    /// <summary>The group header carries canonical SIDs; honoured only from a trusted peer with a valid secret and <c>TrustUpstreamSids</c>.</summary>
    Header = 1
}

public sealed class ForwardAuthOptions
{
    /// <summary>Gateway:Authentication:ForwardAuth:GroupSource. Default <see cref="ForwardAuthGroupSource.Resolver"/>.</summary>
    public ForwardAuthGroupSource GroupSource { get; init; } = ForwardAuthGroupSource.Resolver;

    /// <summary>Enables upstream reverse-proxy header authentication.</summary>
    public bool Enabled { get; init; } = false;

    /// <summary>HTTP header carrying the authenticated user identifier.</summary>
    public string UserHeader { get; init; } = "X-Forwarded-User";

    /// <summary>HTTP header carrying the authenticated user email address.</summary>
    public string EmailHeader { get; init; } = "X-Forwarded-Email";

    /// <summary>HTTP header carrying the comma-delimited group memberships or SIDs.</summary>
    public string GroupsHeader { get; init; } = "X-Forwarded-Groups";

    /// <summary>HTTP header carrying the comma-delimited gateway role names.</summary>
    public string RolesHeader { get; init; } = "X-Forwarded-Roles";

    /// <summary>Key Vault secret reference for the shared HMAC/secret authenticating the upstream proxy.</summary>
    public string? SharedSecretKeyVaultRef { get; init; }

    /// <summary>Plain shared secret authenticating the upstream proxy (prefer <see cref="SharedSecretKeyVaultRef"/>).</summary>
    public string? SharedSecret { get; init; }

    /// <summary>HTTP header carrying the shared secret presented by the upstream proxy.</summary>
    public string SharedSecretHeader { get; init; } = "X-Forwarded-Secret";

    /// <summary>When true, rejects ForwardAuth requests whose peer IP is not in <see cref="TrustedProxies"/> or <see cref="TrustedNetworks"/>.</summary>
    public bool RequireTrustedProxy { get; init; } = true;

    /// <summary>Explicitly trusted upstream proxy IP addresses.</summary>
    public List<string> TrustedProxies { get; init; } = [];

    /// <summary>Trusted upstream proxy CIDR network ranges.</summary>
    public List<string> TrustedNetworks { get; init; } = [];

    /// <summary>
    /// Allowlist of roles accepted from the (proxy-asserted) roles header. A prefixed value ("x:Role") grants nothing.
    /// Administrative roles (GatewayAdmin and its aliases, GovernanceAdmin, BreakGlassOperator) are never accepted from headers.
    /// When not configured, GatewayUser and Consumer are accepted; a configured list replaces that
    /// default entirely. Nullable on purpose: the configuration binder appends to pre-filled lists, so a non-empty
    /// default could not be narrowed. An empty JSON array aborts the start (it would silently apply the default); a list containing only a
    /// role name that no proxy asserts accepts no header role.
    /// </summary>
    public List<string>? AllowedRoles { get; init; }

    private static readonly string[] DefaultAllowedRoles = ["GatewayUser", "Consumer"];

    /// <summary>Configured <see cref="AllowedRoles"/> or the default list.</summary>
    public IReadOnlyList<string> GetEffectiveAllowedRoles() => AllowedRoles ?? (IReadOnlyList<string>)DefaultAllowedRoles;

    /// <summary>
    /// Header carrying the user SID asserted by the upstream proxy. Honoured only from a trusted ForwardAuth peer with
    /// <c>TrustUpstreamSids</c> and only when the value is a canonical SID; otherwise it is ignored.
    /// </summary>
    public string? UserSidHeader { get; init; }

    /// <summary>
    /// When false (default), raw SIDs from upstream headers are never accepted. Replaces the legacy <c>TrustUpstreamGroupSids</c> key.
    /// </summary>
    public bool? TrustUpstreamSids { get; init; }

    /// <summary>Legacy key of <c>TrustUpstreamSids</c>, bound as an alias for one release (startup warns; conflicting values fail).</summary>
    public bool? TrustUpstreamGroupSids { get; init; }

    /// <summary>The effective upstream SID trust: the new key, else the legacy alias, else false.</summary>
    public bool IsUpstreamSidTrusted => TrustUpstreamSids ?? TrustUpstreamGroupSids ?? false;

    private string[]? _identityHeaderNames;
    private HashSet<string>? _allowedRoleSet;
    private byte[]? _sharedSecretDigest;

    /// <summary>Configured, non-blank identity header names (user, email, groups, roles, user SID); computed once from options only.</summary>
    public IReadOnlyList<string> IdentityHeaderNames => _identityHeaderNames ??=
        [.. new[] { UserHeader, EmailHeader, GroupsHeader, RolesHeader, UserSidHeader }.Where(h => !string.IsNullOrWhiteSpace(h))!];

    /// <summary>The effective allowed roles as a case-insensitive set, built once.</summary>
    public IReadOnlySet<string> AllowedRoleSet => _allowedRoleSet ??= new HashSet<string>(GetEffectiveAllowedRoles(), StringComparer.OrdinalIgnoreCase);

    // SHA-256 of the plain shared secret (UTF-8), computed once; null when no plain secret is configured.
    public byte[]? SharedSecretDigest => string.IsNullOrWhiteSpace(SharedSecret)
        ? null
        : _sharedSecretDigest ??= System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(SharedSecret));

}

public sealed class BasicAuthOptions
{
    /// <summary>Enables HTTP Basic authentication.</summary>
    public bool Enabled { get; init; } = false;

    /// <summary>HTTP Basic authentication realm returned in <c>WWW-Authenticate</c> challenges.</summary>
    public string Realm { get; init; } = "Autheris";

    /// <summary>Configured static Basic authentication user accounts.</summary>
    public List<BasicAuthUserConfig> Users { get; init; } = [];

    /// <summary>RR-L2-03: Minimum PBKDF2-SHA256 iterations enforced at startup outside Development (OWASP 2023: 600 000; floor 210 000).</summary>
    public int MinimumPbkdf2Iterations { get; init; } = 210_000;

    /// <summary>RR-L2-03: Failed attempts per (user, client IP) within <see cref="FailureWindowSeconds"/> before the pair is locked out.</summary>
    public int MaxFailedAttempts { get; init; } = 10;

    /// <summary>Review E-13: Failed attempts from one client address (IPv6: /64) over all user names within <see cref="FailureWindowSeconds"/> before that address is locked out.</summary>
    public int MaxFailedAttemptsPerIp { get; init; } = 50;

    /// <summary>RR-L2-03: Sliding failure window and lockout duration in seconds.</summary>
    public int FailureWindowSeconds { get; init; } = 300;

    /// <summary>RR-L2-03: Lifetime of a verified-credential cache entry in seconds (0 disables the cache).</summary>
    public int SuccessCacheSeconds { get; init; } = 30;

    /// <summary>
    /// secret reference (resolved through<c>IKeyVaultSecretProvider</c>) of the key that signs the cluster-shared verified-credential
    /// marker. When set and a distributed cache is registered, replicas share the marker (keyed HMAC bound to a credential version) so a client
    /// pays the password hash once per cluster instead of once per replica. Unset: the marker stays per process.
    /// </summary>
    public string? MarkerKeyRef { get; init; }

    /// <summary>DoS protection: Maximum concurrent password hash computations (Argon2id/PBKDF2).</summary>
    public int MaxConcurrentPasswordHashes { get; init; } = 16;

    /// <summary>
    /// F-AUTH-DX: Optional cookie session issued after a successful Basic login (developer experience).
    /// Only permitted in the environments listed in <see cref="BasicAuthSessionOptions.AllowedEnvironments"/>,
    /// never in Production.
    /// </summary>
    public BasicAuthSessionOptions Session { get; init; } = new();
}

/// <summary>
/// F-AUTH-DX: Cookie session for Basic authentication. After one successful Basic login the gateway issues an
/// encrypted, HttpOnly, SameSite=Strict cookie so browsers, cookie jars (curl/Postman/PowerShell), WebSockets and
/// EventSource keep the identity without re-sending (and re-verifying) the password.
/// </summary>
public sealed class BasicAuthSessionOptions
{
    /// <summary>Authentication scheme (and identity authentication type) of the session cookie.</summary>
    public const string SchemeName = "BasicSession";

    /// <summary>Enables encrypted cookie sessions after a successful HTTP Basic login.</summary>
    public bool Enabled { get; init; } = false;

    /// <summary>
    /// Environments in which the session cookie may be enabled. "Production" is never accepted. When not configured,
    /// only Development is allowed; a configured list replaces that default entirely. Nullable on purpose: the
    /// configuration binder appends to pre-filled lists, so a non-empty default could not be narrowed. An empty JSON
    /// array aborts the start (it would silently apply the default); to disable the session everywhere, set
    /// <see cref="Enabled"/> to false.
    /// </summary>
    public List<string>? AllowedEnvironments { get; init; }

    private static readonly string[] DefaultAllowedEnvironments = ["Development"];

    /// <summary>Configured <see cref="AllowedEnvironments"/> or the default list (Development).</summary>
    public IReadOnlyList<string> GetEffectiveAllowedEnvironments() => AllowedEnvironments ?? (IReadOnlyList<string>)DefaultAllowedEnvironments;

    /// <summary>Cookie name; must use the <c>__Host-</c> prefix (Secure, Path=/, no Domain).</summary>
    public string CookieName { get; init; } = "__Host-Autheris.Session";

    /// <summary>Sliding idle timeout of the session in minutes.</summary>
    [Range(5, 1440)] public int SlidingExpirationMinutes { get; init; } = 480;

    /// <summary>Absolute session lifetime in minutes, independent of activity.</summary>
    [Range(5, 10080)] public int AbsoluteExpirationMinutes { get; init; } = 1440;

    /// <summary>
    /// Legacy location of the ASP.NET Data Protection key ring; prefer Gateway:DataProtection:KeyDirectory. Required with multiple replicas
    /// (shared volume). When both keys are set they must name the same directory.
    /// </summary>
    public string? KeyDirectory { get; init; }
}

public sealed class BasicAuthUserConfig
{
    public string Username { get; init; } = string.Empty;
    public string Password { get; init; } = string.Empty;
    public string? Sid { get; init; }
    public List<string> Roles { get; init; } = [];
    public List<string> GroupSids { get; init; } = [];
}

public sealed class EntraIdAuthOptions
{
    /// <summary>Enables Microsoft Entra ID JWT bearer authentication.</summary>
    public bool Enabled { get; init; } = false;

    /// <summary>Entra ID cloud instance base URL.</summary>
    public string Instance { get; init; } = "https://login.microsoftonline.com/";

    /// <summary>Microsoft Entra ID directory (tenant) GUID or domain.</summary>
    public string TenantId { get; init; } = string.Empty;

    /// <summary>Application (client) ID registered in Entra ID.</summary>
    public string ClientId { get; init; } = string.Empty;

    /// <summary>Expected JWT audience (<c>aud</c>) URI or client ID.</summary>
    public string Audience { get; init; } = string.Empty;

    /// <summary>Optional explicit OIDC metadata endpoint URL overriding <see cref="Authority"/>.</summary>
    public string MetadataAddress { get; init; } = string.Empty;

    public string Authority => string.IsNullOrWhiteSpace(TenantId) ? Instance : $"{Instance.TrimEnd('/')}/{TenantId.Trim('/')}";

    /// <summary>Requires HTTPS when fetching OIDC discovery metadata and signing keys.</summary>
    public bool RequireHttpsMetadata { get; init; } = true;

    /// <summary>JWT claim name from which Entra ID application or directory roles are read.</summary>
    public string RolesClaimType { get; init; } = "roles";

    /// <summary>
    /// Client application IDs (azp / appid) of the callers allowed to present tokens.
    /// Required outside Development when Entra ID is enabled (the start fails with an empty list); in Development an empty list
    /// allows any app-only token with valid assigned application roles from the tenant.
    /// </summary>
    public List<string> AllowedClientIds { get; init; } = [];

    /// <summary>
    /// Delegated scopes (<c>scp</c>) that only permit reading, e.g. an agent scope. A user token whose scopes all appear
    /// here is read-only: writes over HTTP, GraphQL mutations and WebSQL DML are rejected.
    /// When not configured, "Agent.Read" is the read-only scope; a configured list replaces that default entirely.
    /// Nullable on purpose: the configuration binder appends to pre-filled lists, so a non-empty default could not be
    /// replaced. An empty JSON array is logged as a startup warning and treated as not configured: the default
    /// (Agent.Read) is more restrictive than no read-only scope, so the start is not aborted.
    /// </summary>
    public List<string>? ReadOnlyScopes { get; init; }

    private static readonly string[] DefaultReadOnlyScopes = ["Agent.Read", "App.Read"];

    /// <summary>Configured <see cref="ReadOnlyScopes"/> or the default list (Agent.Read, App.Read).</summary>
    public IReadOnlyList<string> GetEffectiveReadOnlyScopes() => ReadOnlyScopes ?? (IReadOnlyList<string>)DefaultReadOnlyScopes;

    /// <summary>
    /// 01 / Issue #226 / #237: Global switch for self-service access requests and reviews.
    /// When false, self-service operations are disabled.
    /// </summary>
    public bool SelfServiceEnabled { get; init; } = true;

    /// <summary>
    /// Scopes that permit self-service access requests for read-only tokens.
    /// A token carrying these scopes remains read-only (writes rejected), but is permitted to execute self-service mutations.
    /// When not configured, "data.access.request" applies; a configured list replaces that default entirely (nullable on purpose,
    /// because the configuration binder appends to pre-filled lists).
    /// </summary>
    public List<string>? ReadOnlySelfServiceScopes { get; init; }

    private static readonly string[] DefaultReadOnlySelfServiceScopes = ["data.access.request"];

    /// <summary>Configured <see cref="ReadOnlySelfServiceScopes"/> or the default list (data.access.request).</summary>
    public IReadOnlyList<string> GetEffectiveReadOnlySelfServiceScopes() => ReadOnlySelfServiceScopes ?? (IReadOnlyList<string>)DefaultReadOnlySelfServiceScopes;

    /// <summary>
    /// 02 / Issue #226: Scopes that permit reviewing (approving or rejecting) access requests.
    /// When not configured, "data.access.review" applies; a configured list replaces that default entirely.
    /// </summary>
    public List<string>? AccessReviewScopes { get; init; }

    private static readonly string[] DefaultAccessReviewScopes = ["data.access.review"];

    /// <summary>Configured <see cref="AccessReviewScopes"/> or the default list (data.access.review).</summary>
    public IReadOnlyList<string> GetEffectiveAccessReviewScopes() => AccessReviewScopes ?? (IReadOnlyList<string>)DefaultAccessReviewScopes;

    /// <summary>How app-only tokens (client credentials, no signed-in person) are treated. Defaults to ReadOnly.</summary>
    public AppOnlyTokenAccess AppOnlyTokens { get; init; } = AppOnlyTokenAccess.ReadOnly;

    /// <summary>
    /// Client IDs permitted to present read-only app-only tokens even when AppOnlyTokens is Deny
    /// (for example, a consent observer service principal).
    /// </summary>
    public List<string> AppOnlyClientIds { get; init; } = [];

    /// <summary>
    /// Microsoft Entra Agent ID blueprints whose autonomous agent identities are admitted (issue #1990). An app-only token is admitted
    /// through an entry only when <c>idtyp</c> is <c>app</c>, <c>xms_act_fct</c> contains <c>11</c> (agent identity), <c>xms_sub_fct</c>
    /// does not contain <c>13</c>, <c>xms_par_app_azp</c> names the entry's blueprint, <c>tid</c> is the configured tenant and the token
    /// carries an application role. Such a token needs no <see cref="AllowedClientIds"/> entry and is independent of
    /// <see cref="AppOnlyTokens"/>. The blueprint only admits: data access is decided by grants to the agent identity's own subject.
    /// Agent identities get the application role through the blueprint's inheritable permissions, so a new agent identity needs no
    /// manual role assignment. Each blueprint application id must be a GUID, listed once and not also listed in <see cref="AllowedClientIds"/>.
    /// </summary>
    public List<EntraAgentBlueprintConfig> AgentBlueprints { get; init; } = [];
}

/// <summary>One trusted Entra Agent ID blueprint of <see cref="EntraIdAuthOptions.AgentBlueprints"/> (issue #1990).</summary>
public sealed class EntraAgentBlueprintConfig
{
    /// <summary>Application (client) id of the agent identity blueprint, as carried in <c>xms_par_app_azp</c>.</summary>
    public string BlueprintAppId { get; init; } = string.Empty;

    /// <summary>Whether the agent identities of this blueprint may write. Defaults to <see cref="AgentBlueprintAccess.ReadOnly"/>.</summary>
    public AgentBlueprintAccess AccessMode { get; init; } = AgentBlueprintAccess.ReadOnly;

    /// <summary>
    /// Agent identities of this blueprint are restricted callers (<c>Gateway:Governance:RestrictedScopes</c>): they get the projection,
    /// masking and limits of a delegated token holding the restricted scopes. Defaults to <c>true</c>; <c>false</c> is an explicit opt-out.
    /// </summary>
    public bool Restricted { get; init; } = true;
}

/// <summary>Write access of the agent identities of one Entra Agent ID blueprint.</summary>
public enum AgentBlueprintAccess
{
    ReadOnly,
    ReadWrite
}

public enum AppOnlyTokenAccess
{
    ReadWrite,
    ReadOnly,
    Deny
}

public sealed class AdfsAuthOptions
{
    /// <summary>Enables AD FS JWT bearer authentication.</summary>
    public bool Enabled { get; init; } = false;

    /// <summary>AD FS OIDC authority base URL.</summary>
    public string Authority { get; init; } = string.Empty;

    /// <summary>Optional explicit OIDC metadata endpoint URL overriding <see cref="Authority"/>.</summary>
    public string MetadataAddress { get; init; } = string.Empty;

    /// <summary>Expected JWT audience (<c>aud</c>) URI or client ID.</summary>
    public string Audience { get; init; } = string.Empty;

    /// <summary>Requires HTTPS when fetching AD FS OIDC discovery metadata and signing keys.</summary>
    public bool RequireHttpsMetadata { get; init; } = true;

    /// <summary>JWT claim name from which AD FS roles are read.</summary>
    public string RolesClaimType { get; init; } = "role";

    /// <summary>
    /// Client application ids (<c>appid</c>, <c>azp</c> or <c>client_id</c> claim) of the AD FS farm that may call the API.
    /// Required outside Development when AD FS is enabled; a token from any other client is not authenticated.
    /// </summary>
    public List<string> AllowedClientIds { get; init; } = [];
}

/// <summary>
/// SR-M-05 / SR-L-05: TOTP attempt throttling, enrollment lifetime and seed encryption at rest.
/// </summary>
public sealed class TotpOptions
{
    /// <summary>Failed TOTP verifications per user within <see cref="LockoutMinutes"/> before further attempts are rejected.</summary>
    public int MaxFailedAttempts { get; init; } = 5;

    /// <summary>Length of the failed-attempt window and of the resulting lockout.</summary>
    public int LockoutMinutes { get; init; } = 15;

    /// <summary>Lifetime of a server-side pending (not yet verified) enrollment seed.</summary>
    public int PendingEnrollmentMinutes { get; init; } = 10;

    /// <summary>
    /// Maximum age of the interactive authentication for a user's first TOTP enrollment. Without an active secret there
    /// is no second factor to prove, so a stolen long-lived credential must not be able to bind an authenticator (trust
    /// on first use). JWT bearer identities (Entra ID / ADFS) must carry <c>auth_time</c>; <c>iat</c> is not accepted
    /// for JWTs because a silent token refresh resets it. Basic session cookies are judged by their <c>iat</c> (the login
    /// time, kept across sliding refreshes). ForwardAuth (proxy) identities carry no authentication time and their first
    /// enrollment is always denied. Per-request authentication (Negotiate/Kerberos/NTLM, raw Basic header) is allowed and
    /// audited; unknown authentication types are rejected. The verify step accepts an authentication age of up to this
    /// value plus <see cref="PendingEnrollmentMinutes"/> (the pending seed was created by a begin that passed this check).
    /// Not enforced in the Development environment.
    /// </summary>
    public int FirstEnrollmentMaxAuthAgeMinutes { get; init; } = 5;

    /// <summary>
    /// Encrypts TOTP seeds at rest with ASP.NET Data Protection. Requires a persisted key ring shared by all nodes
    /// (otherwise seeds become unreadable after a restart or on other nodes), hence off by default.
    /// </summary>
    public bool EncryptSecretsAtRest { get; init; } = false;
}

/// <summary>Human-in-the-loop (HitL) step-up approval settings (<c>Gateway:HitLStepUp</c>).</summary>
public sealed class HitLStepUpOptions
{
    /// <summary>
    /// Enables HitL step-up approval enforcement for high-sensitivity operations. When enabled, the gate covers MCP
    /// and every HTTP read path (WebSQL, REST data, procedures, GraphQL, OData and analytics) for every caller reading
    /// step-up tables, whatever the token scope. Default <c>true</c>.
    /// </summary>
    public bool Enabled { get; init; } = true;

    /// <summary>Maximum time in seconds to wait for an interactive step-up approval before timing out.</summary>
    public int ApprovalTimeoutSeconds { get; init; } = 15;

    /// <summary>Requires the step-up approver to be a different principal than the requester.</summary>
    public bool RequireDifferentApprover { get; init; } = true;

    /// <summary>Requires TOTP two-factor verification during HitL step-up approval.</summary>
    public bool RequireTotp2Fa { get; init; } = true;

    /// <summary>
    /// When true (default), step-up tickets are neither issued, decided nor redeemed while the cluster state store is
    /// unreachable: the request is refused with HTTP 503 <c>STEP_UP_UNAVAILABLE</c> and a <c>Retry-After</c> header, and an approved
    /// ticket stays unconsumed until the store is reachable again. Setting it to false falls back to per-replica state during
    /// an outage, so an approved ticket can then be redeemed once on each replica. A single-node deployment with the
    /// in-memory cluster state is not affected.
    /// </summary>
    public bool FailClosedOnClusterPartition { get; init; } = true;
}
