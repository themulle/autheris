namespace Autheris.Domain.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;

/// <summary>
/// Architecture Phase 1: Canonical, immutable security context associated with an individual request.
/// Eliminates ad-hoc claim lookups, header spoofing, and diverging identity normalization.
/// </summary>
public sealed record SecurityPrincipalContext
{
    public const string ItemKey = "SecurityPrincipalContext";

    public required Sid UserSid { get; init; }

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        // The generated printer would print the claims; print safe members only.
        builder.Append("UserSid = ").Append(UserSid).Append(", Scheme = ").Append(AuthenticationScheme);
        return true;
    }

    /// <summary>
    /// The effective group SIDs: token groups UNION SCIM groups as resolved by the identity pipeline. Never contains plugin-enriched
    /// SIDs (see <see cref="ControlPlaneEnrichment"/>); empty when <see cref="GroupResolutionStatus"/> is Degraded.
    /// </summary>
    public required IReadOnlySet<Sid> GroupSids { get; init; }

    private readonly Autheris.Domain.Identity.GroupResolutionStatus? _groupResolutionStatus;

    /// <summary>
    /// Set only from the identity pipeline result. The default of every other construction path is Degraded for an authenticated caller,
    /// so an unprocessed principal is never read as "member of no group".
    /// </summary>
    public Autheris.Domain.Identity.GroupResolutionStatus GroupResolutionStatus
    {
        get => _groupResolutionStatus ?? (IsAuthenticated
            ? Autheris.Domain.Identity.GroupResolutionStatus.Degraded
            : Autheris.Domain.Identity.GroupResolutionStatus.Complete);
        init => _groupResolutionStatus = value;
    }

    /// <summary>The instant after which the group resolution is stale and must be repeated (long-lived transports); null when unknown.</summary>
    public DateTimeOffset? GroupsExpireAt { get; init; }

    /// <summary>Plugin enrichment output; read by control-plane authorization only, never by a data decision.</summary>
    public ControlPlaneEnrichment? ControlPlaneEnrichment { get; init; }

    /// <summary>The role claim values of the principal (legacy alias names are canonicalized to their role name).</summary>
    public required IReadOnlySet<string> Roles { get; init; }
    public required string AuthenticationScheme { get; init; }
    public bool IsAuthenticated { get; init; } = true;
    public Autheris.Domain.Identity.IdentityRealmKind? RealmKind { get; init; }
    public System.Net.IPAddress? ClientIp { get; init; }
    public CallerContext? Caller { get; init; }
    public IEnumerable<System.Security.Claims.Claim>? Claims { get; init; }
    public System.Security.Claims.ClaimsPrincipal? Principal { get; init; }

    /// <summary>The principal holds the GatewayAdmin role (never through ForwardAuth).</summary>
    public bool IsGatewayAdmin => HasRole(GatewayRole.GatewayAdmin);

    /// <summary>Returns true if the principal possesses any of the specified role claim values.</summary>
    public bool HasAnyRole(params string[] roles)
    {
        ArgumentNullException.ThrowIfNull(roles);
        return roles.Any(HasRole);
    }

    /// <summary>Returns true if the principal possesses any of the specified role claim values.</summary>
    public bool HasAnyRole(IEnumerable<string> roles)
    {
        ArgumentNullException.ThrowIfNull(roles);
        return roles.Any(HasRole);
    }

    /// <summary>Checks whether the principal has a specific role claim value (exact, or the canonical name of an alias).</summary>
    public bool HasRole(string role)
    {
        ArgumentNullException.ThrowIfNull(role);
        return Roles.Contains(role) || (GatewayRoleExtensions.CanonicalName(role) is { } canonical && Roles.Contains(canonical));
    }

    /// <summary>Checks whether the principal satisfies the required GatewayRole with hierarchy semantics.</summary>
    public bool HasRole(GatewayRole role)
    {
        foreach (var r in Roles)
        {
            if (!GatewayRoleExtensions.TryParseGlobalRole(r, out var parsed))
            {
                // Prefixed (formerly tenant-scoped) role values grant nothing.
                continue;
            }

            if (parsed == GatewayRole.GatewayAdmin &&
                string.Equals(AuthenticationScheme, GatewayAdminPolicy.ForwardAuthScheme, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (role.IsExplicitOnly() ? parsed == role : parsed.Implies(role))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns the deterministic, deduplicated union of user and group SIDs.</summary>
    public IReadOnlyList<Sid> GetEffectiveSubjectSids() =>
        CombineEffectiveSubjectSids(UserSid, Principal?.GetAllUserSids(), GroupSids);

    /// <summary>Combines <paramref name="allUserSids"/> (or <paramref name="userSid"/>) with <paramref name="groupSids"/> deterministically.</summary>
    public static IReadOnlyList<Sid> CombineEffectiveSubjectSids(
        Sid userSid, IReadOnlySet<Sid>? allUserSids, IReadOnlySet<Sid>? groupSids)
    {
        var union = new HashSet<Sid>();
        IEnumerable<Sid> userSource = allUserSids is { Count: > 0 } ? allUserSids : [userSid];
        foreach (var sid in userSource)
        {
            if (!string.IsNullOrWhiteSpace(sid.Value)) union.Add(sid);
        }
        if (groupSids is { Count: > 0 })
        {
            foreach (var sid in groupSids)
            {
                if (!string.IsNullOrWhiteSpace(sid.Value)) union.Add(sid);
            }
        }
        var sorted = union.ToArray();
        Array.Sort(sorted, static (l, r) =>
        {
            var cmp = StringComparer.OrdinalIgnoreCase.Compare(l.Value, r.Value);
            return cmp != 0 ? cmp : StringComparer.Ordinal.Compare(l.Value, r.Value);
        });
        return sorted;
    }

    /// <summary>K-K10: Checks whether the principal satisfies any of the required GatewayRoles.</summary>
    public bool HasAnyRole(params GatewayRole[] roles) => HasAnyRole((IEnumerable<GatewayRole>)roles);

    /// <summary>K-K10: Checks whether the principal satisfies any of the required GatewayRoles.</summary>
    public bool HasAnyRole(IEnumerable<GatewayRole> roles)
    {
        ArgumentNullException.ThrowIfNull(roles);
        foreach (var required in roles)
        {
            if (HasRole(required))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Creates an anonymous security context with empty permissions.</summary>
    public static SecurityPrincipalContext Anonymous(CallerContext? caller = null) => new()
    {
        UserSid = new Sid("ANONYMOUS"),
        GroupSids = new HashSet<Sid>(),
        Roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        AuthenticationScheme = "Anonymous",
        IsAuthenticated = false,
        Caller = caller
    };

    /// <summary>
    /// The role set of a principal: role claim values filtered by the realm's allowed gateway roles, with alias names canonicalized. The
    /// GatewayAdmin role is kept only for a principal that <see cref="GatewayAdminPolicy.IsGatewayAdmin"/> accepts.
    /// </summary>
    public static HashSet<string> BuildRoles(System.Security.Claims.ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        var roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var adminAllowed = GatewayAdminPolicy.IsGatewayAdmin(principal);
        var hasAllowedRoles = Autheris.Domain.Identity.RoleResolutionClaims.TryReadAllowedGatewayRoles(principal, out var allowedGatewayRoles);
        foreach (var r in principal.GetUserRoles())
        {
            if (GatewayRoleExtensions.TryParseGatewayRoleValue(r, out var parsedRole))
            {
                if (hasAllowedRoles && !allowedGatewayRoles.Contains(parsedRole))
                {
                    continue;
                }

                if (parsedRole == GatewayRole.GatewayAdmin && !adminAllowed)
                {
                    continue;
                }

                roles.Add(parsedRole.ToString());
                continue;
            }

            roles.Add(r);
        }

        return roles;
    }

    /// <summary>
    /// Constructs a canonical SecurityPrincipalContext from a ClaimsPrincipal, extracting SIDs and roles.
    /// </summary>
    public static SecurityPrincipalContext FromPrincipal(
        System.Security.Claims.ClaimsPrincipal principal,
        string? authenticationScheme = null,
        System.Net.IPAddress? clientIp = null,
        CallerContext? caller = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(principal);

        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        var groupStatus = Autheris.Domain.Identity.GroupResolutionClaims.Read(principal, now);
        var groupsExpireAt = Autheris.Domain.Identity.GroupResolutionClaims.ReadExpiresAt(principal);
        var userSid = principal.GetUserSid() ?? new Sid(principal.Identity?.Name ?? "ANONYMOUS");
        var groupSids = groupStatus == Autheris.Domain.Identity.GroupResolutionStatus.Complete
            ? principal.GetGroupSids()
            : new HashSet<Sid>();

        return new SecurityPrincipalContext
        {
            UserSid = userSid,
            GroupSids = groupSids,
            GroupResolutionStatus = groupStatus,
            GroupsExpireAt = groupsExpireAt,
            Roles = BuildRoles(principal),
            AuthenticationScheme = authenticationScheme ?? principal.Identity?.AuthenticationType ?? "Token",
            IsAuthenticated = principal.Identity?.IsAuthenticated ?? true,
            RealmKind = ReadPipelineRealmKind(principal),
            ClientIp = clientIp,
            Caller = caller,
            Claims = principal.Claims,
            Principal = principal
        };
    }

    public static Autheris.Domain.Identity.IdentityRealmKind? ReadPipelineRealmKind(System.Security.Claims.ClaimsPrincipal? principal)
    {
        if (principal is null)
        {
            return null;
        }

        foreach (var claim in principal.Claims)
        {
            if (string.Equals(claim.Type, "autheris:realm_kind", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(claim.Issuer, IdentityClaimIssuers.Pipeline, StringComparison.Ordinal) &&
                Enum.TryParse<Autheris.Domain.Identity.IdentityRealmKind>(claim.Value, ignoreCase: true, out var kind))
            {
                return kind;
            }
        }

        return null;
    }
}

/// <summary>
/// Output of an authentication plugin (roles and canonical group SIDs). Control-plane authorization reads it; no data grant, deny, row
/// filter, mask, write grant, usage accounting, Envoy decision or MCP session does.
/// </summary>
public sealed record ControlPlaneEnrichment(IReadOnlySet<string> Roles, IReadOnlySet<Sid> GroupSids)
{
    public static readonly ControlPlaneEnrichment Empty = new(new HashSet<string>(), new HashSet<Sid>());
}
