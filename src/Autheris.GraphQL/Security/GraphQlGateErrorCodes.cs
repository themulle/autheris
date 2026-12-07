namespace Autheris.GraphQL.Security;

using Autheris.Application.Streaming.Services;

/// <summary>
/// Stable codes of the GraphQL request gates (subscription admission, dbt quarantine, schema sunsetting, change stream lag, revocation lookup outage) and their
/// fixed client texts. The text is the same wherever the code is raised, so no table, field, model or token detail travels in the
/// message; structured details stay in the error extensions of the emitter.
/// </summary>
public static class GraphQlGateErrorCodes
{
    public const string NotAuthenticated = "AUTH_NOT_AUTHENTICATED";
    public const string TenantMismatch = "AUTH_TENANT_MISMATCH";
    public const string GroupsDegraded = "AUTH_GROUPS_DEGRADED";
    public const string TokenExpired = "AUTH_TOKEN_EXPIRED";
    public const string TokenRevoked = "AUTH_TOKEN_REVOKED";
    public const string TableInQuarantine = "TABLE_IN_QUARANTINE";
    public const string FieldPermanentlyDecommissioned = "FIELD_PERMANENTLY_DECOMMISSIONED";
    public const string UpgradeRequired = "UPGRADE_REQUIRED";
    public const string CdcResyncRequired = CdcResyncRequiredException.Code;
    public const string TokenRevocationUnavailable = "TOKEN_REVOCATION_UNAVAILABLE";

    /// <summary>Every code of this class.</summary>
    public static IReadOnlyList<string> All { get; } =
    [
        NotAuthenticated, TenantMismatch, GroupsDegraded, TokenExpired, TokenRevoked,
        TableInQuarantine, FieldPermanentlyDecommissioned, UpgradeRequired, CdcResyncRequired, TokenRevocationUnavailable
    ];

    /// <summary>The fixed client text of <paramref name="code"/>; throws for a code outside this class.</summary>
    public static string FixedMessage(string code) => code switch
    {
        NotAuthenticated => "An authenticated identity is required.",
        TenantMismatch => "The requested tenant does not match the tenant of the caller.",
        GroupsDegraded => "The group resolution of the caller expired or is degraded. Sign in again.",
        TokenExpired => "The authentication token expired.",
        TokenRevoked => "The authentication token was revoked.",
        TableInQuarantine => "The requested table is quarantined because its data quality tests failed.",
        FieldPermanentlyDecommissioned => "A requested field was permanently decommissioned.",
        UpgradeRequired => "A requested field is being sunset. Move to its replacement field.",
        CdcResyncRequired => "The subscription fell behind the change stream. Resubscribe.",
        TokenRevocationUnavailable => "The token revocation status could not be determined. Retry later.",
        _ => throw new ArgumentOutOfRangeException(nameof(code), code, "Not a GraphQL gate error code.")
    };
}
