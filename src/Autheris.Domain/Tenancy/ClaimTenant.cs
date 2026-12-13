namespace Autheris.Domain.Tenancy;

using Autheris.Domain.Common;

public enum ClaimTenantKind
{
    /// <summary>The principal carries no tenant statement.</summary>
    Absent = 0,

    /// <summary>One valid, non-reserved tenant id.</summary>
    Valid = 1,

    /// <summary>Unparsable, reserved, blank or conflicting tenant statement; never falls back to the default tenant.</summary>
    Invalid = 2
}

/// <summary>DT-A-2: what a principal says about its tenant (<c>Absent | Valid(TenantId) | Invalid</c>).</summary>
public readonly record struct ClaimTenant
{
    private ClaimTenant(ClaimTenantKind kind)
    {
        Kind = kind;
    }

    public ClaimTenantKind Kind { get; }

    public static ClaimTenant Absent => new(ClaimTenantKind.Absent);

    public static ClaimTenant Invalid => new(ClaimTenantKind.Invalid);

    public static ClaimTenant Valid() => new(ClaimTenantKind.Valid);
}
