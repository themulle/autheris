namespace Autheris.Api.Security;

using System;
using System.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Security;

/// <summary>Fixed reasons of a refused tenant header; the raw header value is never part of an exception, audit entry or response.</summary>
public static class TenantHeaderDenialReason
{
    public const string Differs = "differs";
    public const string NoHomeTenant = "no_home_tenant";
    public const string Invalid = "invalid";
    public const string MultiValue = "multi_value";
}

/// <summary>A caller that is not a canonical ClusterAdmin sent a tenant header that is not its own tenant (answered 403, audited in the home bucket).</summary>
public sealed class CrossTenantHeaderException(string reason, TenantId? homeTenant, Sid userSid)
    : SecurityException("Cross-tenant access forbidden.")
{
    public string Reason { get; } = reason;
    public TenantId? HomeTenant { get; } = homeTenant;
    public Sid UserSid { get; } = userSid;
}

/// <summary>A canonical ClusterAdmin sent an unusable tenant header (multi-value, malformed, overlong or reserved); answered 400 INVALID_TENANT_ID.</summary>
public sealed class InvalidTenantHeaderException() : ArgumentException("Invalid tenant identifier.");
