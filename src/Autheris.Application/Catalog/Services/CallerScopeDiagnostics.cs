namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Concurrent;
using System.Security.Claims;
using Autheris.Domain.Common;
using Microsoft.Extensions.Logging;

/// <summary>
/// Throttled diagnostic for a silent downgrade of the catalog scope: an authenticated principal with a SID that holds the
/// GovernanceAdmin role but was answered with no catalog standing. At most one Warning per principal and window; the per-process
/// table is bounded.
/// </summary>
public static class CallerScopeDiagnostics
{
    private const int MaxTrackedPrincipals = 1024;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(10);
    private static readonly ConcurrentDictionary<string, long> LastReportedTicks = new(StringComparer.Ordinal);

    public static void ReportIfClaimlessAdmin(ILogger logger, ClaimsPrincipal? user, CallerScope scope, long? nowTicks = null)
    {
        ArgumentNullException.ThrowIfNull(logger);
        if (scope != CallerScope.None || user?.Identity?.IsAuthenticated != true || user.GetUserSid() == null || !CallerScopeResolver.HoldsGovernanceAdminRole(user))
        {
            return;
        }

        var key = user.GetUserSid()?.Value ?? user?.Identity?.Name ?? "?";
        var now = nowTicks ?? Environment.TickCount64 * TimeSpan.TicksPerMillisecond;
        if (LastReportedTicks.Count >= MaxTrackedPrincipals && !LastReportedTicks.ContainsKey(key))
        {
            LastReportedTicks.Clear();
        }

        var last = LastReportedTicks.GetOrAdd(key, long.MinValue);
        if (last != long.MinValue && now - last < Window.Ticks)
        {
            return;
        }

        LastReportedTicks[key] = now;
        logger.LogWarning(
            "A principal with the GovernanceAdmin role was answered with no catalog standing; check the role claim mapping of its identity provider.");
    }
}
