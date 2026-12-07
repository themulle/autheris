namespace Autheris.Application.Sql;

using System;
using System.Security.Claims;
using Autheris.Application.Common;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The <c>WEBSQL_DML_REJECTED</c> record of a DML refusal that happens outside the governed executor (the request guard, or a
/// failure the executor did not audit), and the marker that keeps one refusal from being audited twice.
/// </summary>
public static class DmlRejectionAudit
{
    private const string AuditedMarker = "Autheris.DmlRejectionAudited";

    /// <summary>Marks <paramref name="error"/> as already recorded in a DML audit record.</summary>
    public static void MarkAudited(Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        error.Data[AuditedMarker] = true;
    }

    /// <summary>Whether a DML audit record for <paramref name="error"/> exists already.</summary>
    public static bool IsAudited(Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return error.Data.Contains(AuditedMarker);
    }

    /// <summary>
    /// The record of a refusal: the closed deny code, the optional policy reason code and the requested data source. No statement
    /// text, no parameter value and no exception message.
    /// </summary>
    public static AuditLogEntry CreateEntry(TenantId tenantId, ClaimsPrincipal? user, string? dataSource, string denyCode, string? policyReason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(denyCode);
        var details = new AuditDetailsBuilder()
            .WithField("dataSource", dataSource)
            .WithField("denyCode", denyCode)
            .WithField("reason", denyCode)
            .WithField("synthetic", false);
        if (DmlDenyCodes.SafeReason(policyReason) is { } safeReason)
        {
            details.WithField("policyReason", safeReason);
        }

        return new AuditLogEntry
        {
            TenantId = tenantId,
            EventType = AuditEventTypes.WebSqlDmlRejected,
            ActorSid = user.GetUserSid() ?? new Sid("anonymous"),
            TargetTable = string.Empty,
            Decision = "DENY",
            TraceId = TraceContextResolver.GetCurrentTraceId(),
            DetailsJson = details.Build()
        };
    }
}
