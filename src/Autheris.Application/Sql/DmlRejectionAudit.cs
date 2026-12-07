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
    /// The requested data source as it may enter the record: the name comes from the request (body or header) before any allowlist
    /// check, so only a plain identifier (letters, digits, <c>_ . -</c>, at most 128 characters) is kept; anything else is recorded
    /// as <c>invalid</c>.
    /// </summary>
    public static string? SafeDataSource(string? dataSource)
    {
        if (dataSource is null)
        {
            return null;
        }

        if (dataSource.Length is 0 or > 128)
        {
            return "invalid";
        }

        foreach (char c in dataSource)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
            {
                return "invalid";
            }
        }

        return dataSource;
    }

    /// <summary>
    /// The record of a refusal: the closed deny code, the optional policy reason code and the requested data source. No statement
    /// text, no parameter value and no exception message.
    /// </summary>
    public static AuditLogEntry CreateEntry(TenantId tenantId, ClaimsPrincipal? user, string? dataSource, string denyCode, string? policyReason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(denyCode);
        var details = new AuditDetailsBuilder()
            .WithField("dataSource", SafeDataSource(dataSource))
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
