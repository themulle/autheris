namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

/// <summary>The required audit row of a bulk consent. When it cannot be written the profile and its assignment are removed again.</summary>
internal static class BulkConsentAudit
{
    /// <summary>Writes the row and returns its id.</summary>
    public static async Task<Guid> RecordAsync(
        HttpContext context,
        IAccessProfileRepository accessProfileRepo,
        string callerSid,
        AccessProfile profile,
        string subject,
        string subjectType,
        MaskingPolicyMode mode,
        IReadOnlyList<string> targetTables,
        int? validDays,
        DateTimeOffset? validTo,
        int tablesMatched)
    {
        var auditEvent = new AuditLogEntry
        {
            EventType = AuditEventTypes.ConsentGranted,
            ActorSid = context.User.GetUserSid() ?? new Sid(callerSid),
            TargetTable = string.Join(",", targetTables),
            Decision = "ALLOW",
            TraceId = context.TraceIdentifier,
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                profileId = profile.ProfileId,
                subject,
                subjectType,
                maskingMode = mode.ToString(),
                tables = targetTables,
                rowScope = profile.RowScope,
                validDays,
                validTo,
                justification = profile.Justification,
                tablesMatched
            })
        };

        try
        {
            await context.RequestServices.GetRequiredService<Autheris.Application.Audit.IAuditWriter>().RecordRequiredAsync(auditEvent, CancellationToken.None).ConfigureAwait(false);
            return auditEvent.Id;
        }
        catch
        {
            await accessProfileRepo.DeleteProfileAsync(profile.ProfileId, CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }
}
