using System.Text.Json;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// The refusal audit row of a consent tenant-integrity refusal (DEF-02, DEF-SC-02/04). Kept apart from <see cref="ConsentGrantSqlCore"/> so the
/// dialect SQL goldens only see the statement-level code.
/// </summary>
internal static class ConsentTenantRefusalAudit
{

    /// <summary>Ids only, never the tenant value (DEF-SC-01/02).</summary>
    public static AuditLogEntry Build(Sid actor, ConsentTenantIntegrityException refusal) => new()
    {
        EventType = AuditEventTypes.ConsentTenantIntegrityRefused,
        ActorSid = actor,
        TargetTable = refusal.TargetTable ?? "unknown",
        Decision = "DENY",
        TraceId = Guid.NewGuid().ToString("N"),
        DetailsJson = JsonSerializer.Serialize(new { ConsentId = refusal.ConsentId, Code = ConsentTenantIntegrityException.Code })
    };
}
