using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Fakes;

/// <summary>A well-formed profile assignment decision audit entry for tests that exercise the decision transition itself.</summary>
public static class ProfileDecisionAudit
{
    public static AuditLogEntry Entry(string tenant = "tenant-a", bool approve = true, Guid? assignmentId = null, string? eventType = null, bool nullTargetTable = false) => new()
    {
        TenantId = new TenantId(tenant),
        EventType = eventType ?? (approve ? AuditEventTypes.ConsentApproved : AuditEventTypes.ConsentDenied),
        ActorSid = new Sid("S-1-5-21-DECIDER"),
        TargetTable = nullTargetTable ? null! : "sales.orders",
        Decision = "ALLOW",
        TraceId = "trace-decision",
        DetailsJson = assignmentId is { } id ? $"{{\"assignmentId\":\"{id}\"}}" : "{}"
    };
}
