using System;
using System.Threading;
using System.Threading.Tasks;
namespace Autheris.Domain.Common;

using System.Collections.Generic;

/// <summary>
/// Framework-independent caller security context (Clean Architecture).
/// Decouples Application and Domain services from ASP.NET Core ClaimsPrincipal.
/// <see cref="IsGatewayAdmin"/> is the canonical administrator decision of the authenticating channel (never true for a forward-auth identity).
/// </summary>
public sealed record CallerSecurityContext(
    Sid UserSid,
    IReadOnlyCollection<Sid> GroupSids,
    IReadOnlyCollection<string> Roles,
    bool IsGovernanceAdmin,
    Autheris.Domain.Model.SubjectIdentity? Subject = null,
    bool IsGatewayAdmin = false
)
{
    /// <summary>Whether the caller can discover a catalog dataset; lineage answers for callers who do not administer a table list only datasets it accepts. Absent: none.</summary>
    public Func<TableIdentifier, CancellationToken, Task<bool>>? IsDatasetVisible { get; init; }
}
