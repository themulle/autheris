namespace Autheris.Domain.Common;

using System.Collections.Generic;

/// <summary>
/// Framework-independent caller security context (Clean Architecture).
/// Decouples Application and Domain services from ASP.NET Core ClaimsPrincipal.
/// </summary>
public sealed record CallerSecurityContext(
    Sid UserSid,
    IReadOnlyCollection<Sid> GroupSids,
    IReadOnlyCollection<string> Roles,
    bool IsGovernanceAdmin,
    Autheris.Domain.Model.SubjectIdentity? Subject = null
);
