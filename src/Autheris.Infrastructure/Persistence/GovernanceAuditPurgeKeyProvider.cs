namespace Autheris.Infrastructure.Persistence;

using System;
using Autheris.Application.Audit;

/// <summary>
/// Standalone provider implementing <see cref="IAuditPurgeKeyProvider"/> over <see cref="IGovernanceDbSession"/> (#1856).
/// </summary>
public sealed class GovernanceAuditPurgeKeyProvider(IGovernanceDbSession session) : IAuditPurgeKeyProvider
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public byte[]? GetAuditHmacKey() => _session.AuditHmacKey;

    public byte[]? GetLegacyAuditHmacKey() => _session.LegacyAuditHmacKey;
}
