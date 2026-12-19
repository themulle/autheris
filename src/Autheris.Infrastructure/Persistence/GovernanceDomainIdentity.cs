namespace Autheris.Infrastructure.Persistence;

using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;

/// <summary>
/// The stored identity of the single governance domain, read once at startup from <c>governance_domain</c> (written by governance step
/// 0004). Until it is loaded, and on a store without the row, the identity of a fresh installation applies.
/// </summary>
public sealed class GovernanceDomainIdentity : IGovernanceDomainIdentity
{
    private const string SelectLegacyDomainId = "SELECT legacy_tenant_id FROM governance_domain WHERE id = 1";

    private volatile string _legacyDomainId = DefaultGovernanceDomainIdentity.Instance.LegacyDomainId;

    public string LegacyDomainId => _legacyDomainId;

    /// <summary>Reads the stored legacy domain id and applies it to the identities derived from it (semantic virtual table schema).</summary>
    public async Task LoadAsync(IGovernanceDbSession session, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(session);
        var id = await ReadLegacyDomainIdAsync(session, ct).ConfigureAwait(false);
        if (id is not null)
        {
            _legacyDomainId = id;
        }

        SemanticVirtualTables.UseLegacyDomain(_legacyDomainId);
    }

    private static async Task<string?> ReadLegacyDomainIdAsync(IGovernanceDbSession session, CancellationToken ct)
    {
        await using var conn = await session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, SelectLegacyDomainId);
        var value = await session.ExecuteScalarAsync(cmd, "GovernanceDomain.LegacyId", ct).ConfigureAwait(false);
        var id = value is null or DBNull ? null : Convert.ToString(value, CultureInfo.InvariantCulture);
        return string.IsNullOrWhiteSpace(id) ? null : id;
    }
}
