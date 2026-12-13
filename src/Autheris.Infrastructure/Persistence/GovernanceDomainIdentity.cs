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
    private volatile string _legacyDomainId = DefaultGovernanceDomainIdentity.Instance.LegacyDomainId;

    public string LegacyDomainId => _legacyDomainId;

    /// <summary>Reads the stored legacy domain id and applies it to the identities derived from it (semantic virtual table schema).</summary>
    public async Task LoadAsync(GovernanceRepository repository, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(repository);
        await using var conn = await repository.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT legacy_tenant_id FROM governance_domain WHERE id = 1";
        var value = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        var id = value is null or DBNull ? null : Convert.ToString(value, CultureInfo.InvariantCulture);
        if (!string.IsNullOrWhiteSpace(id))
        {
            _legacyDomainId = id;
        }

        SemanticVirtualTables.UseLegacyDomain(_legacyDomainId);
    }
}
