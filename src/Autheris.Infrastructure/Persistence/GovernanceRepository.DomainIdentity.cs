namespace Autheris.Infrastructure.Persistence;

using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;

public partial class GovernanceRepository
{
    private const string SelectLegacyDomainId = "SELECT legacy_tenant_id FROM governance_domain WHERE id = 1";

    /// <summary>The legacy domain id stored by governance step 0004, or <see langword="null"/> when the row is absent or empty.</summary>
    internal async Task<string?> ReadLegacyDomainIdAsync(CancellationToken ct)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = SelectLegacyDomainId;
        var value = await ExecuteScalarAsync(cmd, "GovernanceDomain.LegacyId", ct).ConfigureAwait(false);
        var id = value is null or DBNull ? null : Convert.ToString(value, CultureInfo.InvariantCulture);
        return string.IsNullOrWhiteSpace(id) ? null : id;
    }
}
