namespace Autheris.Infrastructure.Persistence;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;

public partial class GovernanceRepository : ITenantRegistry
{
    public async ValueTask<TenantRegistration> RegisterOrGetAsync(string? issuer, CancellationToken ct)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        return await TenantRegistryStore.RegisterOrGetAsync(conn, ct).ConfigureAwait(false);
    }

    public async ValueTask<TenantRegistration?> TryGetAsync(CancellationToken ct)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        return await TenantRegistryStore.LookupAsync(conn, ct).ConfigureAwait(false);
    }

    public async ValueTask<TenantCollisionResolution> ResolveCollisionAsync(string? expectedCurrent, CancellationToken ct)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        return await TenantRegistryStore.ResolveCollisionAsync(conn, expectedCurrent, ct).ConfigureAwait(false);
    }

    public async ValueTask PreseedAsync(IEnumerable<string> configuredTenantIds, CancellationToken ct)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await TenantRegistryStore.PreseedAsync(conn, configuredTenantIds, ct).ConfigureAwait(false);
    }
}
