using Autheris.Application.Catalog;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Common;

namespace Autheris.Tests.Common.Fakes;

/// <summary>
/// Recording <see cref="IGovernanceWriteInvalidator"/> for tests. <see cref="ThrowOnInvalidate"/> makes the wide invalidation
/// throw after it was recorded, to prove callers never lose the original failure to a failing invalidation.
/// </summary>
public sealed class RecordingGovernanceWriteInvalidator : IGovernanceWriteInvalidator
{
    private readonly object _gate = new();
    private readonly List<(TenantId? Tenant, bool InvalidateAccessProfiles)> _wideCalls = [];

    public bool ThrowOnInvalidate { get; set; }

    public IReadOnlyList<(TenantId? Tenant, bool InvalidateAccessProfiles)> WideCalls
    {
        get
        {
            lock (_gate)
            {
                return _wideCalls.ToArray();
            }
        }
    }

    public Task InvalidateTablesAsync(TenantId? tenant, IEnumerable<TableIdentifier> tables, CatalogVersion? catalogVersion = null, Action<string>? metadataInvalidator = null, CancellationToken ct = default) =>
        Task.CompletedTask;

    public Task InvalidateWideAsync(TenantId? tenant, CatalogVersion? catalogVersion = null, long governanceEpoch = 0, Guid? tableId = null, DateTimeOffset? occurredAtUtc = null, bool invalidateAccessProfiles = false, CancellationToken ct = default)
    {
        lock (_gate)
        {
            _wideCalls.Add((tenant, invalidateAccessProfiles));
        }

        return ThrowOnInvalidate ? throw new InvalidOperationException("invalidation down") : Task.CompletedTask;
    }

    public Task PublishCatalogChangedAsync(CatalogVersion version, CancellationToken ct = default) => Task.CompletedTask;
}
