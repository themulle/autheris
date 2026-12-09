using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Domain.Common;

namespace Autheris.Tests.Unit.TestDoubles;

/// <summary>
/// A discovery service that answers only <see cref="IDiscoveryService.FilterDiscoverableAsync"/>: a candidate is discoverable when
/// <paramref name="isDiscoverable"/> says so. Records the callers it was asked for.
/// </summary>
internal sealed class DiscoverableObjectsDiscoveryService(Func<TableIdentifier, bool> isDiscoverable) : IDiscoveryService
{
    public static DiscoverableObjectsDiscoveryService All() => new(static _ => true);

    public List<CatalogCaller> Callers { get; } = [];

    public ValueTask<IReadOnlySet<TableIdentifier>> FilterDiscoverableAsync(
        IReadOnlyCollection<TableIdentifier> candidates, CatalogCaller caller, CancellationToken ct = default)
    {
        Callers.Add(caller);
        return ValueTask.FromResult<IReadOnlySet<TableIdentifier>>(candidates.Where(isDiscoverable).ToHashSet());
    }

    public ValueTask<DiscoveryPage> ListAsync(DiscoveryQuery query, CatalogCaller caller, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public ValueTask<DiscoveryKeysetPage> ListKeysetAsync(DiscoveryKeysetQuery query, CatalogCaller caller, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public ValueTask<DiscoveryFacets> FacetsAsync(DiscoveryAccessState? access, CatalogCaller caller, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public ValueTask<DiscoveryObject?> GetAsync(TableIdentifier id, CatalogCaller caller, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public ValueTask<IReadOnlyList<DiscoveryObject>> SearchAsync(string text, DiscoverySearchOptions options, CatalogCaller caller, CancellationToken ct = default) =>
        throw new NotSupportedException();
}
