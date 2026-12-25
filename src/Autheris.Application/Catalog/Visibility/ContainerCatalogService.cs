using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Application.Catalog.Visibility;

/// <summary>A container tile: what a caller sees of a business domain or data product before any table is listed.</summary>
public sealed record ContainerTile(
    string Kind,
    Guid Id,
    string Name,
    string? Description,
    string? Contact,
    string Visibility,
    string AccessState);

/// <summary>Lists container tiles with the caller's catalog access state (<c>OPEN</c>, <c>GRANTED</c>, <c>PENDING</c>, <c>NONE</c>).</summary>
public interface IContainerCatalogService
{
    ValueTask<IReadOnlyList<ContainerTile>> ListAsync(
ClaimsPrincipal principal, ContainerKind? kind, int? limit, CancellationToken ct = default);

    /// <summary>
    /// One keyset page of the tiles the caller can see, ordered by name then id. <paramref name="afterKey"/> is the <see cref="ContainerTilePage.NextKey"/>
    /// of the previous page; the total counts the tiles that pass the same visibility and kind filter as the items.
    /// </summary>
    ValueTask<ContainerTilePage> ListPageAsync(
ClaimsPrincipal principal, ContainerKind? kind, string? afterKey, int limit, CancellationToken ct = default);

    ValueTask<ContainerTile?> GetAsync(
ClaimsPrincipal principal, ContainerKind kind, Guid id, CancellationToken ct = default);
}

/// <summary>A page of container tiles, the key to continue after (or <see langword="null"/> at the end) and the visible total.</summary>
public sealed record ContainerTilePage(IReadOnlyList<ContainerTile> Items, string? NextKey, int TotalCount);

public sealed class ContainerCatalogService(
    IContainerVisibilitySnapshotProvider snapshots,
    IConsentApprovalRepository approvals,
    int maxPageSize = ContainerCatalogService.DefaultMaxPageSize) : IContainerCatalogService
{
    public const int DefaultMaxPageSize = 500;
    private const int DefaultPageSize = 100;

    private readonly IContainerVisibilitySnapshotProvider _snapshots = snapshots ?? throw new ArgumentNullException(nameof(snapshots));
    private readonly int _maxPageSize = Math.Clamp(maxPageSize, 1, 5000);

    public async ValueTask<IReadOnlyList<ContainerTile>> ListAsync(
ClaimsPrincipal principal, ContainerKind? kind, int? limit, CancellationToken ct = default)
    {
        var page = Math.Clamp(limit ?? DefaultPageSize, 1, _maxPageSize);
        var snapshot = await _snapshots.GetAsync(principal, ct).ConfigureAwait(false);
        if (!snapshot.IsAvailable)
        {
            return [];
        }

        var pending = await PendingContainersAsync(principal, ct).ConfigureAwait(false);
        return snapshot.Containers.Values
            .Where(c => !c.IsSystemUnassigned && (kind is null || c.Container.Kind == kind))
            .OrderBy(static c => c.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static c => c.Container.Id)
            .Take(page)
            .Select(c => ToTile(c, snapshot, pending))
            .ToList();
    }

    public async ValueTask<ContainerTilePage> ListPageAsync(
ClaimsPrincipal principal, ContainerKind? kind, string? afterKey, int limit, CancellationToken ct = default)
    {
        var size = Math.Clamp(limit, 1, _maxPageSize);
        var snapshot = await _snapshots.GetAsync(principal, ct).ConfigureAwait(false);
        if (!snapshot.IsAvailable)
        {
            return new ContainerTilePage([], null, 0);
        }

        // The snapshot holds what this caller may see; the total counts exactly the rows that can be listed.
        var visible = snapshot.Containers.Values
            .Where(c => !c.IsSystemUnassigned && (kind is null || c.Container.Kind == kind))
            .Select(static c => (Key: OrderKey(c), Info: c))
            .OrderBy(static c => c.Key, StringComparer.Ordinal)
            .ToList();
        var window = visible
            .Where(c => afterKey is null || string.CompareOrdinal(c.Key, afterKey) > 0)
            .Take(size + 1)
            .ToList();
        var hasMore = window.Count > size;
        if (hasMore)
        {
            window.RemoveAt(size);
        }

        var pending = await PendingContainersAsync(principal, ct).ConfigureAwait(false);
        return new ContainerTilePage(
            [.. window.Select(c => ToTile(c.Info, snapshot, pending))],
            hasMore ? window[^1].Key : null,
            visible.Count);
    }

    private static string OrderKey(ContainerInfo info) =>
        info.Name.ToUpperInvariant() + "\u001f" + info.Container.Id.ToString("D");

    public async ValueTask<ContainerTile?> GetAsync(
ClaimsPrincipal principal, ContainerKind kind, Guid id, CancellationToken ct = default)
    {
        var snapshot = await _snapshots.GetAsync(principal, ct).ConfigureAwait(false);
        if (!snapshot.IsAvailable
            || !snapshot.Containers.TryGetValue(new ContainerRef(kind, id), out var info)
            || info.IsSystemUnassigned)
        {
            return null;
        }

        var pending = await PendingContainersAsync(principal, ct).ConfigureAwait(false);
        return ToTile(info, snapshot, pending);
    }

    private static ContainerTile ToTile(ContainerInfo info, ContainerVisibilitySnapshot snapshot, IReadOnlySet<ContainerRef> pending)
    {
        var state = snapshot.AccessState(info.Container);
        if (state == "NONE" && pending.Contains(info.Container))
        {
            state = "PENDING";
        }

        return new ContainerTile(
            info.Container.Kind == ContainerKind.Domain ? "domain" : "dataProduct",
            info.Container.Id,
            Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.SanitizeText(info.Name, Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.MaxDisplayNameRunes) ?? string.Empty,
            Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.SanitizeText(info.Description, Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.MaxDescriptionRunes),
            Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.SanitizeText(info.Contact, Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.MaxDisplayNameRunes),
            info.Visibility.ToCanonicalName(),
            state);
    }

    private async ValueTask<IReadOnlySet<ContainerRef>> PendingContainersAsync(ClaimsPrincipal principal, CancellationToken ct)
    {
        var result = new HashSet<ContainerRef>();
        if (principal.GetUserSid() is not { } user)
        {
            return result;
        }

        try
        {
            var requests = await approvals.GetRequestsByRequesterSidAsync(user, "PENDING", ct).ConfigureAwait(false);
            foreach (var request in requests)
            {
                if (request.RequestKind == ConsentRequestKind.Catalog
                    && request.ContainerKind is { } containerKind
                    && request.ContainerId is { } containerId)
                {
                    result.Add(new ContainerRef(containerKind, containerId));
                }
            }
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            // The pending marker is informational; without it the tile shows NONE (no access is implied).
        }

        return result;
    }
}
