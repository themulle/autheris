namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public enum DiscoverySurface
{
    Rest = 0,
    GraphQl = 1,
    Mcp = 2,
    Search = 3
}

/// <param name="Access">Issue #798: only objects in this caller access state; applied before the total and paging. Null: no filter.</param>
/// <param name="IncludeProcedures">False for callers that list registered procedures themselves (MCP): no procedure is resolved or counted.</param>
public sealed record DiscoveryQuery(
    string? Domain = null,
    string? Schema = null,
    string? Search = null,
    string? Tag = null,
    string? Language = null,
    int First = 50,
    int After = 0,
    DiscoverySurface Surface = DiscoverySurface.Rest,
    DiscoveryAccessState? Access = null,
    bool IncludeProcedures = true);

/// <param name="Access">Issue #804: only objects in this caller access state; applied before ranking and the limit. Null: no filter.</param>
public sealed record DiscoverySearchOptions(
    string? Domain = null,
    int Limit = 25,
    string? Mode = null,
    string? Language = null,
    DiscoverySurface Surface = DiscoverySurface.Rest,
    DiscoveryAccessState? Access = null)
{
    /// <summary>One result per logical table, with the other copies the caller may discover listed on it. For callers that show the copies.</summary>
    public bool GroupCopies { get; init; }
}

public sealed record DiscoveryPage(
    IReadOnlyList<DiscoveryObject> Items,
    int TotalCount,
    bool HasNextPage);

public sealed record DiscoveryKeysetQuery(
    string? Domain = null,
    string? Schema = null,
    DiscoveryObjectKind? Kind = null,
    string? Tag = null,
    string? ProtectionClass = null,
    string? Search = null,
    string? Language = null,
    DiscoveryAccessState? Access = null,
    string? AfterKey = null,
    int First = 50,
    DiscoverySurface Surface = DiscoverySurface.Rest,
    Func<TableMetadata, bool>? MetadataPredicate = null,
    Func<DiscoveryObject, bool>? ProjectedPredicate = null,
    bool CountTotal = true,
    IReadOnlyList<string>? AppliedFilterNames = null,
    string? Mode = null,
    bool OrderByRelevance = false);

[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1720:Identifier contains type name", Justification = "Catalog discovery keyset item contract uses Object for the projected discovery object.")]
public sealed record DiscoveryKeysetItem(
    DiscoveryObject Object,
    TableMetadata Table,
    EffectiveProtection? Protection = null);

public sealed record DiscoveryKeysetPage(
    IReadOnlyList<DiscoveryKeysetItem> Items,
    int? TotalCount,
    string? NextKey);

public sealed record DiscoverySchemaFacet(string Schema, int Count);

public sealed record DiscoveryDomainFacet(string Domain, int Count, IReadOnlyList<DiscoverySchemaFacet> Schemas);

public sealed record DiscoveryFacets(int TotalCount, IReadOnlyList<DiscoveryDomainFacet> Domains);

public enum DiscoveryFailureKind
{
    Unauthenticated = 0,
    Forbidden = 1,
    RateLimited = 2,
    InvalidQuery = 3
}

public sealed class DiscoveryStatusException : Exception
{
    public DiscoveryStatusException(
        DiscoveryFailureKind kind,
        string code,
        string message,
        int? retryAfterSeconds = null)
        : base(message)
    {
        Kind = kind;
        Code = code;
        RetryAfterSeconds = retryAfterSeconds;
    }

    public DiscoveryFailureKind Kind { get; }
    public string Code { get; }
    public int? RetryAfterSeconds { get; }
}

public interface IDiscoveryService
{
    ValueTask<DiscoveryPage> ListAsync(DiscoveryQuery query, CatalogCaller caller, CancellationToken ct = default);
    ValueTask<DiscoveryKeysetPage> ListKeysetAsync(DiscoveryKeysetQuery query, CatalogCaller caller, CancellationToken ct = default);
    ValueTask<DiscoveryFacets> FacetsAsync(DiscoveryAccessState? access, CatalogCaller caller, CancellationToken ct = default);

    ValueTask<DiscoveryFacets> FacetsAsync(
        DiscoveryAccessState? access,
        string? search,
        string? mode,
        string? language,
        CatalogCaller caller,
        CancellationToken ct = default)
        => string.IsNullOrWhiteSpace(search)
            ? FacetsAsync(access, caller, ct)
            : throw new NotSupportedException("Search-filtered facets are not supported by this discovery service.");
    ValueTask<DiscoveryObject?> GetAsync(TableIdentifier id, CatalogCaller caller, CancellationToken ct = default);
    ValueTask<IReadOnlyList<DiscoveryObject>> SearchAsync(string text, DiscoverySearchOptions options, CatalogCaller caller, CancellationToken ct = default);

    /// <summary>
    /// The subset of <paramref name="candidates"/> the caller may discover (consent, container visibility, hidden flag).
    /// Fails closed: the default implementation returns an empty set.
    /// </summary>
    ValueTask<IReadOnlySet<TableIdentifier>> FilterDiscoverableAsync(
        IReadOnlyCollection<TableIdentifier> candidates,
        CatalogCaller caller,
        CancellationToken ct = default)
        => ValueTask.FromResult<IReadOnlySet<TableIdentifier>>(new HashSet<TableIdentifier>());

    /// <summary>
    /// The column names the caller sees on each of the <paramref name="candidates"/> the caller may discover: columns in state Clear or
    /// Masked only, without hidden columns unless the caller may view them. A candidate that is not discoverable is absent.
    /// Fails closed: the default implementation returns an empty dictionary.
    /// </summary>
    ValueTask<IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>> ResolveVisibleColumnsAsync(
        IReadOnlyCollection<TableIdentifier> candidates,
        CatalogCaller caller,
        CancellationToken ct = default)
        => ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>>(
            new Dictionary<TableIdentifier, IReadOnlySet<string>>());
}
