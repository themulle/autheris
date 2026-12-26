using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;

namespace Autheris.Application.Common.Interfaces;

public interface IConsentCacheService
{
    Task<TableAccessDecision?> GetCachedDecisionAsync(Sid userSid, TableIdentifier table, string? contextHash = null, CancellationToken ct = default);

    Task<IReadOnlyDictionary<TableIdentifier, TableAccessDecision?>> GetCachedDecisionsAsync(
        Sid userSid,
        IReadOnlyList<TableIdentifier> tables,
        string? contextHash = null,
        CancellationToken ct = default);

    Task SetCachedDecisionAsync(Sid userSid, TableIdentifier table, TableAccessDecision decision, TimeSpan ttl, string? contextHash = null, CancellationToken ct = default);

    /// <summary>
    /// RR-L4-06: Captures the cache state that a decision about to be computed for <paramref name="table"/> depends on (table
    /// epoch, invalidation generations, catalog version). Must be taken <b>before</b> consents are loaded from the governance
    /// store and passed to the compare-and-set overload of <c>SetCachedDecisionAsync</c>. Returns <c>null</c> when the
    /// implementation does not support snapshots.
    /// </summary>
    Task<ConsentCacheLoadSnapshot?> GetLoadSnapshotAsync(TableIdentifier table, CancellationToken ct = default)
        => Task.FromResult<ConsentCacheLoadSnapshot?>(null);

    /// <summary>
    /// RR-L4-06: Compare-and-set variant. The decision is cached only if nothing in <paramref name="snapshot"/> moved while the
    /// consents were loaded, and the entry carries the captured state; a revocation that happened between loading and caching
    /// therefore never gets "laundered" into a current-looking cache entry. A null snapshot caches unconditionally.
    /// </summary>
    Task SetCachedDecisionAsync(Sid userSid, TableIdentifier table, TableAccessDecision decision, TimeSpan ttl, string? contextHash, ConsentCacheLoadSnapshot? snapshot, CancellationToken ct = default)
        => SetCachedDecisionAsync(userSid, table, decision, ttl, contextHash, ct);

    Task ClearL1CacheAsync(CancellationToken ct = default);

    public static string ComputeSubjectContextHash(
        IReadOnlySet<Sid>? groupSids,
        IReadOnlySet<string>? roles,
        IReadOnlySet<string>? scopes = null,
        IReadOnlySet<Sid>? allUserSids = null)
    {
        var groups = groupSids != null && groupSids.Count > 0
            ? string.Join(";", groupSids.Select(s => NormalizeSubject(s.Value)).OrderBy(s => s, StringComparer.Ordinal))
            : string.Empty;
        var r = roles != null && roles.Count > 0
            ? string.Join(";", roles.Select(x => x.ToUpperInvariant()).OrderBy(x => x, StringComparer.Ordinal))
            : string.Empty;
        var scp = scopes != null && scopes.Count > 0
            ? string.Join(";", scopes.Select(x => x.ToUpperInvariant()).OrderBy(x => x, StringComparer.Ordinal))
            : string.Empty;
        var altSids = allUserSids != null && allUserSids.Count > 0
            ? string.Join(
                ";",
                allUserSids
                    .Where(static s => !string.IsNullOrWhiteSpace(s.Value))
                    .Select(static s => NormalizeSubject(s.Value))
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(static s => s, StringComparer.Ordinal))
            : string.Empty;
        if (string.IsNullOrEmpty(groups) && string.IsNullOrEmpty(r) && string.IsNullOrEmpty(scp) && string.IsNullOrEmpty(altSids))
        {
            return "default";
        }

        var raw = string.IsNullOrEmpty(altSids)
            ? $"{groups}|{r}|{scp}"
            : $"{groups}|{r}|{scp}|{altSids}";
        var bytes = Encoding.UTF8.GetBytes(raw);
        return Convert.ToHexString(SHA256.HashData(bytes))[..16];
    }

    /// <summary>A subject as part of a cache key: only Windows SIDs and GUIDs are the same in another case, every other subject is compared as it is.</summary>
    public static string NormalizeSubject(string value)
    {
        var normalized = SidFormat.IsCanonicalIgnoreCase(value) || Guid.TryParse(value, out _)
            ? value.ToUpperInvariant()
            : value;
        return Uri.EscapeDataString(normalized);
    }
}

/// <summary>
/// The consent decision cache state captured before consents are loaded (see <see cref="IConsentCacheService.GetLoadSnapshotAsync"/>).
/// </summary>
/// <param name="Epoch">The table's invalidation epoch.</param>
/// <param name="LocalGlobalGeneration">The node-local global invalidation generation.</param>
/// <param name="LocalTenantGeneration">Not set by the cache (always 0).</param>
/// <param name="ClusterGlobalGeneration">The cluster-wide global invalidation generation.</param>
/// <param name="ClusterTenantGeneration">Not set by the cache (always 0).</param>
/// <param name="ClusterGenerationsKnown">False when the cluster generations could not be read; the decision is then not shared.</param>
/// <param name="Catalog">The catalog version, when the cache keys decisions by catalog version.</param>
/// <param name="IsDelegatedSource">Whether the decision targets a delegated (OBO) source that gets zero epoch staleness budget.</param>
public readonly record struct ConsentCacheLoadSnapshot(
    long Epoch,
    long LocalGlobalGeneration = 0,
    long LocalTenantGeneration = 0,
    long ClusterGlobalGeneration = 0,
    long ClusterTenantGeneration = 0,
    bool ClusterGenerationsKnown = true,
    Autheris.Application.Catalog.CatalogVersion? Catalog = null,
    bool IsDelegatedSource = false);
