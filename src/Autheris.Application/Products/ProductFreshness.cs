namespace Autheris.Application.Products;

using System;
using Autheris.Domain.Model;

public enum ProductFreshnessState { Fresh, Stale, TooStale, NotLoaded }

/// <summary>Age rules of a stage-1 result: <c>onDemand</c> ttl, <c>live</c> minimum freshness window, the optional <c>MaxStaleness</c> and the stale marker of a failed load.</summary>
public static class ProductFreshness
{
    /// <summary>Minimum freshness window during which consecutive <c>live</c> reads share the active materialization.</summary>
    public static readonly TimeSpan LiveMinFreshnessWindow = TimeSpan.FromSeconds(5);

    /// <summary>How long after its ttl a <c>live</c> or <c>onDemand</c> result without <c>MaxStaleness</c> stays cached as the fallback of a failed reload.</summary>
    public static readonly TimeSpan FallbackRetention = TimeSpan.FromMinutes(15);

    /// <summary>
    /// When the cache may drop a result loaded at <paramref name="loadedAt"/>: once it is never served again. Null for <c>schedule</c>, whose
    /// result is served until the next load.
    /// </summary>
    public static DateTimeOffset? RetainUntil(LoadSettings load, DateTimeOffset loadedAt)
    {
        ArgumentNullException.ThrowIfNull(load);
        if (load.Mode == LoadMode.Schedule)
        {
            return null;
        }

        var ttl = load.Mode == LoadMode.Live ? LiveMinFreshnessWindow : TimeSpan.FromMinutes(load.TtlMinutes);
        return loadedAt + (load.MaxStalenessMinutes is { } max ? TimeSpan.FromMinutes(max) : ttl + FallbackRetention);
    }

    /// <summary>
    /// <c>NotLoaded</c> without a result; <c>TooStale</c> when <c>MaxStaleness</c> is set and the last successful load is older (reads are
    /// denied with <c>PRODUCT_STALE</c>); <c>Stale</c> when the product is marked stale, the ttl of an <c>onDemand</c> result has passed,
    /// or a <c>live</c> result is older than <see cref="LiveMinFreshnessWindow"/>; otherwise <c>Fresh</c>. Without <c>MaxStaleness</c> the last result is served, marked stale.
    /// </summary>
    public static ProductFreshnessState Evaluate(DataProduct product, DateTimeOffset? loadedAt, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(product);
        if (loadedAt is not { } at)
        {
            return ProductFreshnessState.NotLoaded;
        }

        var age = now - at;
        if (product.Load.MaxStalenessMinutes is { } max && age > TimeSpan.FromMinutes(max))
        {
            return ProductFreshnessState.TooStale;
        }

        var ttlPassed = product.Load.Mode switch
        {
            LoadMode.OnDemand => age > TimeSpan.FromMinutes(product.Load.TtlMinutes),
            LoadMode.Live => age >= LiveMinFreshnessWindow,
            _ => false
        };
        return product.Status == DataProductStatus.Stale || ttlPassed ? ProductFreshnessState.Stale : ProductFreshnessState.Fresh;
    }

    /// <summary>
    /// True when a product may be exposed as a catalog object: active, or stale and within <c>MaxStaleness</c>. A stale <c>live</c> or
    /// <c>onDemand</c> product is always exposed, because only a read loads it again; that read never returns a result beyond <c>MaxStaleness</c>.
    /// </summary>
    public static bool IsExposable(DataProduct product, DateTimeOffset? loadedAt, DateTimeOffset now) =>
        product.Status switch
        {
            DataProductStatus.Active => true,
            DataProductStatus.Stale => product.Load.Mode != LoadMode.Schedule || Evaluate(product, loadedAt, now) != ProductFreshnessState.TooStale,
            _ => false
        };
}
