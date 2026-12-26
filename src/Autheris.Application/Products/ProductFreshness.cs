namespace Autheris.Application.Products;

using System;
using Autheris.Domain.Model;

public enum ProductFreshnessState { Fresh, Stale, TooStale, NotLoaded }

/// <summary>Age rules of a stage-1 result: <c>onDemand</c> ttl, <c>live</c> minimum freshness window, the optional <c>MaxStaleness</c> and the stale marker of a failed load.</summary>
public static class ProductFreshness
{
    /// <summary>Minimum freshness window during which consecutive <c>live</c> reads share the active materialization.</summary>
    public static readonly TimeSpan LiveMinFreshnessWindow = TimeSpan.FromSeconds(5);

    /// <summary>How long after its ttl an <c>onDemand</c> result without <c>MaxStaleness</c> is served, marked stale, as the fallback of a failed reload.</summary>
    public static readonly TimeSpan FallbackRetention = TimeSpan.FromMinutes(15);

    /// <summary>
    /// The same for a <c>live</c> result. Its readers expect current rows, so it only bridges a short interruption of the source; a product
    /// that may answer with older rows sets <c>MaxStaleness</c>.
    /// </summary>
    public static readonly TimeSpan LiveFallbackRetention = TimeSpan.FromMinutes(1);

    /// <summary>
    /// When a result loaded at <paramref name="loadedAt"/> is no longer served and the cache may drop it. Null for <c>schedule</c> without
    /// <c>MaxStaleness</c>, whose result is served until the next load.
    /// </summary>
    internal static DateTimeOffset? ServedUntil(LoadSettings load, DateTimeOffset loadedAt)
    {
        ArgumentNullException.ThrowIfNull(load);
        return load switch
        {
            { MaxStalenessMinutes: { } max } => loadedAt + TimeSpan.FromMinutes(max),
            { Mode: LoadMode.Live } => loadedAt + LiveMinFreshnessWindow + LiveFallbackRetention,
            { Mode: LoadMode.OnDemand } => loadedAt + TimeSpan.FromMinutes(load.TtlMinutes) + FallbackRetention,
            _ => null
        };
    }

    /// <summary>
    /// When the cache may drop a result loaded at <paramref name="loadedAt"/>: once it is never served again. Null for <c>schedule</c>, whose
    /// result stays until the next load.
    /// </summary>
    public static DateTimeOffset? RetainUntil(LoadSettings load, DateTimeOffset loadedAt)
    {
        ArgumentNullException.ThrowIfNull(load);
        return load.Mode == LoadMode.Schedule ? null : ServedUntil(load, loadedAt);
    }

    /// <summary>
    /// <c>NotLoaded</c> without a result; <c>TooStale</c> when the last successful load is older than <c>MaxStaleness</c>, or without it than the
    /// fallback time of its mode (reads are denied with <c>PRODUCT_STALE</c>); <c>Stale</c> when the product is marked stale, the ttl of an <c>onDemand</c> result has passed,
    /// or a <c>live</c> result is older than <see cref="LiveMinFreshnessWindow"/>; otherwise <c>Fresh</c>. A <c>schedule</c> result without <c>MaxStaleness</c> is served, marked stale, until the next load.
    /// </summary>
    public static ProductFreshnessState Evaluate(DataProduct product, DateTimeOffset? loadedAt, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(product);
        if (loadedAt is not { } at)
        {
            return ProductFreshnessState.NotLoaded;
        }

        var age = now - at;
        if (ServedUntil(product.Load, at) is { } until && now > until)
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
    /// <c>onDemand</c> product is always exposed, because only a read loads it again; that read never returns a result that is too stale.
    /// </summary>
    public static bool IsExposable(DataProduct product, DateTimeOffset? loadedAt, DateTimeOffset now) =>
        product.Status switch
        {
            DataProductStatus.Active => true,
            DataProductStatus.Stale => product.Load.Mode != LoadMode.Schedule || Evaluate(product, loadedAt, now) != ProductFreshnessState.TooStale,
            _ => false
        };
}
