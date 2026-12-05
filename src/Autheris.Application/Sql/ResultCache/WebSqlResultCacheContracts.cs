namespace Autheris.Application.Sql.ResultCache;

using System;

/// <summary>How a request wants to use the WebSQL result cache.</summary>
public enum WebSqlResultCacheMode
{
    /// <summary>Look the result up and store a complete result on a miss.</summary>
    Default = 0,

    /// <summary>Skip the lookup, re-execute and replace the caller's own entry.</summary>
    Bypass = 1
}

/// <summary>What the cache did for one request.</summary>
public enum WebSqlResultCacheStatus
{
    Hit,
    Miss,
    Store,
    Bypass,
    Ineligible
}

/// <summary>Outcome of the cache decision of one request. <paramref name="Reason"/> is one of <see cref="WebSqlResultCacheReasons"/>.</summary>
public sealed record WebSqlResultCacheOutcome(WebSqlResultCacheStatus Status, int? AgeSeconds = null, string? Reason = null);

/// <summary>
/// Marks a governed query as a participant of the WebSQL result cache. <paramref name="Format"/> is the output format
/// (<c>json</c> or <c>parquet</c>); <paramref name="OnOutcome"/> receives the outcome once it is known.
/// </summary>
public sealed record WebSqlResultCacheRequest(
    WebSqlResultCacheMode Mode,
    string Format,
    Action<WebSqlResultCacheOutcome>? OnOutcome,
    int? MaxAgeSeconds = null,
    bool Store = true)
{
    /// <summary>Effective maximum age requested by the caller in seconds; <c>0</c> when <see cref="Mode"/> is <see cref="WebSqlResultCacheMode.Bypass"/>.</summary>
    public int? EffectiveMaxAgeSeconds => Mode == WebSqlResultCacheMode.Bypass ? 0 : MaxAgeSeconds;

    internal bool IsBypassBehavior => EffectiveMaxAgeSeconds == 0 && Store;

    internal TimeSpan? ResolveEffectiveMaxAge(TimeSpan sourceTtl)
    {
        if (EffectiveMaxAgeSeconds is not { } seconds)
        {
            return null;
        }

        var requested = TimeSpan.FromSeconds(seconds);
        return requested < sourceTtl ? requested : sourceTtl;
    }
}
