namespace Autheris.Domain.Caching.TableCache;

using System;
using System.Collections.Generic;

/// <summary>
/// Result of evaluating query routing against the table cache catalog.
/// </summary>
public sealed record TableCacheRoutingDecision(
    bool IsCached,
    bool CanSatisfyFully,
    string? InternalStorageTarget,
    TableCacheEntryMetadata? Metadata,
    IReadOnlyList<string>? MissingColumns = null,
    string? FallbackReason = null)
{
    /// <summary>The load time of the rows when they are older than the target allows (the fallback of a failed or missing reload); null for current rows.</summary>
    public DateTimeOffset? StaleAsOf { get; init; }
}
