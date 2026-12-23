namespace Autheris.Application.Usage;

using System.Collections.Generic;
using Autheris.Domain.Common;

public sealed class UsageGenerationSnapshot
{
    public UsageGenerationSnapshot(
        IReadOnlyDictionary<UsageSeriesKey, UsageSeriesCounters> series,
        IReadOnlyDictionary<UsageGrantSeriesKey, UsageGrantSeriesCounters> grantSeries,
        IReadOnlyDictionary<string, IReadOnlyList<Sid>> groupSets,
        IReadOnlyDictionary<string, GrantRef> grantRefs)
    {
        Series = series;
        GrantSeries = grantSeries;
        GroupSets = groupSets;
        GrantRefs = grantRefs;
    }

    public IReadOnlyDictionary<UsageSeriesKey, UsageSeriesCounters> Series { get; }

    public IReadOnlyDictionary<UsageGrantSeriesKey, UsageGrantSeriesCounters> GrantSeries { get; }

    public IReadOnlyDictionary<string, IReadOnlyList<Sid>> GroupSets { get; }

    public IReadOnlyDictionary<string, GrantRef> GrantRefs { get; }

    /// <summary>Drops a series entry that was stored (or refused for good), so a retry of this snapshot hands back only what is left.</summary>
    public void Release(UsageSeriesKey key) => (Series as IDictionary<UsageSeriesKey, UsageSeriesCounters>)?.Remove(key);

    /// <inheritdoc cref="Release(UsageSeriesKey)"/>
    public void Release(UsageGrantSeriesKey key) => (GrantSeries as IDictionary<UsageGrantSeriesKey, UsageGrantSeriesCounters>)?.Remove(key);
}
