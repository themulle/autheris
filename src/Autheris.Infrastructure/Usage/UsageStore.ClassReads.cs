namespace Autheris.Infrastructure.Usage;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Protection;
using Autheris.Infrastructure.Persistence;

/// <summary>The counts of reads that only the protection class allows; they are series of <c>USAGE_GRANT_DAILY</c> like those of a grant.</summary>
internal static partial class UsageStore
{
    // One row per series in USAGE_GRANT_REF: the daily rows are then found by the index on (grant_id, day), not by a scan of every grant.
    private const string ClassReadSums =
        "CAST(SUM(gd.accesses) AS BIGINT), MAX(gd.day) FROM USAGE_GRANT_DAILY gd WHERE gd.day >= @from_day AND gd.grant_id IN (SELECT r.grant_id FROM USAGE_GRANT_REF r WHERE r.grant_id LIKE '" +
        ProtectionClassReads.IdPrefix + "%')";

    /// <summary>The counts per table and series, or per series over all tables when <paramref name="tableIds"/> is null.</summary>
    public static async Task<IReadOnlyList<ClassReadCount>> GetClassReadsAsync(
        IGovernanceDbSession repo, IReadOnlyCollection<string>? tableIds, DateOnly fromUtc, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(tableIds?.Count ?? 0, MaxPageSize, nameof(tableIds));
        var rows = new List<ClassReadCount>();
        if (tableIds is { Count: 0 })
        {
            return rows;
        }

        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        using var cmd = conn.CreateCommand();
        AddDate(cmd, "@from_day", fromUtc);
        var names = new List<string>();
        foreach (var id in tableIds ?? [])
        {
            names.Add("@t" + names.Count.ToString(CultureInfo.InvariantCulture));
            cmd.AddBound(names[^1], id.ToLowerInvariant());
        }

        cmd.CommandText = tableIds is null
            ? "SELECT '', gd.grant_id, " + ClassReadSums + " GROUP BY gd.grant_id"
            : "SELECT gd.table_id, gd.grant_id, " + ClassReadSums + " AND LOWER(gd.table_id) IN (" + string.Join(",", names) + ") GROUP BY gd.table_id, gd.grant_id";
        await using var reader = await repo.ExecuteReaderAsync(cmd, "Usage.ClassReads", ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new ClassReadCount(reader.GetString(0), reader.GetString(1), reader.GetInt64(2), ReadDate(reader, 3)));
        }

        return rows;
    }
}
