namespace Autheris.Infrastructure.Usage;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Protection;
using Autheris.Infrastructure.Persistence;

/// <summary>The counts of reads that only the protection class allows; they are series of <c>USAGE_GRANT_DAILY</c> like those of a grant.</summary>
internal static partial class UsageStore
{
    // One row per series in USAGE_GRANT_REF: the daily rows of the class reads are found by the index on (grant_id, day), without those of the
    // grants. There is no index by table, so a query for some tables reads the class reads of all tables in the period.
    private const string ClassReadSums = "CAST(SUM(gd.accesses) AS BIGINT), MAX(gd.day) FROM USAGE_GRANT_DAILY gd ";
    private const string ClassReadWhere =
        " WHERE gd.day >= @from_day AND gd.grant_id IN (SELECT r.grant_id FROM USAGE_GRANT_REF r WHERE r.grant_id LIKE '" + ProtectionClassReads.IdPrefix + "%')";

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
        foreach (var id in tableIds?.Distinct(StringComparer.OrdinalIgnoreCase) ?? [])
        {
            var name = "@t" + names.Count.ToString(CultureInfo.InvariantCulture);
            names.Add("(LOWER(" + name + "))");
            cmd.AddBound(name, id);
        }

        // A join instead of a long IN list, which SQL Server compares value by value for every row.
        cmd.CommandText = tableIds is null
            ? "SELECT '', gd.grant_id, " + ClassReadSums + ClassReadWhere + " GROUP BY gd.grant_id"
            : "SELECT gd.table_id, gd.grant_id, " + ClassReadSums + "JOIN (VALUES " + string.Join(",", names) + ") w(id) ON w.id = LOWER(gd.table_id)"
                + ClassReadWhere + " GROUP BY gd.table_id, gd.grant_id";
        await using var reader = await repo.ExecuteReaderAsync(cmd, "Usage.ClassReads", ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new ClassReadCount(reader.GetString(0), reader.GetString(1), reader.GetInt64(2), ReadDate(reader, 3)));
        }

        return rows;
    }

    public static async Task<DateOnly?> GetFirstClassReadDayAsync(IGovernanceDbSession repo, CancellationToken ct)
    {
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT MIN(first_seen) FROM USAGE_GRANT_REF WHERE grant_id LIKE '" + ProtectionClassReads.IdPrefix + "%'";
        await using var reader = await repo.ExecuteReaderAsync(cmd, "Usage.FirstClassRead", ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) && !reader.IsDBNull(0) ? ReadDate(reader, 0) : null;
    }
}
