namespace Autheris.Application.Policy.WriteGrants;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The one rule that decides whether a table is read by a row policy: a table that a policy reads must not be writable, because writing it
/// would change what the policy lets a caller see. The WebSQL write guard and <see cref="VirtualFilterRowPolicyDependencyIndex"/> both
/// compare through it.
/// </summary>
internal static class RowPolicyDependencyMatch
{
    /// <summary>True when <paramref name="target"/> is one of the <paramref name="read"/> tables (case-insensitive qualified name).</summary>
    public static bool ReadsTable(IEnumerable<TableIdentifier> read, TableIdentifier target)
    {
        var wanted = target.ToString();
        foreach (var table in read)
        {
            if (string.Equals(table.ToString(), wanted, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// The tables read by the row policies of the gateway, taken from the virtual filter snapshot: every active filter (a filter that is
/// bound by a profile, used as a grant row scope or a write-rule row filter reads its tables for every caller it applies to). A filter
/// whose tables cannot be determined counts as reading every table (fail closed), so a broken definition never opens a table for writes.
/// </summary>
public sealed class VirtualFilterRowPolicyDependencyIndex(IVirtualFilterSnapshotProvider snapshots) : IRowPolicyDependencyIndex
{
    private readonly IVirtualFilterSnapshotProvider _snapshots = snapshots ?? throw new ArgumentNullException(nameof(snapshots));

    // One computation per snapshot instance: the provider hands out the same instance until the generation changes.
    private readonly ConditionalWeakTable<VirtualFilterSnapshot, ReadSet> _cache = new();

    public async ValueTask<bool> IsPolicyDependencyAsync(TableIdentifier table, CancellationToken ct = default)
    {
        var snapshot = await _snapshots.GetAsync(ct).ConfigureAwait(false);
        var set = _cache.GetValue(snapshot, static s => ReadSet.Build(s));
        return set.ReadsEverything || RowPolicyDependencyMatch.ReadsTable(set.Tables, table);
    }

    private sealed class ReadSet
    {
        public bool ReadsEverything { get; private init; }

        public IReadOnlyList<TableIdentifier> Tables { get; private init; } = [];

        public static ReadSet Build(VirtualFilterSnapshot snapshot)
        {
            var tables = new List<TableIdentifier>();
            foreach (var filter in snapshot.Filters)
            {
                if (filter.Status != FilterApprovalStatus.Active)
                {
                    continue;
                }

                try
                {
                    tables.AddRange(ReadTables(filter));
                }
                catch (Exception)
                {
                    // Any failure to read the tables of a definition (the SQL parser reports syntax errors as cancellations too).
                    return new ReadSet { ReadsEverything = true };
                }
            }

            return new ReadSet { Tables = tables };
        }

        private static IEnumerable<TableIdentifier> ReadTables(VirtualFilter filter)
        {
            if (filter.Sql is not null)
            {
                return SqlFilterCompiler.ReferencedTables(filter);
            }

            if (filter.Structured is { } structured)
            {
                return structured.Joins.Select(static j => j.Table).Prepend(structured.From);
            }

            return [];
        }
    }
}
