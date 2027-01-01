using System.Globalization;
using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>
/// The expected answer, computed from the generated rows and the generated policy alone. It is deliberately naive and shares no code with the
/// product: it filters, masks, sorts and pages the rows with LINQ.
/// </summary>
/// <param name="foldText">The database of the source compares text without case and trailing spaces.</param>
/// <param name="scopesInMemory">
/// Row scopes on text are read as the gateway reads them where it filters rows itself: 'equal' is exact and 'not equal' ignores case and trailing
/// spaces. Not the expected answer, only what <see cref="KnownDifferences"/> needs to recognise one.
/// </param>
public sealed class EnforcementOracle(bool foldText, bool scopesInMemory = false)
{
    /// <summary>Prefix of an expected pseudonym: the harness has no key, so the comparison only checks that the clear value after the mark is not shown.</summary>
    public const string TokenMark = "\u0001token:";

    public bool Holds(Atom atom, FactRow row)
    {
        var value = row[atom.Column];
        if (atom.Op == Op.IsNull)
        {
            return value is null;
        }

        return value is not null && atom.Op switch
        {
            Op.Eq => Compare(atom.Column, value, atom.Values[0]) == 0,
            Op.Ne => Compare(atom.Column, value, atom.Values[0]) != 0,
            Op.Lt => Compare(atom.Column, value, atom.Values[0]) < 0,
            Op.Ge => Compare(atom.Column, value, atom.Values[0]) >= 0,
            Op.In => atom.Values.Any(v => Compare(atom.Column, value, v) == 0),
            _ => throw new InvalidOperationException(atom.Op.ToString()),
        };
    }

    public bool Covers(FactGrant grant, FactRow row) =>
        grant.Scope.All(a => ScopeHolds(a, row)) && (!grant.Policy || PolicyKeys.Cats.Contains(row["cat"]!));

    private bool ScopeHolds(Atom atom, FactRow row) =>
        (scopesInMemory && Facts.Column(atom.Column).Type == FactType.Text ? new EnforcementOracle(foldText: atom.Op == Op.Ne) : this).Holds(atom, row);

    public bool RowVisible(FactPolicy policy, FactRow row) =>
        Fits(policy) && policy.Grants.Any(g => Covers(g, row)) && (policy.Hard == HardPolicy.None || PolicyKeys.Cats.Contains(row["cat"]!));

    /// <summary>One scope value that cannot be compared with its column denies the table.</summary>
    private static bool Fits(FactPolicy policy) => policy.Grants.SelectMany(g => g.Scope).All(a => a.Fits);

    /// <summary>The level of one cell: the highest level of the grants that cover the row; a denied column is hidden in every row.</summary>
    public CellLevel Level(FactPolicy policy, FactRow row, string column) =>
        policy.DeniedColumns.Contains(column) ? CellLevel.Hidden : policy.Grants.Where(g => Covers(g, row)).Select(g => g.Level(column)).DefaultIfEmpty(CellLevel.Hidden).Max();

    /// <summary>The highest level the caller has on a column in any row.</summary>
    public static CellLevel BestLevel(FactPolicy policy, string column) =>
        policy.DeniedColumns.Contains(column) || policy.Grants.Count == 0 ? CellLevel.Hidden : policy.Grants.Max(g => g.Level(column));

    /// <summary>
    /// True when the column is clear in every row the caller can see, because every grant clears it or a grant without a scope does: only then may
    /// it decide which rows are returned and in which order.
    /// </summary>
    public static bool ClearInEveryRow(FactPolicy policy, string column) =>
        ClearInEveryGrant(policy, column) || (!policy.DeniedColumns.Contains(column) && policy.Grants.Any(g => g is { Scope.Count: 0, Policy: false } && g.Level(column) == CellLevel.Clear));

    public static bool ClearInEveryGrant(FactPolicy policy, string column) =>
        !policy.DeniedColumns.Contains(column) && policy.Grants.Count > 0 && policy.Grants.All(g => g.Level(column) == CellLevel.Clear);

    public static IReadOnlyList<string> VisibleColumns(FactPolicy policy) =>
        Facts.Columns.Select(c => c.Name).Where(c => BestLevel(policy, c) != CellLevel.Hidden).ToList();

    public string? Cell(FactPolicy policy, FactRow row, string column, string table = Facts.Table)
    {
        var value = row[column];
        switch (Level(policy, row, column))
        {
            case CellLevel.Hidden:
                return null;
            case CellLevel.Clear:
                return value;
            default:
                var mask = MaskOf(column, table);
                return mask.Mask == MaskFunction.Redact ? Facts.Redacted : value is null ? null : mask.Keyed ? TokenMark + value : mask.Masked!(value);
        }
    }

    /// <summary>A column without a mask of its own that a grant only shows masked is redacted: a constant for text, NULL for every other type.</summary>
    private static FactColumn MaskOf(string name, string table) => Facts.Column(name) is { Protected: false } plain
        ? plain with { Mask = plain.Type == FactType.Text ? MaskFunction.Redact : MaskFunction.Nullify, Masked = static _ => null }
        : Facts.ColumnsOf(table).Single(c => c.Name == name);

    /// <summary>The expected answer of a request for rows or groups. <paramref name="protectGroups"/>: the channel withholds small groups.</summary>
    public Observation Expected(EnforcementCase c, IReadOnlyList<FactRow> rows, bool protectGroups)
    {
        var (policy, request) = (c.Policy, c.Request);
        if (policy.Grants.Count == 0 || !Fits(policy))
        {
            return Observation.Refused(RefusalKind.AccessDenied, null);
        }

        if (request.Table == Facts.KeyedTable && request.Filter.All(a => a.Column != "region"))
        {
            return Observation.Refused(RefusalKind.RequiredFilter, null);
        }

        var used = request.UsedColumns;
        if (used.Concat(request.Columns ?? []).Any(column => BestLevel(policy, column) == CellLevel.Hidden))
        {
            return Observation.Refused(RefusalKind.HiddenColumn, null);
        }

        if (used.Any(column => !ClearInEveryRow(policy, column)))
        {
            return Observation.Refused(RefusalKind.MaskedColumn, null);
        }

        if (protectGroups && request.Filter.Any(a => a.Op == Op.Ne && a.Column != request.GroupBy))
        {
            // Leaving out single rows by "not equal" and comparing the totals would undo the minimum size of a group.
            return Observation.Refused(RefusalKind.NegatedFilter, null);
        }

        var visible = rows.Where(r => RowVisible(policy, r) && request.Filter.All(a => Holds(a, r))).ToList();
        if (request.GroupBy is { } key)
        {
            var tied = false;
            var groups = visible.GroupBy(r => r[key]).OrderByDescending(g => g.Count()).ToList();
            if (protectGroups)
            {
                // Groups below the minimum are withheld, and with them the smallest remaining one.
                var kept = groups.Where(g => g.Count() >= Facts.DefaultMinGroupSize).ToList();
                tied = kept.Count < groups.Count && kept.Count > 1 && kept[^1].Count() == kept[^2].Count();
                groups = kept.Count == groups.Count ? groups : kept.SkipLast(1).ToList();
            }

            return new Observation([.. groups.Select(g => (IReadOnlyDictionary<string, string?>)new Dictionary<string, string?>
            {
                [key] = g.Key,
                ["n"] = Canon.Number(g.Count()),
                ["total"] = g.All(r => r["amount"] is null) ? null : Canon.Number(g.Sum(r => r["amount"] is { } a ? decimal.Parse(a, CultureInfo.InvariantCulture) : 0m)),
            })], Tied: tied);
        }

        // Only the key gives an order without ties and NULLs, so only it is compared as an order (see EnforcementComparer).
        var ordered = request is { OrderBy: "id", Descending: true } ? visible.OrderByDescending(r => r.Id) : visible.OrderBy(r => r.Id);

        var page = ordered.Skip(request.Offset).Take(request.Limit ?? int.MaxValue);
        var columns = request.Columns ?? VisibleColumns(policy);
        return new Observation([.. page.Select(r => (IReadOnlyDictionary<string, string?>)columns.ToDictionary(column => column, column => Cell(policy, r, column, request.Table), StringComparer.Ordinal))]);
    }

    /// <summary>
    /// The keys an answer may have when the channel runs the filter of <paramref name="c"/> on what the caller may see of the cells instead of
    /// refusing it; null when that is not defined (groups, pages, a filter that asks for NULL, and a pseudonym). <paramref name="exactFilter"/>: the filter runs over staged data,
    /// which compares text exactly whatever the source does.
    /// </summary>
    public IReadOnlySet<string>? KeysOverShownValues(EnforcementCase c, IReadOnlyList<FactRow> rows, bool exactFilter = false)
    {
        var request = c.Request;
        if (request.GroupBy is not null || request.Limit is not null || request.Offset > 0 || request.Filter.Any(a => a.Op == Op.IsNull || Facts.Column(a.Column).Keyed))
        {
            return null;
        }

        var filter = exactFilter ? new EnforcementOracle(foldText: false) : this;
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in rows.Where(r => RowVisible(c.Policy, r)))
        {
            var shown = new FactRow(Facts.Columns.ToDictionary(column => column.Name, column => row[column.Name] is null ? null : Cell(c.Policy, row, column.Name, request.Table)));
            if (request.Filter.All(a => filter.Holds(a, shown)))
            {
                keys.Add(row["id"]!);
            }
        }

        return keys;
    }

    private int Compare(string column, string left, string right) => Facts.Column(column).Type switch
    {
        FactType.Whole or FactType.Number => decimal.Parse(left, CultureInfo.InvariantCulture).CompareTo(decimal.Parse(right, CultureInfo.InvariantCulture)),
        FactType.Text when foldText => string.Compare(left.TrimEnd(), right.TrimEnd(), StringComparison.OrdinalIgnoreCase),
        _ => string.CompareOrdinal(left, right),
    };
}
