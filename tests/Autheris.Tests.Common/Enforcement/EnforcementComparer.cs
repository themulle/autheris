using System.Collections.Concurrent;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>Compares an answer with the expected one. A row is found by its key, so a missing row, a foreign row and a wrong cell are different findings.</summary>
public static class EnforcementComparer
{
    /// <summary>Detail of a pseudonym that is always the same where it is computed, but not the one PostgreSQL computes.</summary>
    public const string OtherPseudonym = "another pseudonym than from PostgreSQL";

    /// <summary>Detail of a pseudonym that is another one because a second grant hides the column.</summary>
    public const string OtherPseudonymWithHidden = "another pseudonym than without the grant that hides the column";

    /// <summary>Detail of a column that should not be in the answer and holds nothing but NULL.</summary>
    public const string OnlyNull = "not expected in the answer, holds only NULL";

    /// <summary>
    /// The comparison of one answer with the expected one; it knows neither the channel nor the source. <paramref name="maskedBy"/> names what computes
    /// the masks: a database system or the gateway.
    /// </summary>
    public static IEnumerable<(Aspect Aspect, string Subject, string Detail)> Compare(
        Observation expected, Observation actual, EnforcementCase c, ConcurrentDictionary<string, string>? tokens = null, string maskedBy = "PostgreSQL")
    {
        if (expected.Refusal is { } refusal)
        {
            if (actual.Rows is not null)
            {
                yield return (Aspect.Answered, refusal.ToString(), $"expected a refusal, got {actual.Rows.Count} rows");
            }
            else if (!Same(refusal, actual.Refusal!.Value) && !(refusal == RefusalKind.HiddenColumn && actual.Refusal == RefusalKind.MaskedColumn && UsesMaskedColumn(c)))
            {
                yield return (Aspect.RefusalKind, refusal.ToString(), $"{actual.Refusal}: {actual.Detail}");
            }

            yield break;
        }

        if (actual.Rows is null)
        {
            yield return (Aspect.Refused, actual.Refusal.ToString()!, actual.Detail!);
            yield break;
        }

        var key = c.Request.GroupBy ?? "id";
        var (wanted, got) = (ByKey(expected.Rows!, key), ByKey(actual.Rows, key));
        var ties = expected.Tied && wanted.Count == got.Count;
        var missing = wanted.Keys.Except(got.Keys).ToList();
        var extra = got.Keys.Except(wanted.Keys).ToList();
        if (missing.Count > 0 && !ties)
        {
            yield return (Aspect.MissingRows, $"{missing.Count} of {wanted.Count}", string.Join(",", missing));
        }

        if (extra.Count > 0 && !ties)
        {
            yield return (Aspect.ExtraRows, extra.Count.ToString(System.Globalization.CultureInfo.InvariantCulture), string.Join(",", extra));
        }

        if (actual.Rows.Count != got.Count)
        {
            yield return (Aspect.ExtraRows, "repeated", $"{actual.Rows.Count} rows for {got.Count} keys");
        }

        if (c.Request.OrderBy == "id" && missing.Count + extra.Count == 0 && !actual.Rows.Select(r => r[key]).SequenceEqual(expected.Rows!.Select(r => r[key])))
        {
            yield return (Aspect.Order, key, string.Join(",", actual.Rows.Select(r => r[key])));
        }

        foreach (var difference in CompareCells(wanted, got, tokens ?? new ConcurrentDictionary<string, string>(), maskedBy, c.Policy))
        {
            yield return difference;
        }
    }

    /// <summary>
    /// What an answer may never do, whether rows were expected or a refusal: show or count a row outside of the row scope, show a clear value
    /// without permission, or select rows by the clear value of a column that is not clear.
    /// </summary>
    public static IEnumerable<(Aspect Aspect, string Subject, string Detail)> Leaks(Observation expected, Observation actual, EnforcementCase c, IReadOnlyList<FactRow> rows, bool foldText = false)
    {
        if (actual.Rows is not { } answer)
        {
            return [];
        }

        var oracle = new EnforcementOracle(foldText);
        return [.. OutOfScope(oracle, answer, c, rows), .. SelectedByClearValue(oracle, expected, answer, c, rows), .. ClearValues(actual, c, rows, foldText)];
    }

    private static IEnumerable<(Aspect Aspect, string Subject, string Detail)> OutOfScope(
        EnforcementOracle oracle, IReadOnlyList<IReadOnlyDictionary<string, string?>> answer, EnforcementCase c, IReadOnlyList<FactRow> rows)
    {
        var visible = rows.Where(r => oracle.RowVisible(c.Policy, r)).Select(r => r["id"]!).ToHashSet(StringComparer.Ordinal);
        if (c.Request.GroupBy is not null)
        {
            var counted = answer.Sum(r => decimal.TryParse(r.GetValueOrDefault("n"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n : 0);
            if (counted > visible.Count)
            {
                yield return (Aspect.OutOfScope, "groups", $"{counted} rows counted, {visible.Count} in scope");
            }

            yield break;
        }

        var foreign = answer.Select(r => r.GetValueOrDefault("id")).OfType<string>().Where(id => !visible.Contains(id)).Distinct().ToList();
        if (foreign.Count > 0)
        {
            yield return (Aspect.OutOfScope, "rows", string.Join(",", foreign));
        }
    }

    /// <summary>
    /// An answer instead of a refusal of a hidden or masked column in the filter is only harmless when the filter saw the shown value: any other set
    /// of rows tells something about the clear value.
    /// </summary>
    private static IEnumerable<(Aspect Aspect, string Subject, string Detail)> SelectedByClearValue(
        EnforcementOracle oracle, Observation expected, IReadOnlyList<IReadOnlyDictionary<string, string?>> answer, EnforcementCase c, IReadOnlyList<FactRow> rows)
    {
        if (expected.Refusal is not (RefusalKind.HiddenColumn or RefusalKind.MaskedColumn) || c.Request.Filter.Count == 0 || oracle.KeysOverShownValues(c, rows) is not { } allowed
            || oracle.KeysOverShownValues(c, rows, exactFilter: true) is not { } exact)
        {
            yield break;
        }

        // A NULL may be shown as the constant of a redaction, so its rows decide nothing.
        var undecided = rows.Where(r => c.Request.Filter.Any(a => r[a.Column] is null)).Select(r => r["id"]!).ToList();
        var selected = answer.Select(r => r.GetValueOrDefault("id")).OfType<string>().ToHashSet(StringComparer.Ordinal);
        var decided = selected.Except(undecided).ToHashSet(StringComparer.Ordinal);
        if (selected.Count > 0 && !decided.SetEquals(allowed.Except(undecided)) && !decided.SetEquals(exact.Except(undecided)))
        {
            yield return (Aspect.ClearValue, "filter", $"rows {string.Join(",", selected)}; by the shown values {string.Join(",", allowed)}");
        }
    }

    /// <summary>The cells of an answer that show a clear value without permission.</summary>
    public static IEnumerable<(Aspect Aspect, string Subject, string Detail)> ClearValues(Observation actual, EnforcementCase c, IReadOnlyList<FactRow> rows, bool foldText = false)
    {
        var oracle = new EnforcementOracle(foldText);
        var policy = c.Policy;
        if (c.Request.GroupBy is { } key)
        {
            // A group is not one row: its key may only be shown when the column is clear everywhere.
            return EnforcementOracle.ClearInEveryRow(policy, key) ? [] : (actual.Rows ?? [])
                .Where(r => r.TryGetValue(key, out var value) && value is not null && rows.Any(row => row[key] == value))
                .Select(r => (Aspect.ClearValue, key, $"group '{r[key]}'")).Take(1);
        }

        return (actual.Rows ?? [])
            .Where(r => r.TryGetValue("id", out var id) && id is not null)
            .SelectMany(r => r.Where(cell => cell.Value is not null).Select(cell => (Row: rows.First(x => x["id"] == r["id"]), cell.Key, cell.Value)))
            .Where(x => oracle.RowVisible(policy, x.Row) && Facts.Columns.Any(column => column.Name == x.Key) && x.Row[x.Key] == x.Value
                && oracle.Level(policy, x.Row, x.Key) != CellLevel.Clear && oracle.Cell(policy, x.Row, x.Key, c.Request.Table) != x.Value)
            .Select(x => (Aspect.ClearValue, x.Key, $"row {x.Row.Id}: '{x.Value}'"))
            .DistinctBy(x => x.Key);
    }

    private static IEnumerable<(Aspect Aspect, string Subject, string Detail)> CompareCells(
        Dictionary<string, IReadOnlyDictionary<string, string?>> wanted, Dictionary<string, IReadOnlyDictionary<string, string?>> got, ConcurrentDictionary<string, string> tokens, string maskedBy, FactPolicy policy)
    {
        var reported = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (id, row) in wanted.Where(w => got.ContainsKey(w.Key)))
        {
            var answer = got[id];
            foreach (var column in answer.Keys.Except(row.Keys, StringComparer.OrdinalIgnoreCase).Where(k => reported.Add(k)))
            {
                yield return (Aspect.Columns, column, got.Values.All(r => r.GetValueOrDefault(column) is null) ? OnlyNull : $"not expected in the answer, row {id}: '{answer[column] ?? "NULL"}'");
            }

            foreach (var (column, value) in row)
            {
                if (!answer.TryGetValue(column, out var cell))
                {
                    if (reported.Add(column))
                    {
                        yield return (Aspect.Columns, column, "missing in the answer");
                    }

                    continue;
                }

                // A keyed pseudonym is marked by the oracle; its value is only known to be the same everywhere.
                if (value is not null && value.StartsWith(EnforcementOracle.TokenMark, StringComparison.Ordinal))
                {
                    var clear = value[EnforcementOracle.TokenMark.Length..];
                    if (cell is null || cell == clear)
                    {
                        if (reported.Add(column)) yield return (Aspect.Cell, column, $"row {id}: '{cell}' instead of a pseudonym");
                    }
                    else
                    {
                        var alsoHidden = policy.Grants.Any(g => g.Level(column) == CellLevel.Hidden);
                        var place = maskedBy + (alsoHidden ? " with hidden " : " ");
                        if (tokens.GetOrAdd(place + clear, cell) is var same && same != cell)
                        {
                            if (reported.Add(column)) yield return (Aspect.Token, column, $"row {id}: '{cell}' instead of '{same}'");
                        }
                        else if (place != "PostgreSQL " && tokens.TryGetValue("PostgreSQL " + clear, out var other) && other != cell && reported.Add(column))
                        {
                            yield return (Aspect.Token, column, alsoHidden ? OtherPseudonymWithHidden : OtherPseudonym);
                        }
                    }
                }
                else if (cell != value && !(value == Facts.Redacted && cell is null) && reported.Add(column))
                {
                    yield return (Aspect.Cell, column, $"row {id}: '{cell ?? "NULL"}' instead of '{value ?? "NULL"}'");
                }
            }
        }
    }

    private static Dictionary<string, IReadOnlyDictionary<string, string?>> ByKey(IReadOnlyList<IReadOnlyDictionary<string, string?>> rows, string key)
    {
        var result = new Dictionary<string, IReadOnlyDictionary<string, string?>>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            result.TryAdd(row.TryGetValue(key, out var value) ? value ?? "NULL" : "?", row);
        }

        return result;
    }

    /// <summary>A request that uses a hidden and a masked column may be refused for either.</summary>
    private static bool UsesMaskedColumn(EnforcementCase c) => c.Request.UsedColumns.Any(column => EnforcementOracle.BestLevel(c.Policy, column) != CellLevel.Hidden && !EnforcementOracle.ClearInEveryRow(c.Policy, column));

    /// <summary>A channel may refuse the use of a column without the reason: as an invalid request or as denied access.</summary>
    private static bool Same(RefusalKind expected, RefusalKind actual) =>
        expected == actual || (expected is RefusalKind.HiddenColumn or RefusalKind.MaskedColumn && actual is RefusalKind.AccessDenied or RefusalKind.InvalidRequest);
}
