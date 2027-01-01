using System.Globalization;
using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>Logical type of a harness column; decides the DDL of each source and how a returned value is normalised.</summary>
public enum FactType { Whole, Text, Number, Date, Timestamp, Uuid }

/// <summary>What a caller may see of one cell. The order matters: with several grants the highest level wins.</summary>
public enum CellLevel { Hidden = 0, Masked = 1, Clear = 2 }

/// <summary>One column of the harness table: its type and, for a protected column, the mask as a governance record and as a plain C# function.</summary>
public sealed record FactColumn(string Name, FactType Type, MaskFunction? Mask = null, string? MaskParameters = null, Func<string, string?>? Masked = null, bool Keyed = false)
{
    public bool Protected => Mask is not null;
}

/// <summary>A row as canonical texts (see <see cref="Canon"/>); null is SQL NULL.</summary>
public sealed class FactRow(IReadOnlyDictionary<string, string?> cells)
{
    public string? this[string column] => cells[column];

    public int Id => int.Parse(cells["id"]!, CultureInfo.InvariantCulture);
}

/// <summary>The table every source of the harness holds, with one column per mask function and one unprotected column per type.</summary>
public static class Facts
{
    public const string Table = "facts";

    /// <summary>The same rows behind a catalog entry that demands a filter on <c>region</c>.</summary>
    public const string KeyedTable = "facts_keyed";

    /// <summary>The rows once more with <c>salary</c> masked in steps instead of rounded.</summary>
    public const string BucketTable = "facts_bucket";

    /// <summary>The rows once more for the write channels, so that no write changes what the other cases read.</summary>
    public const string WriteTable = "facts_write";

    /// <summary>The rows without any mask: what the data product is built from.</summary>
    public const string ProductBaseTable = "facts_base";

    public const int DefaultMinGroupSize = 5;

    /// <summary>The constant of a redacted text. A redacted NULL may be shown as this constant or as NULL.</summary>
    public const string Redacted = "***";

    public static readonly IReadOnlyList<FactColumn> Columns =
    [
        new("id", FactType.Whole),
        new("region", FactType.Text),
        new("cat", FactType.Text),
        new("lvl", FactType.Whole),
        new("amount", FactType.Number),
        new("day", FactType.Date),
        new("at", FactType.Timestamp),
        new("ref", FactType.Uuid),
        new("note", FactType.Text),
        // Numbers kept as text, some with leading zeros: a row scope with a number must not order or reinterpret them.
        new("code", FactType.Text),
        new("secret", FactType.Text, MaskFunction.Redact, "{}", static _ => Redacted),
        new("secret_no", FactType.Whole, MaskFunction.TypeSafeRedact, "{}", static _ => null),
        new("gone", FactType.Text, MaskFunction.Nullify, "{}", static _ => null),
        new("iban", FactType.Text, MaskFunction.Partial, """{"keep_first":0,"keep_last":4}""", static v => new string('*', v.Length - 4) + v[^4..]),
        new("mail", FactType.Text, MaskFunction.EmailDomain, "{}", static v => "***@" + v[(v.IndexOf('@', StringComparison.Ordinal) + 1)..]),
        new("born", FactType.Date, MaskFunction.TruncateDate, """{"unit":"YEAR"}""", static v => v[..4] + "-01-01"),
        new("salary", FactType.Whole, MaskFunction.RoundNumber, """{"digits":-3}""", static v => Canon.Number(Math.Round(decimal.Parse(v, CultureInfo.InvariantCulture) / 1000, 0, MidpointRounding.AwayFromZero) * 1000)),
        new("score", FactType.Number, MaskFunction.RoundNumber, """{"digits":0}""", static v => Canon.Number(Math.Round(decimal.Parse(v, CultureInfo.InvariantCulture), 0, MidpointRounding.AwayFromZero))),
        // A keyed pseudonym: the harness knows no key, so it checks that the clear value is gone and that every channel shows the same token.
        new("alias", FactType.Text, MaskFunction.Hash, "{}", null, Keyed: true),
    ];

    public static FactColumn Column(string name) => Columns.Single(c => c.Name == name);

    /// <summary>The columns as they are protected in <paramref name="table"/>.</summary>
    public static IEnumerable<FactColumn> ColumnsOf(string table) => table != BucketTable ? Columns : Columns.Select(c => c.Name != "salary" ? c : c with
    {
        Mask = MaskFunction.BucketNumber,
        MaskParameters = """{"width":1000}""",
        Masked = static v => (int.Parse(v, CultureInfo.InvariantCulture) / 1000 * 1000).ToString(CultureInfo.InvariantCulture),
    });

    /// <summary>
    /// Deterministic rows for a seed. Fixed shape: <c>cat</c> forms groups of 14, 9, 7 and 3 rows, <c>region</c> holds the same word in several
    /// spellings, and every column except the key contains NULL. The
    /// rows of all sources are equal except for <c>note</c>, which names the source, so that an answer from another source is noticed.
    /// </summary>
    public static IReadOnlyList<FactRow> Rows(int seed, string source = "pg")
    {
        var random = new Random(seed);
        string[] cats = [.. Enumerable.Repeat("a", 14), .. Enumerable.Repeat("b", 9), .. Enumerable.Repeat("c", 7), .. Enumerable.Repeat("d", 3)];
        string?[] regions = ["EU", "US", "CH", "EU", "eu", "EU ", null, "US"];
        string?[] codes = ["10000", "15", "005", "5", "1500", "x5", null];
        var rows = new List<FactRow>();
        for (var i = 0; i < cats.Length; i++)
        {
            var id = i + 1;
            string? Maybe(string value, int every) => random.Next(every) == 0 ? null : value;
            var day = new DateOnly(2024, 1, 1).AddDays(random.Next(0, 700));
            rows.Add(new FactRow(new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["id"] = Canon.Number(id),
                ["region"] = regions[i % regions.Length],
                ["cat"] = cats[i],
                ["lvl"] = Maybe(Canon.Number(random.Next(0, 10)), 8),
                ["amount"] = Maybe(Canon.Number(random.Next(-500, 9000) + (random.Next(0, 4) * 0.25m)), 9),
                ["day"] = Maybe(Canon.Date(day), 9),
                ["at"] = Maybe(Canon.Timestamp(day.ToDateTime(new TimeOnly(random.Next(0, 24), random.Next(0, 60), 7))), 9),
                ["ref"] = Maybe($"00000000-0000-4000-8000-{random.Next(0, 6):D12}", 9),
                ["note"] = Maybe($"{source} note {random.Next(0, 5)}", 5),
                ["code"] = codes[i % codes.Length],
                ["secret"] = Maybe("secret-" + Canon.Number(id), 6),
                ["secret_no"] = Maybe(Canon.Number(70_000 + id), 6),
                ["gone"] = Maybe("gone-" + Canon.Number(id), 6),
                ["iban"] = Maybe($"DE89370400440532{1000 + id}", 6),
                ["mail"] = Maybe($"person{id}@mail{random.Next(1, 3)}.example", 6),
                ["born"] = Maybe(Canon.Date(new DateOnly(1950 + random.Next(0, 50), random.Next(2, 13), random.Next(2, 28))), 6),
                ["salary"] = Maybe(Canon.Number(random.Next(30, 90) * 100 + 17), 6),
                ["score"] = Maybe(Canon.Number(random.Next(0, 100) + 0.25m), 6),
                ["alias"] = Maybe("alias-" + Canon.Number(id), 6),
            }));
        }

        return rows;
    }
}

/// <summary>Canonical texts of values, so that the same value from JSON, Arrow, a driver or the oracle is equal.</summary>
public static class Canon
{
    /// <summary>Six digits: a sum over an HTTP source is computed in double precision, which is not what the harness compares.</summary>
    public static string Number(decimal value) => value.ToString("0.######", CultureInfo.InvariantCulture);

    public static string Date(DateOnly value) => value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    public static string Timestamp(DateTime value) => value.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture);

    /// <summary>Brings the text of a returned value to the canonical form of the column type; a text that does not parse stays as it is (and then differs).</summary>
    public static string? Value(FactType type, string? text)
    {
        if (text is null)
        {
            return null;
        }

        switch (type)
        {
            case FactType.Whole or FactType.Number:
                return decimal.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var number) ? Number(number) : text;
            case FactType.Date:
                return DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var date) && date.TimeOfDay == TimeSpan.Zero
                    ? Date(DateOnly.FromDateTime(date))
                    : text;
            case FactType.Timestamp:
                return DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var timestamp) ? Timestamp(timestamp) : text;
            case FactType.Uuid:
                return Guid.TryParse(text, out var uuid) ? uuid.ToString("D") : text;
            default:
                return text;
        }
    }

    /// <summary>A row of driver values as canonical texts.</summary>
    public static IReadOnlyDictionary<string, string?> Row(IReadOnlyDictionary<string, object?> row) => row.ToDictionary(
        cell => cell.Key,
        cell => Value(Facts.Columns.FirstOrDefault(c => c.Name == cell.Key)?.Type ?? FactType.Number, cell.Value switch
        {
            null or DBNull => null,
            DateTime d => Timestamp(d),
            DateOnly d => Date(d),
            var other => Convert.ToString(other, CultureInfo.InvariantCulture),
        }),
        StringComparer.OrdinalIgnoreCase);
}

public enum Op { Eq, Ne, Lt, Ge, In, IsNull }

/// <summary>One comparison of a column with constants (canonical texts). Used for row scopes of grants and for the filter of a request.</summary>
public sealed record Atom(string Column, Op Op, params string[] Values)
{
    /// <summary>For a row scope on a text column: the grant holds the values as JSON numbers.</summary>
    public bool Numbers { get; init; }

    /// <summary>A number selects the rows of a text column that hold exactly its text; no other comparison with it has a meaning.</summary>
    public bool Fits => !Numbers || Op is Op.Eq or Op.In;

    public override string ToString() => $"{Column} {Op} [{string.Join(",", Values)}]{(Numbers ? " as numbers" : null)}";
}

/// <summary>A grant of the caller: rows (all atoms must hold, none means all rows) and the level of every column; <see cref="Policy"/> names a shared row policy with a key source.</summary>
public sealed record FactGrant(IReadOnlyList<Atom> Scope, IReadOnlyDictionary<string, CellLevel> Levels, bool Policy = false)
{
    public CellLevel Level(string column) => Levels.TryGetValue(column, out var level) ? level : Facts.Column(column).Protected ? CellLevel.Masked : CellLevel.Clear;
}

/// <summary>A mandatory row policy bound to the caller: only rows whose <c>cat</c> is in the key table (<see cref="PolicyKeys"/>).</summary>
public enum HardPolicy { None, KeySet, Live }

public static class PolicyKeys
{
    public static readonly IReadOnlySet<string> Cats = new HashSet<string>(StringComparer.Ordinal) { "a", "c" };
}

/// <summary>Everything that decides what the caller may see.</summary>
public sealed record FactPolicy(IReadOnlyList<FactGrant> Grants, IReadOnlyList<string> DeniedColumns, HardPolicy Hard = HardPolicy.None)
{
    public static FactPolicy Of(params FactGrant[] grants) => new(grants, []);
}

/// <summary>
/// The channel independent request. Null columns ask for every visible column; <see cref="GroupBy"/> turns it into a count and a sum of <c>amount</c> per
/// group. With a <see cref="PageSize"/> a channel whose answers link to the next page follows the links to the end; the others read everything at once.
/// </summary>
public sealed record FactRequest(
    IReadOnlyList<string>? Columns = null,
    IReadOnlyList<Atom>? Where = null,
    string? OrderBy = null,
    bool Descending = false,
    int? Limit = null,
    int Offset = 0,
    string? GroupBy = null,
    string Table = Facts.Table,
    int? PageSize = null)
{
    public IReadOnlyList<Atom> Filter => Where ?? [];

    /// <summary>The columns that decide which rows are returned, in which order or in which group, and the summed one.</summary>
    public IReadOnlyList<string> UsedColumns => [.. Filter.Select(a => a.Column).Concat(new[] { OrderBy, GroupBy, GroupBy is null ? null : "amount" }).OfType<string>().Distinct()];

    public override string ToString() =>
        $"{Table} columns={(Columns is null ? "*" : string.Join(",", Columns))} where={string.Join(" and ", Filter)} order={OrderBy}{(Descending ? " desc" : null)} limit={Limit} offset={Offset} group={GroupBy}{(PageSize is { } size ? $" page={size}" : null)}";
}

/// <summary>A policy and a request. <paramref name="Writes"/>: the policy is also compared for row writes, see <see cref="EnforcementWrites"/>.</summary>
public sealed record EnforcementCase(string Name, FactPolicy Policy, FactRequest Request, bool Writes = false)
{
    public override string ToString() =>
        $"{Name}: {Request}; grants: {string.Join(" | ", Policy.Grants.Select(g => $"[{string.Join(" and ", g.Scope)}{(g.Policy ? " policy" : null)}] {string.Join(",", g.Levels.Select(l => $"{l.Key}={l.Value}"))}"))}; denied: {string.Join(",", Policy.DeniedColumns)}; hard: {Policy.Hard}";
}

/// <summary>The kind of a refusal; the codes of the protocols are mapped onto it by <see cref="Refusals"/>.</summary>
public enum RefusalKind { AccessDenied, MaskedColumn, HiddenColumn, NotEnforceable, RequiredFilter, NegatedFilter, InvalidRequest, Limit, Unsupported, ServerError, Other }

/// <summary>
/// What a channel answered: rows of canonical texts, or a refusal. <paramref name="Tied"/>, only set by the oracle: another group of the same size
/// could have been withheld instead.
/// </summary>
public sealed record Observation(IReadOnlyList<IReadOnlyDictionary<string, string?>>? Rows, RefusalKind? Refusal = null, string? Detail = null, bool Tied = false)
{
    public static Observation Refused(RefusalKind kind, string? detail) => new(null, kind, detail);
}
