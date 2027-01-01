using System.Globalization;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>The fixed cases (one per rule and per known difference) and the seeded random ones.</summary>
public static class EnforcementCases
{
    private static readonly IReadOnlyDictionary<string, CellLevel> None = new Dictionary<string, CellLevel>();

    private static readonly FactGrant Everything = new([], None);

    private static FactGrant Scoped(params Atom[] scope) => new(scope, None);

    private static FactGrant With(this FactGrant grant, CellLevel level, params string[] columns) =>
        grant with { Levels = grant.Levels.Concat(columns.Select(c => KeyValuePair.Create(c, level))).ToDictionary() };

    private static Atom Where(string column, Op op, params string[] values) => new(column, op, values);

    private static Atom Number(string column, Op op, params string[] values) => new(column, op, values) { Numbers = true };

    private static FactRequest Filtered(string column, Op op, params string[] values) => new(["id", column], [Where(column, op, values)], "id");

    private static readonly FactRequest Groups = new(GroupBy: "cat");

    public static readonly IReadOnlyList<EnforcementCase> Fixed =
    [
        // decision
        new("no-grant", new FactPolicy([], []), new()),
        new("all-rows", FactPolicy.Of(Everything), new()),
        // row scopes: one per type and operator
        new("scope-text", FactPolicy.Of(Scoped(Where("cat", Op.Eq, "b"))), new(), Writes: true),
        new("scope-text-spelling", FactPolicy.Of(Scoped(Where("region", Op.Eq, "EU"))), new(), Writes: true),
        new("scope-text-list", FactPolicy.Of(Scoped(Where("region", Op.In, "US", "CH"))), new(), Writes: true),
        new("scope-not-equal-null", FactPolicy.Of(Scoped(Where("region", Op.Ne, "US"))), new(), Writes: true),
        new("scope-not-equal-spelling", FactPolicy.Of(Scoped(Where("region", Op.Ne, "EU"))), new(), Writes: true),
        new("scope-int", FactPolicy.Of(Scoped(Where("lvl", Op.Ge, "5"))), new(), Writes: true),
        new("scope-decimal", FactPolicy.Of(Scoped(Where("amount", Op.Lt, "2000.5"))), new(), Writes: true),
        new("scope-date", FactPolicy.Of(Scoped(Where("day", Op.Ge, "2024-10-01"))), new(), Writes: true),
        new("scope-timestamp", FactPolicy.Of(Scoped(Where("at", Op.Lt, "2025-02-01T00:00:00"))), new(), Writes: true),
        new("scope-uuid", FactPolicy.Of(Scoped(Where("ref", Op.In, "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000003"))), new(), Writes: true),
        new("scope-number-in-text", FactPolicy.Of(Scoped(Number("code", Op.Eq, "5"))), new(), Writes: true),
        new("scope-number-list-in-text", FactPolicy.Of(Scoped(Number("code", Op.In, "15", "10000"))), new(), Writes: true),
        new("scope-number-range-in-text", FactPolicy.Of(Scoped(Number("code", Op.Ge, "1000"))), new()),
        new("scope-number-not-equal-in-text", FactPolicy.Of(Scoped(Number("code", Op.Ne, "5"))), new()),
        new("scope-two-conditions", FactPolicy.Of(Scoped(Where("cat", Op.In, "a", "b"), Where("lvl", Op.Lt, "6"))), new(), Writes: true),
        new("scope-two-grants", FactPolicy.Of(Scoped(Where("cat", Op.Eq, "a")), Scoped(Where("lvl", Op.Ge, "7"))), new(), Writes: true),
        new("scope-empty", FactPolicy.Of(Scoped(Where("cat", Op.Eq, "nothing"))), new(), Writes: true),
        new("scope-key-source", FactPolicy.Of(Everything with { Policy = true }), new(), Writes: true),
        new("hard-policy-live", FactPolicy.Of(Everything) with { Hard = HardPolicy.Live }, new(), Writes: true),
        new("hard-policy-key-set", FactPolicy.Of(Everything) with { Hard = HardPolicy.KeySet }, new(), Writes: true),
        new("hard-policy-key-set-and-scope", FactPolicy.Of(Scoped(Where("lvl", Op.Ge, "3"))) with { Hard = HardPolicy.KeySet }, new(), Writes: true),
        // columns
        new("released-columns", FactPolicy.Of(Everything.With(CellLevel.Clear, "secret", "iban", "born", "salary", "alias")), new()),
        new("masked-by-grant", FactPolicy.Of(Everything.With(CellLevel.Masked, "note", "lvl", "day", "ref")), new()),
        new("hidden-columns", FactPolicy.Of(Everything.With(CellLevel.Hidden, "note", "secret", "salary")), new()),
        new("denied-column", FactPolicy.Of(Everything.With(CellLevel.Clear, "iban")) with { DeniedColumns = ["iban", "amount"] }, new()),
        new("per-cell-clear", FactPolicy.Of(Scoped(Where("cat", Op.Eq, "a")).With(CellLevel.Clear, "salary", "iban", "born"), Everything), new()),
        new("per-cell-typed-scope", FactPolicy.Of(Scoped(Where("day", Op.Ge, "2024-10-01")).With(CellLevel.Clear, "salary"), Everything), new()),
        new("per-cell-scope-over-masked", FactPolicy.Of(Scoped(Where("lvl", Op.Ge, "5")), Everything.With(CellLevel.Masked, "lvl")), new()),
        new("per-cell-hidden", FactPolicy.Of(Scoped(Where("cat", Op.Eq, "a")), Everything.With(CellLevel.Hidden, "note", "salary")), new()),
        new("per-cell-pseudonym", FactPolicy.Of(Everything, Scoped(Where("cat", Op.Eq, "a")).With(CellLevel.Hidden, "alias")), new(["id", "alias"])),
        new("released-mail", FactPolicy.Of(Everything.With(CellLevel.Clear, "mail")), new(["id", "mail"])),
        // requests
        new("page", FactPolicy.Of(Scoped(Where("cat", Op.In, "a", "b", "c"))), new(["id", "cat"], OrderBy: "id", Limit: 5, Offset: 10)),
        new("page-scope-not-equal-spelling", FactPolicy.Of(Scoped(Where("region", Op.Ne, "EU"))), new(["id", "region"], OrderBy: "id", Limit: 5, Offset: 5)),
        new("page-descending", FactPolicy.Of(Everything), new(["id", "iban"], OrderBy: "id", Descending: true, Limit: 4)),
        new("page-without-order", FactPolicy.Of(Everything), new(["id", "cat"], Limit: 5, Offset: 10)),
        new("pages-to-the-end", FactPolicy.Of(Scoped(Where("cat", Op.In, "a", "b", "c"))), new(["id", "cat"], PageSize: 7)),
        new("page-first", FactPolicy.Of(Everything), new(Limit: 5, OrderBy: "id")),
        new("filter-text", FactPolicy.Of(Scoped(Where("lvl", Op.Ge, "2"))), Filtered("cat", Op.Eq, "a")),
        new("filter-text-spelling", FactPolicy.Of(Everything), Filtered("region", Op.Eq, "EU")),
        new("filter-uuid-scoped", FactPolicy.Of(Scoped(Where("lvl", Op.Ge, "2"))), Filtered("ref", Op.Eq, "00000000-0000-4000-8000-000000000001")),
        new("filter-int", FactPolicy.Of(Everything), Filtered("lvl", Op.In, "1", "2", "3")),
        new("filter-date", FactPolicy.Of(Everything), Filtered("day", Op.Ge, "2024-10-01")),
        new("filter-timestamp", FactPolicy.Of(Everything), Filtered("at", Op.Lt, "2025-02-01T00:00:00")),
        new("filter-uuid", FactPolicy.Of(Everything), Filtered("ref", Op.Eq, "00000000-0000-4000-8000-000000000001")),
        new("filter-null", FactPolicy.Of(Everything), Filtered("note", Op.IsNull)),
        new("filter-not-equal-null", FactPolicy.Of(Everything), Filtered("region", Op.Ne, "US")),
        new("filter-released", FactPolicy.Of(Everything.With(CellLevel.Clear, "salary")), Filtered("salary", Op.Ge, "5000")),
        new("filter-masked", FactPolicy.Of(Everything), new(["id"], [Where("salary", Op.Ge, "5000")])),
        new("filter-per-cell", FactPolicy.Of(Scoped(Where("cat", Op.Eq, "a")).With(CellLevel.Clear, "salary"), Everything), new(["id"], [Where("salary", Op.Ge, "5000")])),
        new("filter-clear-by-one-grant", FactPolicy.Of(Everything, Everything.With(CellLevel.Hidden, "lvl")), new(["id"], [Where("lvl", Op.Ge, "5")])),
        new("filter-clear-by-wider-grant", FactPolicy.Of(Everything, Scoped(Where("cat", Op.Eq, "a")).With(CellLevel.Hidden, "lvl")), new(["id"], [Where("lvl", Op.Ge, "5")])),
        new("filter-hidden", FactPolicy.Of(Everything.With(CellLevel.Hidden, "lvl")), new(["id"], [Where("lvl", Op.Ge, "5")])),
        new("select-hidden", FactPolicy.Of(Everything.With(CellLevel.Hidden, "note")), new(["id", "note"])),
        new("sort-masked", FactPolicy.Of(Everything), new(["id"], OrderBy: "salary")),
        new("sort-hidden", FactPolicy.Of(Everything.With(CellLevel.Hidden, "lvl")), new(["id"], OrderBy: "lvl")),
        new("mask-bucket", FactPolicy.Of(Everything), new(["id", "salary"], Table: Facts.BucketTable)),
        // groups
        new("groups", FactPolicy.Of(Everything), Groups),
        new("groups-scoped", FactPolicy.Of(Scoped(Where("cat", Op.In, "a", "b", "c"))), Groups),
        new("groups-hard-policy", FactPolicy.Of(Everything) with { Hard = HardPolicy.KeySet }, Groups),
        new("groups-of-masked", FactPolicy.Of(Everything), new(GroupBy: "secret")),
        new("groups-of-hidden", FactPolicy.Of(Everything.With(CellLevel.Hidden, "cat")), Groups),
        new("groups-aggregate-masked", FactPolicy.Of(Everything.With(CellLevel.Masked, "amount")), Groups),
        new("groups-filter-date", FactPolicy.Of(Everything), Groups with { Where = [Where("day", Op.Ge, "2024-10-01")] }),
        new("groups-filter-not-equal", FactPolicy.Of(Everything), Groups with { Where = [Where("lvl", Op.Ne, "3")] }),
        // required filter column
        new("required-filter-missing", FactPolicy.Of(Everything), new(Table: Facts.KeyedTable)),
        new("required-filter-given", FactPolicy.Of(Everything), new(["id", "region"], [Where("region", Op.Eq, "US")], "id", Table: Facts.KeyedTable)),
        new("required-filter-groups", FactPolicy.Of(Everything), Groups with { Table = Facts.KeyedTable }),
    ];

    /// <summary>Random cases: the same seed gives the same cases. The seed is part of the name, so one case can be run again.</summary>
    public static IEnumerable<EnforcementCase> Random(int seed, int count) => Enumerable.Range(0, count).Select(i => Random(seed, i, new Random(HashCode(seed, i))));

    private static int HashCode(int seed, int index) => unchecked((seed * 486187739) + index);

    private static EnforcementCase Random(int seed, int index, Random random)
    {
        var grants = Enumerable.Range(0, random.Next(1, 4)).Select(_ => RandomGrant(random)).ToList();
        var denied = random.Next(6) == 0 ? new[] { Pick(random, "note", "iban", "day") } : [];
        var policy = new FactPolicy(grants, denied, random.Next(6) == 0 ? HardPolicy.KeySet : HardPolicy.None);
        return new EnforcementCase(string.Create(CultureInfo.InvariantCulture, $"random-{seed}-{index}"), policy, RandomRequest(random));
    }

    private static FactGrant RandomGrant(Random random)
    {
        var scope = Enumerable.Range(0, random.Next(0, 3)).Select(_ => RandomAtom(random)).DistinctBy(a => a.Column).ToList();
        var levels = Facts.Columns.Where(c => c.Name is not ("id" or "cat") && random.Next(4) == 0).ToDictionary(c => c.Name, _ => (CellLevel)random.Next(0, 3));
        return new FactGrant(scope, levels);
    }

    private static Atom RandomAtom(Random random)
    {
        var column = Pick(random, "region", "cat", "lvl", "amount", "day", "at", "ref");
        string Value() => column switch
        {
            "region" => Pick(random, "EU", "US", "CH"),
            "cat" => Pick(random, "a", "b", "c", "d"),
            "lvl" => Canon.Number(random.Next(0, 10)),
            "amount" => Canon.Number(random.Next(0, 9000) + 0.5m),
            "day" => Canon.Date(new DateOnly(2024, 1, 1).AddDays(random.Next(0, 700))),
            "at" => Canon.Timestamp(new DateTime(2024, 1, 1).AddHours(random.Next(0, 700 * 24))),
            _ => $"00000000-0000-4000-8000-{random.Next(0, 6):D12}",
        };
        var ordered = column is "lvl" or "amount" or "day" or "at";
        return random.Next(3) switch
        {
            0 => Where(column, Op.In, [.. Enumerable.Range(0, random.Next(1, 4)).Select(_ => Value()).Distinct()]),
            1 when ordered => Where(column, Pick(random, Op.Lt, Op.Ge), Value()),
            1 => Where(column, Op.Ne, Value()),
            _ => Where(column, ordered ? Op.Ge : Op.Eq, Value()),
        };
    }

    private static FactRequest RandomRequest(Random random)
    {
        var filter = Enumerable.Range(0, random.Next(0, 3)).Select(_ => RandomAtom(random)).DistinctBy(a => a.Column).ToList();
        if (random.Next(5) == 0)
        {
            return new FactRequest(Where: filter, GroupBy: "cat");
        }

        IReadOnlyList<string>? columns = random.Next(2) == 0 ? null : ["id", .. Facts.Columns.Select(c => c.Name).Where(n => n != "id" && random.Next(3) == 0)];
        return random.Next(3) == 0
            ? new FactRequest(columns, filter, "id", random.Next(2) == 0, random.Next(1, 12), random.Next(0, 8))
            : new FactRequest(columns, filter);
    }

    private static T Pick<T>(Random random, params T[] values) => values[random.Next(values.Length)];
}
