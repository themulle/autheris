namespace TrinoSqlEngine.Tests.TimeZones;

using System.Collections.Frozen;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;
using static TrinoSqlEngine.Tests.TimeZones.TimeZoneTestSupport;

/// <summary>Issue #2054: the value of a call is followed through expressions, CTEs, derived tables and set operations; a refusal names the call and the rule.</summary>
[Trait("Category", "SqlGate")]
public sealed class TimeZoneTracedValueTests
{
    private const string LocalDay = """
        WITH x AS (
          SELECT e.Id, MAX(e.OccurredAtTz) AS last_ts
          FROM dbo.Events e
          WHERE e.OccurredAtTz >= convert_timezone('Europe/Berlin', 'UTC', CAST(__param_day AS timestamp))
            AND e.OccurredAtTz <  convert_timezone('Europe/Berlin', 'UTC', date_add('day', 1, CAST(__param_day AS timestamp)))
          GROUP BY e.Id
        )
        SELECT x.Id, convert_timezone('Europe/Berlin', x.last_ts) AS last_local
        FROM x
        ORDER BY x.Id
        """;

    private static string Zoned(string value, string from = "dbo.Events e") => $"SELECT convert_timezone('Europe/Berlin', {value}) AS t FROM {from}";

    private static string Plain(string value, string from = "dbo.Events e") => $"SELECT convert_timezone('UTC', 'Europe/Berlin', {value}) AS t FROM {from}";

    private static readonly TargetSqlDialect[] Servers = [TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql];

    private static void AcceptedOnServers(string sql)
    {
        foreach (var dialect in Servers) Assert.Contains("AT TIME ZONE", Compile(dialect, sql).Sql, StringComparison.Ordinal);
        Assert.Equal(GovernedSqlErrorCodes.FunctionUnsupportedDialect, Rejected(TargetSqlDialect.DuckDb, sql));
        foreach (var dialect in new[] { TargetSqlDialect.Oracle, TargetSqlDialect.Databricks })
        {
            Assert.Equal(GovernedSqlErrorCodes.FunctionUnsupportedDialect, Rejected(dialect, sql));
        }
    }

    private static void Breaks(SqlTimeZoneRule rule, string sql, int call = 1, IColumnMaskProvider? masks = null)
    {
        foreach (var dialect in Servers)
        {
            var refusal = Refusal(dialect, sql, masks: masks);
            Assert.Equal((GovernedSqlErrorCodes.TimeZoneArgument, rule, call), (refusal.Code, refusal.Rule, refusal.CallNumber));
        }
    }

    // ---- accepted values with time zone ----

    [Theory]
    [InlineData("e.OccurredAtTz")]
    [InlineData("main.dbo.Events.OccurredAtTz", "dbo.Events")]
    [InlineData("CURRENT_TIMESTAMP")]
    [InlineData("(CURRENT_TIMESTAMP)")]
    [InlineData("MAX(e.OccurredAtTz)")]
    [InlineData("MIN((e.OccurredAtTz))")]
    [InlineData("MAX(e.OccurredAtTz) OVER (PARTITION BY e.Id)")]
    [InlineData("LAG(e.OccurredAtTz) OVER (ORDER BY e.Id)")]
    [InlineData("COALESCE(MAX(e.OccurredAtTz), CURRENT_TIMESTAMP)")]
    [InlineData("CASE WHEN e.Id > 1 THEN e.OccurredAtTz END")]
    [InlineData("date_add('hour', 1, CURRENT_TIMESTAMP)")]
    [InlineData("x.ts", "(SELECT MAX(e.OccurredAtTz) AS ts FROM dbo.Events e) x")]
    [InlineData("x.ts", "(SELECT CURRENT_TIMESTAMP FROM dbo.Events e) AS x(ts)")]
    [InlineData("ts", "(SELECT e.OccurredAtTz AS ts FROM dbo.Events e UNION ALL SELECT o.OccurredAtTz FROM dbo.Other o) x")]
    [InlineData("MAX(x.OccurredAtTz)", "(SELECT * FROM dbo.Events) x")]
    [InlineData("x.ts", "(SELECT e.OccurredAtTz AS ts FROM dbo.Events e UNION ALL SELECT NULL FROM dbo.Other o) x")]
    public void AValueKnownToHaveAZoneIsAccepted(string value, string from = "dbo.Events e") => AcceptedOnServers(Zoned(value, from));

    [Fact]
    public void AColumnOfACteIsFollowed()
    {
        AcceptedOnServers("WITH x AS (SELECT MAX(e.OccurredAtTz) AS last_ts FROM dbo.Events e) " + Zoned("x.last_ts", "x"));
        AcceptedOnServers("WITH a AS (SELECT e.OccurredAtTz AS p FROM dbo.Events e), b(q) AS (SELECT MIN(a.p) FROM a) " + Zoned("b.q", "b"));
        AcceptedOnServers("WITH x AS (SELECT e.OccurredAtTz AS ts FROM dbo.Events e) SELECT x.ts FROM x ORDER BY convert_timezone('Europe/Berlin', x.ts)");
        AcceptedOnServers(LocalDay);
    }

    [Theory]
    [InlineData("x.ts", "(SELECT e.OccurredAt AS ts FROM dbo.Events e) x")]
    [InlineData("x.ts", "(SELECT CAST(e.Label AS timestamp) AS ts FROM dbo.Events e) x")]
    [InlineData("x.ts", "(SELECT convert_timezone('UTC', e.OccurredAtTz) AS ts FROM dbo.Events e) x")]
    public void TheThreeArgumentFormFollowsAPlainColumn(string value, string from)
    {
        foreach (var dialect in Servers) Assert.NotNull(Compile(dialect, Plain(value, from)));
    }

    // ---- values that are not known to have a zone ----

    [Theory]
    [InlineData("e.OccurredAt")]
    [InlineData("MAX(e.OccurredAt)")]
    [InlineData("e.OccurredOn")]
    [InlineData("LOCALTIMESTAMP")]
    [InlineData("x.ts", "(SELECT e.OccurredAt AS ts FROM dbo.Events e) x")]
    public void AValueWithoutZoneIsRefusedWithItsOwnRule(string value, string from = "dbo.Events e") => Breaks(SqlTimeZoneRule.ValueWithoutZone, Zoned(value, from));

    [Theory]
    [InlineData("e.NoSuchColumn")]
    [InlineData("__param_ts")]
    [InlineData("(SELECT MAX(o.OccurredAtTz) FROM dbo.Other o)")]
    [InlineData("COALESCE(e.OccurredAtTz, e.OccurredAt)")]
    [InlineData("date_trunc('day', e.OccurredAtTz)")]
    [InlineData("CAST(e.OccurredAt AS timestamp with time zone)")]
    [InlineData("OccurredAtTz", "dbo.Events a JOIN dbo.Other b ON a.Id = b.Id")]
    [InlineData("OccurredAtTz", "dbo.Events a CROSS JOIN dbo.NoSuchTable b")]
    [InlineData("x.ts", "(SELECT e.OccurredAtTz AS ts FROM dbo.Events e UNION ALL SELECT o.OccurredAt FROM dbo.Other o) x")]
    [InlineData("x.ts", "(SELECT (SELECT MAX(o.OccurredAtTz) FROM dbo.Other o) AS ts FROM dbo.Events e) x")]
    [InlineData("x.ts", "dbo.Other o WHERE EXISTS (SELECT 1 FROM dbo.Events x)")]
    public void AnOriginThatIsNotCertainIsRefused(string value, string from = "dbo.Events e") => Breaks(SqlTimeZoneRule.UnknownZonedValue, Zoned(value, from));

    [Fact]
    public void ARecursiveCteIsNotFollowed()
    {
        const string sql = "WITH RECURSIVE r(n, ts) AS (SELECT 1, e.OccurredAtTz FROM dbo.Events e UNION ALL SELECT r.n + 1, r.ts FROM r WHERE r.n < 3) ";
        foreach (var dialect in Servers)
        {
            var ex = Record.Exception(() => TimeZoneConversionTestApi.ValidateGoverned(dialect, CompilerTestHelpers.Build(sql + Zoned("r.ts", "r"))));
            Assert.Equal(SqlTimeZoneRule.UnknownZonedValue, Assert.IsType<SqlTimeZoneException>(ex).Rule);
        }
    }

    // ---- a cast that drops the zone ----

    [Theory]
    [InlineData("CAST(CURRENT_TIMESTAMP AS timestamp)")]
    [InlineData("CAST(e.OccurredAtTz AS timestamp)")]
    [InlineData("CAST(date_trunc('day', e.OccurredAtTz) AS timestamp)")]
    [InlineData("CAST(CAST(e.OccurredAtTz AS date) AS timestamp)")]
    [InlineData("e.OccurredAtTz")]
    [InlineData("CURRENT_TIMESTAMP")]
    [InlineData("x.ts", "(SELECT CAST(MAX(e.OccurredAtTz) AS timestamp) AS ts FROM dbo.Events e) x")]
    [InlineData("CAST(x.ts AS timestamp)", "(SELECT CURRENT_TIMESTAMP AS ts FROM dbo.Events e) x")]
    public void AValueThatLostItsZoneInACastIsRefusedOnADatabaseServer(string value, string from = "dbo.Events e") =>
        Breaks(SqlTimeZoneRule.ValueWithZone, Plain(value, from));

    [Fact]
    public void TheCastIsKeptOnDuckDbWhoseSessionRunsInUtc()
    {
        Assert.NotNull(Compile(TargetSqlDialect.DuckDb, Plain("CAST(e.OccurredAtTz AS timestamp)")));
        Assert.NotNull(Compile(TargetSqlDialect.DuckDb, Plain("CAST(CURRENT_TIMESTAMP AS timestamp)")));
    }

    [Fact]
    public void AComparisonOfInstantsOrAConvertedValueInsideTheCastIsAccepted()
    {
        foreach (var dialect in Servers)
        {
            Assert.NotNull(Compile(dialect, Plain("CAST(CASE WHEN e.OccurredAtTz > CURRENT_TIMESTAMP THEN e.OccurredAt ELSE e.UpdatedAt END AS timestamp)")));
            Assert.NotNull(Compile(dialect, Plain("CAST(convert_timezone('UTC', e.OccurredAtTz) AS timestamp)")));
        }
    }

    // ---- masks ----

    private static DictMaskProvider Mask(MaskKind kind, string column = "occurredattz")
    {
        var masks = new DictMaskProvider();
        masks.Masks[(Events, column)] = new MaskSpec(kind, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);
        return masks;
    }

    public static TheoryData<string> MaskedForms() => new()
    {
        Zoned("e.OccurredAtTz"),
        Zoned("MAX(e.OccurredAtTz)"),
        Zoned("CASE WHEN e.Id > 1 THEN e.OccurredAtTz ELSE CURRENT_TIMESTAMP END"),
        Zoned("CASE WHEN e.OccurredAtTz > CURRENT_TIMESTAMP THEN CURRENT_TIMESTAMP END"),
        Zoned("COALESCE(e.OccurredAtTz, CURRENT_TIMESTAMP)"),
        Zoned("x.other_name", "(SELECT e.OccurredAtTz AS other_name FROM dbo.Events e) x"),
        Zoned("x.ts", "(SELECT o.OccurredAtTz AS ts FROM dbo.Other o UNION ALL SELECT e.OccurredAtTz FROM dbo.Events e) x"),
        Zoned("x.OccurredAtTz", "(SELECT * FROM dbo.Events) x"),
        "WITH x AS (SELECT MAX(e.OccurredAtTz) AS last_ts FROM dbo.Events e) " + Zoned("x.last_ts", "x"),
        "WITH x AS (SELECT e.OccurredAtTz AS p FROM dbo.Events e), y AS (SELECT MIN(x.p) AS q FROM x) " + Zoned("y.q", "y"),
        Plain("CAST(x.other_name AS timestamp)", "(SELECT e.OccurredAtTz AS other_name FROM dbo.Events e) x")
    };

    [Theory, MemberData(nameof(MaskedForms))]
    [Trait("Category", "Security")]
    public void AMaskedColumnBehindTheValueIsRefused(string sql) => Breaks(SqlTimeZoneRule.MaskedColumn, sql, masks: Mask(MaskKind.Redact));

    [Theory, MemberData(nameof(MaskedForms))]
    [Trait("Category", "Security")]
    public void AColumnTheCallerMayNotKnowIsRefusedWithoutSayingMasked(string sql)
    {
        // A denied column reaches the compiler as a NULL mask.
        foreach (var dialect in Servers)
        {
            var refusal = Refusal(dialect, sql, masks: Mask(MaskKind.Nullify));
            Assert.True(refusal.Rule is SqlTimeZoneRule.UnknownZonedValue or SqlTimeZoneRule.UnknownPlainValue, refusal.Rule.ToString());
        }
    }

    [Theory]
    [InlineData("OccurredAtTz")]
    [InlineData("OccurredAt")]
    [InlineData("Label")]
    [Trait("Category", "Security")]
    public void AHiddenColumnAnswersLikeAColumnThatDoesNotExist(string hidden)
    {
        static (string, SqlTimeZoneRule?, int?, int?, int?) Answer(SqlTimeZoneException e) => (e.Message, e.Rule, e.CallNumber, e.Line, e.Column);
        var masks = Mask(MaskKind.Nullify, hidden.ToLowerInvariant());
        foreach (var dialect in Servers)
        {
            foreach (var form in new Func<string, string>[] { c => Zoned("e." + c), c => Zoned($"MAX(e.{c})"), c => Plain("e." + c), c => Zoned("x.t", $"(SELECT e.{c} AS t FROM dbo.Events e) x") })
            {
                Assert.Equal(Answer(Refusal(dialect, form("NoSuchColumn"), masks: masks)), Answer(Refusal(dialect, form(hidden), masks: masks)));
            }
        }
    }

    // ---- the refusal names the call ----

    [Fact]
    public void TheRefusalNamesTheCallAndItsPosition()
    {
        foreach (var dialect in Servers)
        {
            var refusal = Refusal(dialect, LocalDay.Replace("MAX(e.OccurredAtTz)", "MAX(e.OccurredAt)", StringComparison.Ordinal));
            Assert.Equal((SqlTimeZoneRule.ValueWithoutZone, 3, 8, 14), (refusal.Rule, refusal.CallNumber, refusal.Line, refusal.Column));
        }
    }

    [Fact]
    public void CallsAreCountedInTheOrderOfTheText()
    {
        const string good = "convert_timezone('UTC', 'Europe/Berlin', e.OccurredAt)";
        const string bad = "convert_timezone('Europe/Berlin', e.OccurredAt)";
        string sql = $"SELECT 'convert_timezone(' AS a, MAX({good}) FILTER (WHERE {good} > {good}) OVER (PARTITION BY {good}\n ORDER BY {bad}) FROM dbo.Events e WHERE {bad} IS NULL";
        var ex = Assert.Throws<SqlTimeZoneException>(() => Compile(TargetSqlDialect.PostgreSql, sql));
        Assert.Equal((5, 2, 11), (ex.CallNumber, ex.Line, ex.Column));
    }

    [Theory]
    [InlineData("convert_timezone('UTC', 'Europe/Berlin')", SqlTimeZoneRule.CallForm)]
    [InlineData("convert_timezone(e.Label, e.OccurredAtTz)", SqlTimeZoneRule.ZoneArgument)]
    [InlineData("convert_timezone('UTC', 'Europe/Berlin', e.Label)", SqlTimeZoneRule.NotAPlainTimestamp)]
    [InlineData("convert_timezone('UTC', 'Europe/Berlin', MAX(e.OccurredAt))", SqlTimeZoneRule.NotAPlainTimestamp)]
    [InlineData("convert_timezone('UTC', 'Europe/Berlin', e.NoSuchColumn)", SqlTimeZoneRule.UnknownPlainValue)]
    public void EveryRefusalNamesItsRule(string call, SqlTimeZoneRule rule) => Breaks(rule, $"SELECT {call} FROM dbo.Events e");

    [Fact]
    public void TheCapsNameTheirOwnRules()
    {
        const string call = "convert_timezone('UTC', 'Europe/Berlin', e.OccurredAt)";
        Breaks(SqlTimeZoneRule.TooManyCalls, $"SELECT {string.Join(", ", Enumerable.Repeat(call, 9))} FROM dbo.Events e", call: 9);
        string nested = "e.OccurredAt";
        for (int i = 0; i < 4; i++) nested = $"convert_timezone('UTC', 'Europe/Berlin', {nested})";
        Breaks(SqlTimeZoneRule.NestedTooDeep, $"SELECT {nested} FROM dbo.Events e", call: 4);
    }

    [Fact]
    public void ADmlStatementTracesItsTarget() =>
        Assert.NotNull(Compile(TargetSqlDialect.SqlServer, "UPDATE dbo.Events SET OccurredAt = convert_timezone('UTC', OccurredAtTz) WHERE Id = 1", statements: AllDml));
}
