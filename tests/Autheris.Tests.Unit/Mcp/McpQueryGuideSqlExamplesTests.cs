namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Every SQL example of the agent skill file <c>sql.md</c> (#1828) is compiled against every WebSQL dialect: complete statements must
/// compile everywhere, and each SQL fragment is compiled through a probe statement with the outcome the text states for each dialect.
/// A SQL-looking span that is neither compiled nor explicitly listed as a placeholder fails, so a new example cannot slip in unchecked.
/// Fix the guide text when a probe fails, not the compiler.
/// </summary>
public sealed class McpQueryGuideSqlExamplesTests
{
    private const string Ok = "";

    private static readonly TableIdentity T = new("main", "t");
    private static readonly TableIdentity T2 = new("main", "t2");
    private static readonly TableIdentity Invoices = new("public", "invoices");
    private static readonly TableIdentity Auftraege = new("sales", "auftraege");

    private static readonly IReadOnlyList<TargetSqlDialect> Dialects =
        SqlDialectMapper.AdmittedDialects.Select(SqlDialectMapper.ToTargetDialect).ToArray();

    private static readonly Regex InlineCode = new(@"(?<!`)`([^`\r\n]+)`(?!`)", RegexOptions.Compiled);
    private static readonly Regex FencedBlock = new(@"```[a-z]*\r?\n(.*?)```", RegexOptions.Compiled | RegexOptions.Singleline);
    private static readonly Regex JsonSql = new(@"""sql"":\s*""((?:[^""\\]|\\.)*)""", RegexOptions.Compiled);
    private static readonly Regex CallLike = new(@"\b[A-Za-z_]\w*\s*\(", RegexOptions.Compiled);
    private static readonly Regex SqlWord = new(
        @"\b(SELECT|FROM|WHERE|JOIN|LATERAL|LIMIT|OFFSET|FETCH|TOP|CAST|TRY_CAST|EXTRACT|INTERVAL|TIMESTAMP|DATE|TIME|LIKE|CASE|ORDER|NULLIF|IN|CURRENT_TIMESTAMP|current_date|APPLY|SHOW)\b|\|\||\s[-%/]\s",
        RegexOptions.Compiled);
    private static readonly Regex KeywordsOnly = new(@"^[A-Z_]+(\s+[A-Z_]+)*$", RegexOptions.Compiled);
    private static readonly Regex DataSourcePrefix = new(@"\b\w+\.(\w+\.\w+)\b", RegexOptions.Compiled);
    private static readonly Regex Parameter = new(@"@(\w+)", RegexOptions.Compiled);

    /// <summary>A probe: the statement that exercises a span and the outcome per dialect (<see cref="Ok"/>, an error code, or null for "any refusal").</summary>
    private sealed record Probe(string Sql, Func<TargetSqlDialect, string?> Expected, bool RowPolicy = false);

    private static Func<TargetSqlDialect, string?> All(string expected) => _ => expected;

    private static Func<TargetSqlDialect, string?> OkExcept(string code, params TargetSqlDialect[] refused) => d => refused.Contains(d) ? code : Ok;

    private static DialectCapabilities Caps(TargetSqlDialect d) => DialectCapabilityTable.Default.Get(d);

    /// <summary>A <c>try_*</c> arithmetic span: accepted with and without a row policy where the source has it, not permitted elsewhere (#2007).</summary>
    private static Probe[] TryArithmetic(string name) =>
    [
        new($"SELECT {name}(a, b) AS r FROM t", d => Caps(d).HasTryArithmetic ? Ok : GovernedSqlErrorCodes.FunctionNotPermitted, RowPolicy: true),
        new($"SELECT {name}(a, b) AS r FROM t", d => Caps(d).HasTryArithmetic ? Ok : GovernedSqlErrorCodes.FunctionNotPermitted)
    ];

    /// <summary>A statement with <c>convert_timezone</c>: accepted where the source has the function; under a row policy a cast of a parameter is not.</summary>
    private static Probe[] Zoned(string sql) => [.. ZonedWithoutPolicy(sql), .. ZonedWithoutPolicy(sql).Select(p => p with
    {
        Expected = d => sql.Contains("CAST(@", StringComparison.Ordinal) && p.Expected(d) == Ok ? GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed : p.Expected(d),
        RowPolicy = true
    })];

    private static Probe[] ZonedWithoutPolicy(string sql) => [new(sql, d => Caps(d).SupportsTimeZoneConversion ? Ok : GovernedSqlErrorCodes.FunctionNotPermitted)];

    /// <summary>A recursive CTE body without the keyword: an anchor and a recursive member that reads <c>r</c>.</summary>
    private const string Steps = "r (k) AS (SELECT x FROM t WHERE x = 1 UNION ALL SELECT t.x FROM t JOIN r ON t.x = r.k + 1) SELECT k FROM r";

    /// <summary>The SQL fragments of the guide and how each is compiled. The keys are the spans exactly as the guide renders them.</summary>
    private static readonly Dictionary<string, Probe[]> Fragments = new(StringComparer.Ordinal)
    {
        // Masked aggregates
        ["COALESCE(SUM(x), 0)"] = [new("SELECT COALESCE(SUM(x), 0) AS s FROM t", All(Ok))],
        // Dialect & Names
        ["TOP n"] = [new("SELECT TOP 5 x FROM t", All(GovernedSqlErrorCodes.SyntaxError))],
        ["OFFSET 10 LIMIT 50"] = [new("SELECT x FROM t ORDER BY x OFFSET 10 LIMIT 50", All(Ok))],
        ["OFFSET 10 ROWS FETCH NEXT 50 ROWS ONLY"] = [new("SELECT x FROM t ORDER BY x OFFSET 10 ROWS FETCH NEXT 50 ROWS ONLY", All(Ok))],
        ["LIMIT m OFFSET n"] = [new("SELECT x FROM t ORDER BY x LIMIT 50 OFFSET 10", All(GovernedSqlErrorCodes.SyntaxError))],
        ["LEFT JOIN LATERAL (SELECT ... FROM <table2> WHERE <table2>.<key> = <table1>.<key> ORDER BY <ts> DESC LIMIT 1) AS latest ON true"] =
        [
            new("SELECT t.x, latest.ts FROM t LEFT JOIN LATERAL (SELECT ts FROM t2 WHERE t2.x = t.x ORDER BY ts DESC LIMIT 1) AS latest ON true",
                d => Caps(d).SupportsLateral ? Ok : GovernedSqlErrorCodes.ConstructNotSupported)
        ],
        ["CROSS JOIN LATERAL"] =
        [
            new("SELECT t.x, latest.ts FROM t CROSS JOIN LATERAL (SELECT ts FROM t2 WHERE t2.x = t.x ORDER BY ts DESC LIMIT 1) AS latest",
                d => Caps(d).SupportsLateral ? Ok : GovernedSqlErrorCodes.ConstructNotSupported)
        ],

        // Language Rules
        ["TIMESTAMP '2026-10-01 00:00:00'"] =
        [
            new("SELECT x FROM t WHERE created_at >= TIMESTAMP '2026-10-01 00:00:00'", All(Ok)),
            new("SELECT x FROM t WHERE created_at >= TIMESTAMP '2026-10-01T00:00:00'", All(Ok))
        ],
        ["DATE '2026-10-01'"] = [new("SELECT x FROM t WHERE created_at >= DATE '2026-10-01'", All(Ok))],
        ["TIME '08:30:00'"] =
            [new("SELECT x, TIME '08:30:00' AS at FROM t", OkExcept(GovernedSqlErrorCodes.ConstructNotSupported, TargetSqlDialect.Oracle, TargetSqlDialect.Databricks))],
        ["TIMESTAMP '2026-10-01 00:00:00 UTC'"] =
            [new("SELECT x FROM t WHERE created_at >= TIMESTAMP '2026-10-01 00:00:00 UTC'", All(GovernedSqlErrorCodes.ConstructNotSupported))],
        ["CURRENT_TIMESTAMP - INTERVAL '30' DAY"] = [new("SELECT x FROM t WHERE created_at >= CURRENT_TIMESTAMP - INTERVAL '30' DAY", All(Ok))],
        ["current_date - INTERVAL '1' MONTH"] = [new("SELECT x FROM t WHERE created_at >= current_date - INTERVAL '1' MONTH", All(Ok))],
        ["INTERVAL '-30' DAY"] = [new("SELECT x FROM t WHERE created_at >= CURRENT_TIMESTAMP + INTERVAL '-30' DAY", All(GovernedSqlErrorCodes.ConstructNotSupported))],
        ["EXTRACT(field FROM x)"] =
        [
            .. new[] { "YEAR", "QUARTER", "MONTH", "WEEK", "DAY", "DAY_OF_YEAR", "HOUR", "MINUTE", "SECOND" }
                .Select(f => new Probe($"SELECT extract({f} FROM created_at) AS p FROM t", All(Ok))),
            new("SELECT extract(DAY_OF_WEEK FROM created_at) AS p FROM t", OkExcept(GovernedSqlErrorCodes.ConstructNotSupported, TargetSqlDialect.Oracle)),
            new("SELECT extract(YEAR_OF_WEEK FROM created_at) AS p FROM t",
                OkExcept(GovernedSqlErrorCodes.ConstructNotSupported, TargetSqlDialect.SqlServer, TargetSqlDialect.Oracle))
        ],
        ["date_trunc('month', x)"] = [new("SELECT date_trunc('month', created_at) AS m FROM t", All(Ok))],
        ["date_add('day', n, x)"] = [new("SELECT date_add('day', 3, created_at) AS m FROM t", All(Ok))],
        ["year(x)"] = [new("SELECT year(created_at) AS m FROM t", All(Ok))],
        ["second(x)"] = [new("SELECT second(created_at) AS m FROM t", All(Ok))],
        ["mod(a, b)"] = [new("SELECT mod(a, b) AS m FROM t", All(Ok))],
        ["a % b"] = [new("SELECT a % b AS m FROM t", All(Ok))],
        ["CAST(x AS varchar)"] = [new("SELECT concat(CAST(x AS varchar), '-', label) AS l FROM t", All(Ok))],
        ["datename(month, x)"] =
        [
            new("SELECT datename(month, created_at) AS n FROM t",
                OkExcept(GovernedSqlErrorCodes.FunctionNotPermitted, TargetSqlDialect.PostgreSql, TargetSqlDialect.Oracle, TargetSqlDialect.Databricks))
        ],
        ["col LIKE @p"] = [new("SELECT x FROM t WHERE col LIKE @p", All(Ok))],
        ["col LIKE '%' || @p || '%'"] = [new("SELECT x FROM t WHERE col LIKE '%' || @p || '%'", All(Ok))],
        ["POSITION(expr IN col) > 0"] =
        [
            new("SELECT x FROM t WHERE POSITION(label IN col) > 0", All(Ok)),
            new("SELECT x FROM t WHERE col LIKE concat('%', label)", OkExcept(GovernedSqlErrorCodes.ConstructNotSupported, TargetSqlDialect.SqlServer))
        ],
        [McpQueryGuideBuilder.SelectableSortPattern] = [new("SELECT id, name, created FROM t " + McpQueryGuideBuilder.SelectableSortPattern, All(Ok))],
        ["a / NULLIF(b, 0)"] =
        [
            new("SELECT a / NULLIF(b, 0) AS r FROM t", d => Caps(d).HasEvaluationFence ? Ok : GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed, RowPolicy: true),
            new("SELECT a / 2 AS r FROM t", All(Ok), RowPolicy: true),
            new("SELECT a / NULLIF(b, 0) AS r FROM t", All(Ok))
        ],
        ["try_divide(a, b)"] = TryArithmetic("try_divide"),
        ["try_add(a, b)"] = TryArithmetic("try_add"),
        ["try_subtract(a, b)"] = TryArithmetic("try_subtract"),
        ["try_multiply(a, b)"] = TryArithmetic("try_multiply"),
        ["TRY_CAST(x AS ...)"] =
        [
            new("SELECT TRY_CAST(label AS integer) AS n FROM t", d => Caps(d).SupportsTryCast ? Ok : GovernedSqlErrorCodes.ConstructNotSupported, RowPolicy: true),
            new("SELECT TRY_CAST(label AS integer) AS n FROM t", d => Caps(d).SupportsTryCast ? Ok : GovernedSqlErrorCodes.ConstructNotSupported)
        ],
        ["CAST(x AS ...)"] =
        [
            new("SELECT CAST(label AS integer) AS n FROM t",
                d => Caps(d).HasEvaluationFence ? Ok : GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed, RowPolicy: true)
        ],

        // Parameters
        ["IN (@ids)"] = [new("SELECT x FROM t WHERE x IN (@ids)", All(Ok))],
        ["NOT IN (@ids)"] = [new("SELECT x FROM t WHERE x NOT IN (@ids)", All(Ok))],

        // Recursion (WITH RECURSIVE); the probes compile with recursion enabled
        ["WITH RECURSIVE r (col, ...) AS (<anchor> UNION ALL <recursive member that reads r>) SELECT ... FROM r"] =
        [
            new($"WITH RECURSIVE {Steps}", All(Ok)),
            new($"WITH {Steps}", All(GovernedSqlErrorCodes.ConstructNotSupported))
        ],
        ["OPTION (MAXRECURSION n)"] = [new($"WITH RECURSIVE {Steps} OPTION (MAXRECURSION 5)", All(GovernedSqlErrorCodes.SyntaxError))],
        ["SELECT x.* FROM (SELECT ... ORDER BY ... LIMIT 1) AS x"] =
        [
            new("WITH RECURSIVE r (k) AS (SELECT x.* FROM (SELECT x AS k FROM t ORDER BY x LIMIT 1) AS x UNION ALL SELECT t.x FROM t JOIN r ON t.x = r.k + 1) SELECT k FROM r",
                All(Ok))
        ],
        ["(SELECT ... LIMIT 1) UNION ALL ..."] =
        [
            new("WITH RECURSIVE r (k) AS ((SELECT x FROM t ORDER BY x LIMIT 1) UNION ALL SELECT t.x FROM t JOIN r ON t.x = r.k + 1) SELECT k FROM r",
                All(GovernedSqlErrorCodes.ConstructNotSupported))
        ],
        ["SELECT n.k FROM (SELECT t.k, ROW_NUMBER() OVER (ORDER BY t.k) AS rn FROM <table> AS t JOIN r AS p ON t.k > p.k) AS n WHERE n.rn = 1"] =
        [
            new("WITH RECURSIVE r (k) AS (SELECT x FROM t2 WHERE x = 1 UNION ALL SELECT n.k FROM (SELECT t.x AS k, ROW_NUMBER() OVER (ORDER BY t.x) AS rn FROM t2 AS t JOIN r AS p ON t.x > p.k) AS n WHERE n.rn = 1) SELECT k FROM r",
                All(Ok))
        ],

        // Time Stamps & Time Zones
        ["convert_timezone('UTC', 'Europe/Berlin', ts)"] =
            [new("SELECT convert_timezone('UTC', 'Europe/Berlin', ts) AS l FROM t", d => Caps(d).SupportsTimeZoneConversion ? Ok : GovernedSqlErrorCodes.FunctionNotPermitted)],
        ["convert_timezone('Europe/Berlin', CURRENT_TIMESTAMP)"] = Zoned("SELECT convert_timezone('Europe/Berlin', CURRENT_TIMESTAMP) AS l FROM t"),
        ["CAST(convert_timezone('Europe/Berlin', CURRENT_TIMESTAMP) AS date)"] = Zoned("SELECT CAST(convert_timezone('Europe/Berlin', CURRENT_TIMESTAMP) AS date) AS l FROM t"),
        ["convert_timezone('Europe/Berlin', ts)"] = Zoned("SELECT x FROM t WHERE convert_timezone('Europe/Berlin', tsz) >= CAST(@day AS timestamp)"),
        ["ts >= convert_timezone('Europe/Berlin', 'UTC', CAST(@day AS timestamp)) AND ts < convert_timezone('Europe/Berlin', 'UTC', date_add('day', 1, CAST(@day AS timestamp)))"] =
            Zoned("SELECT x FROM t WHERE tsz >= convert_timezone('Europe/Berlin', 'UTC', CAST(@day AS timestamp)) AND tsz < convert_timezone('Europe/Berlin', 'UTC', date_add('day', 1, CAST(@day AS timestamp)))"),
        ["TIMESTAMP '2026-03-29 00:00:00'"] =
            Zoned("SELECT x FROM t WHERE tsz >= convert_timezone('Europe/Berlin', 'UTC', TIMESTAMP '2026-03-29 00:00:00') AND tsz < convert_timezone('Europe/Berlin', 'UTC', date_add('day', 1, TIMESTAMP '2026-03-29 00:00:00'))"),
        ["current_date"] = [new("SELECT current_date AS d FROM t", All(Ok))],
        ["CAST(zoned_ts AS timestamp)"] =
        [
            new("SELECT CAST(tsz AS timestamp) AS l FROM t", All(Ok)),
            new("SELECT convert_timezone('UTC', 'Europe/Berlin', CAST(tsz AS timestamp)) AS l FROM t",
                d => Caps(d).SupportsTimeZoneConversion ? GovernedSqlErrorCodes.TimeZoneArgument : GovernedSqlErrorCodes.FunctionNotPermitted)
        ],
        ["CAST(ts AS timestamp)"] = [new("SELECT CAST(ts AS timestamp) AS l FROM t", All(Ok))],
    };

    /// <summary>SQL-looking spans that are placeholders, keywords with placeholders, emitted target SQL or type names; never compiled.</summary>
    private static readonly HashSet<string> NotCompilable = new(StringComparer.Ordinal)
    {
        "LIMIT n", "OFFSET n", "LIMIT m", "<dataSource>.<schema>.<table>", "<schema>.<table>", "TOP (n)", "ON true",
        "SELECT <expression>", "SELECT <expression> FROM <source>.<schema>.<table> LIMIT 1", "SHOW FUNCTIONS FROM <source>",
        "EXTRACT(...)", "date_trunc(...)", "concat(...)", "||", "CASE @sort WHEN ... THEN <column> END", "SELECT *", "SELECT t.*",
        "JOIN ... ON", "LIKE '%date%'", "convert_timezone(to_zone, zoned_ts)", "convert_timezone(from_zone, to_zone, ts)",
        "decimal(12,2)", "timestamp(3) with time zone", "COUNT(*)", "ORDER BY ... LIMIT",
        "OVER (...)", "CAST(... AS type)",
    };

    /// <summary>The guide with recursive CTEs enabled and disabled, so the examples of both variants of the recursion section are checked.</summary>
    private static string SqlPart() => SqlPart(recursion: true) + "\n" + SqlPart(recursion: false);

    private static string SqlPart(bool recursion) =>
        McpQueryGuideBuilder.BuildParts(switches: null, new GraphQLOptions(), webSqlOptions: new WebSqlOptions { Enabled = true, AllowRecursiveCte = recursion })
            .Single(p => p.FileName == McpQueryGuideBuilder.SqlFileName).Content;

    private static IEnumerable<string> Spans(string markdown)
    {
        foreach (Match block in FencedBlock.Matches(markdown))
        {
            yield return block.Groups[1].Value;
        }

        foreach (Match span in InlineCode.Matches(FencedBlock.Replace(markdown, string.Empty)))
        {
            yield return span.Groups[1].Value;
        }
    }

    private static bool LooksLikeSql(string span)
    {
        var s = span.Trim();
        if (s.Length == 0 || s[0] is '{' or '"' or '/' or '?' || KeywordsOnly.IsMatch(s))
        {
            return false;
        }

        return CallLike.IsMatch(s) || SqlWord.IsMatch(s);
    }

    private static string Describe(string code) => code == Ok ? "accepted" : code;

    [Fact]
    public void EverySqlSpan_IsCompiledOrExplicitlyNotCompilable()
    {
        var unclassified = Spans(SqlPart())
            .Where(s => !JsonSql.IsMatch(s) && LooksLikeSql(s) && !Fragments.ContainsKey(s) && !NotCompilable.Contains(s))
            .Distinct()
            .ToArray();

        unclassified.ShouldBeEmpty("sql.md has SQL examples without a probe in McpQueryGuideSqlExamplesTests.Fragments: " + string.Join(" | ", unclassified));
    }

    [Fact]
    public void CompleteStatements_CompileOnEveryDialect()
    {
        var statements = Spans(SqlPart()).SelectMany(s => JsonSql.Matches(s).Select(m => Regex.Unescape(m.Groups[1].Value))).Distinct().ToArray();
        statements.ShouldNotBeEmpty();

        var failures = (from sql in statements
                        from dialect in Dialects
                        let refusal = Refusal(DataSourcePrefix.Replace(sql, "$1"), dialect, rowPolicy: false)
                        where refusal != Ok
                        select $"{dialect}: {sql} -> {refusal}").ToArray();

        failures.ShouldBeEmpty();
    }

    [Fact]
    public void Fragments_HaveTheStatedOutcomeOnEveryDialect()
    {
        var spans = Spans(SqlPart()).ToHashSet(StringComparer.Ordinal);
        var failures = new List<string>();
        foreach (var (span, probes) in Fragments.Where(f => spans.Contains(f.Key)))
        {
            foreach (var probe in probes)
            {
                foreach (var dialect in Dialects)
                {
                    var expected = probe.Expected(dialect);
                    var actual = Refusal(probe.Sql, dialect, probe.RowPolicy);
                    if (expected is null ? actual == Ok : actual != expected)
                    {
                        failures.Add($"`{span}` on {dialect}{(probe.RowPolicy ? " (row policy)" : string.Empty)}: {probe.Sql} -> {Describe(actual)}, expected {(expected is null ? "a refusal" : Describe(expected))}");
                    }
                }
            }
        }

        failures.ShouldBeEmpty();
    }

    [Fact]
    public void DialectRules_AreGeneratedFromTheCapabilityTable()
    {
        var guide = SqlPart();

        guide.ShouldContain("- **Tables with a row policy:** " + SqlDialectGuidance.RowPolicyRule);
        guide.ShouldContain(SqlDialectGuidance.LateralNote);
        guide.ShouldContain(SqlDialectGuidance.TimeZoneNote);
        guide.ShouldContain($"On {Names(c => c.HasEvaluationFence)} sources the row policy is applied before the statement's expressions");
        guide.ShouldContain($"`TRY_CAST(x AS ...)` instead of `CAST` on {Names(c => c.HasEvaluationFence && c.SupportsTryCast)} sources");
        guide.ShouldContain($"On {Names(c => !c.SupportsTryCast && c.HasEvaluationFence)} sources `TRY_CAST` is refused");
        guide.ShouldContain($"On {Names(c => !c.HasEvaluationFence)} sources an expression that could raise an error on a hidden row");
        guide.ShouldContain($"write `try_divide(a, b)` for a division by a column (and `try_add(a, b)`, `try_subtract(a, b)` or `try_multiply(a, b)` for other arithmetic over columns) on {Names(c => !c.HasEvaluationFence && c.HasTryArithmetic)} sources");
        guide.ShouldContain($"{Names(c => !c.SupportsLateral)} sources refuse `LATERAL`");
        guide.ShouldContain($"`convert_timezone` is not available on {Names(c => !c.SupportsTimeZoneConversion)} sources");
        guide.ShouldContain("`TIME '08:30:00'` (not on Oracle and Databricks sources)");
        SqlDialectGuidance.TryCastHint.ShouldContain($"On {Names(c => !c.SupportsTryCast && c.HasEvaluationFence)} data sources write CAST(x AS ...) instead");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RowPolicy_CastOverColumn_AcceptedWhereGuideSaysSo()
    {
        SqlDialectGuidance.FencedWithoutTryCast.ShouldNotBeEmpty();
        foreach (var dialect in SqlDialectGuidance.FencedWithoutTryCast.Select(SqlDialectMapper.ToTargetDialect))
        {
            Refusal("SELECT CAST(label AS integer) AS n FROM t", dialect, rowPolicy: true).ShouldBe(Ok);
            Refusal("SELECT TRY_CAST(label AS integer) AS n FROM t", dialect, rowPolicy: true).ShouldBe(GovernedSqlErrorCodes.ConstructNotSupported);
        }

        foreach (var dialect in SqlDialectGuidance.WithTryCast.Select(SqlDialectMapper.ToTargetDialect))
        {
            Refusal("SELECT TRY_CAST(label AS integer) AS n FROM t", dialect, rowPolicy: true).ShouldBe(Ok);
        }
    }

    private static string Names(Func<DialectCapabilities, bool> predicate)
    {
        var names = SqlDialectMapper.AdmittedDialects.Where(d => predicate(Caps(SqlDialectMapper.ToTargetDialect(d)))).Select(SqlDialectMapper.DisplayName).ToArray();
        return names.Length == 1 ? names[0] : string.Join(", ", names[..^1]) + " and " + names[^1];
    }

    private static string Refusal(string sql, TargetSqlDialect dialect, bool rowPolicy)
    {
        sql = Parameter.Replace(sql, "__param_$1");
        var zoneLess = dialect == TargetSqlDialect.SqlServer ? "datetime2" : "TIMESTAMP";   // a zone-less column as the guide names it
        var catalog = new InMemoryTableCatalog(
            [
                new TableCatalogEntry(T,
                [
                    new CatalogColumn("id", "INTEGER"), new CatalogColumn("x", "INTEGER"), new CatalogColumn("a", "INTEGER"), new CatalogColumn("b", "INTEGER"),
                    new CatalogColumn("name", "VARCHAR"), new CatalogColumn("created", "TIMESTAMP"), new CatalogColumn("created_at", "TIMESTAMP"),
                    new CatalogColumn("label", "VARCHAR"), new CatalogColumn("col", "VARCHAR"), new CatalogColumn("ts", zoneLess),
                    new CatalogColumn("tsz", dialect switch { TargetSqlDialect.SqlServer => "datetimeoffset", TargetSqlDialect.PostgreSql => "timestamptz", _ => "TIMESTAMP WITH TIME ZONE" })
                ], 1),
                new TableCatalogEntry(T2, [new CatalogColumn("x", "INTEGER"), new CatalogColumn("ts", "TIMESTAMP"), new CatalogColumn("label", "VARCHAR")], 1),
                new TableCatalogEntry(Invoices,
                [
                    new CatalogColumn("id", "INTEGER"), new CatalogColumn("status", "VARCHAR"), new CatalogColumn("amount", "DECIMAL(12,2)"),
                    new CatalogColumn("created_at", "TIMESTAMP"), new CatalogColumn("label", "VARCHAR")
                ], 1),
                new TableCatalogEntry(Auftraege,
                [
                    new CatalogColumn("auftrag", "INTEGER"), new CatalogColumn("kunde", "VARCHAR"), new CatalogColumn("werk", "VARCHAR"),
                    new CatalogColumn("betrag", "DECIMAL(12,2)"), new CatalogColumn("datum", "DATE"), new CatalogColumn("label", "VARCHAR")
                ], 1)
            ],
            "main");
        var policies = new Policies(rowPolicy);
        try
        {
            new FastSqlEngine { ParseTimeout = TimeSpan.Zero, ParseConcurrencyLimiter = new SemaphoreSlim(1, 1) }.Compile(
                sql.AsMemory(),
                new CompileRequest
                {
                    TargetDialect = dialect,
                    TokenGuards = SqlTokenSecurityOptions.Strict,
                    TranslateTrinoDateFunctions = true,
                    TimeZoneConversionAvailable = true,
                    AllowRecursiveCte = true,
                    AllowedFunctions = SqlFunctionAllowlists.EffectiveWebSql(dialect, null),
                    Policy = new GovernancePolicy
                    {
                        RowFilters = policies, Masks = policies, Catalog = catalog,                     },
                },
                CancellationToken.None);
            return Ok;
        }
        catch (Exception ex)
        {
            return SqlCompilerErrorMapper.TryMap(ex, out var mapping) ? mapping.Code : ex.GetType().Name;
        }
    }

    /// <summary>No masks; with a row policy, a caller-dependent row filter (<c>label = 'EU'</c>) on every table.</summary>
    private sealed class Policies(bool rowPolicy) : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => rowPolicy;

        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.Create(
            new BinaryExpression(
                new ColumnReference(new SqlQualifiedName([new SqlIdentifier("label", true)])),
                BinaryOperator.Equal,
                new PolicyParameterExpression("__pol_region", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__pol_region"] = new("EU", SqlParameterType.String) });

        public bool HasMask(TableIdentity table, string column) => false;

        public MaskSpec GetMask(TableIdentity table, string column) => default!;
    }
}
