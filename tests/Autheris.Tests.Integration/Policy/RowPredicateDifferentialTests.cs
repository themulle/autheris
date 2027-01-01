namespace Autheris.Tests.Integration.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Application.Policy;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using DuckDB.NET.Data;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// #1859: the row-policy predicate IR (<see cref="PolicyPredicate"/>) has two backends: the SQL backend (<see cref="PolicyPredicateRenderer"/>,
/// the text every SQL channel binds) and the in-memory backend (<see cref="PolicyPredicateRowEvaluator"/>, used by change detection,
/// cross-source relation rows, streaming and non-SQL sources). This differential test evaluates both on the same rows for every policy shape
/// the policy sources produce, on an in-process DuckDB. The in-memory backend must never keep a row the SQL backend excludes, must agree
/// exactly whenever it reports the shape as enforceable except for the pinned rows whose text comparison depends on the collation, and the
/// shapes it refuses are pinned so its coverage cannot shrink unnoticed.
/// It lives here because it opens a database (in-process, no container); unit tests open none.
/// </summary>
[Trait("Category", "Security")]
public sealed class RowPredicateDifferentialTests
{
    private const string Alias = RowFilterAliases.Target;

    private static readonly TableMetadata Metadata = new()
    {
        Identifier = new TableIdentifier("diff", "public", "data"),
        Table = new Table { SourceName = "diff", SchemaName = "public", TableName = "data", SourceType = "DuckDb", DataSourceType = DataSourceType.Sql, IsActive = true },
        PrimaryKeyColumns = ["id"],
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "bigint" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "amount", DataType = "bigint" },
            new TableColumn { ColumnName = "price", DataType = "decimal(18,2)" },
            new TableColumn { ColumnName = "created", DataType = "timestamp" },
            new TableColumn { ColumnName = "active", DataType = "boolean" },
            new TableColumn { ColumnName = "code", DataType = "varchar" },
            new TableColumn { ColumnName = "alt_region", DataType = "varchar" }
        ]
    };

    // NULLs in every nullable column, case and accent variants, LIKE metacharacters in the data, numeric and date boundaries.
    private static readonly object?[][] Data =
    [
        [1L, "EU", 10L, 10.00m, new DateTime(2024, 1, 1), true, "A-1", "EU"],
        [2L, "eu", 20L, 20.50m, new DateTime(2024, 6, 30, 23, 59, 59), false, "a_1", "US"],
        [3L, "US", null, 0.00m, new DateTime(2023, 12, 31), null, "100%", null],
        [4L, null, -5L, -1.25m, new DateTime(2025, 2, 28), true, "A%1", "EU"],
        [5L, "EU ", 0L, 99999.99m, new DateTime(2024, 1, 1, 0, 0, 1), false, "b\\1", "EU "],
        [6L, "Ä", 100L, 100.00m, new DateTime(2024, 3, 15), true, "AB", "Ä"],
        [7L, "", 7L, 7.00m, new DateTime(2024, 1, 1), null, "", ""],
        [8L, "APAC", long.MaxValue, 0.01m, new DateTime(2000, 1, 1), true, "_", "apac"],
        [9L, "EU", long.MinValue, null, null, false, null, "EU"],
    ];

    private static readonly string[] ColumnNames = ["id", "region", "amount", "price", "created", "active", "code", "alt_region"];

    /// <summary>Shapes the in-memory backend refuses (deny-all, reported as unsupported). Shrinking this set is progress; growing it is not.</summary>
    private static readonly HashSet<string> PinnedUnsupported = new(StringComparer.Ordinal)
    {
        "function_lower",
        "arithmetic",
        "negate",
    };

    /// <summary>
    /// Rows that DuckDB (binary collation) returns and the in-memory backend withholds: the comparison differs only in case or trailing space,
    /// so a source with another collation excludes them (INF-09). Pinned per shape; every other row must agree exactly.
    /// </summary>
    private static readonly Dictionary<string, long[]> CollationDependentRows = new(StringComparer.Ordinal)
    {
        ["ne_string"] = [2L, 5L],
        ["not_in_list"] = [2L, 5L],
        ["is_distinct_from"] = [2L, 5L],
        ["consent_neq"] = [2L, 5L],
        ["consent_allow_and_deny"] = [2L, 5L],
        ["not_and_or"] = [2L, 5L],
        ["not_like_literal"] = [2L],
        ["ge_string_unicode"] = [2L],
    };

    public static IEnumerable<object[]> Shapes() => ShapeFactories().Select(s => new object[] { s.Key });

    [Theory]
    [MemberData(nameof(Shapes))]
    public void InMemory_never_returns_a_row_the_sql_backend_excludes(string shape)
    {
        var predicate = Build(shape);
        var sqlIds = RunSql(predicate);
        PolicyPredicateRowEvaluator.TryFilter(Rows(), predicate, Metadata, out var kept);

        Ids(kept).ShouldBeSubsetOf(sqlIds, $"shape '{shape}': the in-memory backend kept a row the SQL backend excludes");
    }

    [Theory]
    [MemberData(nameof(Shapes))]
    public void Enforceable_shapes_agree_exactly(string shape)
    {
        var predicate = Build(shape);
        var outcome = PolicyPredicateRowEvaluator.TryFilter(Rows(), predicate, Metadata, out var kept);
        if (outcome == RowPredicateOutcome.Unsupported)
        {
            PinnedUnsupported.ShouldContain(shape, $"shape '{shape}' became unsupported by the in-memory backend");
            return;
        }

        PinnedUnsupported.ShouldNotContain(shape, $"shape '{shape}' is enforceable now: remove it from the pinned set");
        var sqlIds = RunSql(predicate);
        var withheld = CollationDependentRows.GetValueOrDefault(shape, []);
        withheld.ShouldBeSubsetOf(sqlIds, $"shape '{shape}': a pinned collation-dependent row is not returned by the SQL backend");
        Ids(kept).ShouldBe(sqlIds.Except(withheld), ignoreOrder: true, $"shape '{shape}': SQL and in-memory backends disagree");
    }

    /// <summary>A text column can carry numbers (it is also the default of a column without a type), so its rows decide: a text never equals a number.</summary>
    [Fact]
    public void A_number_against_a_text_column_keeps_no_row_with_a_text()
    {
        var predicate = PolicyPredicate.Create(
            new BinaryExpression(new ColumnReference(new SqlQualifiedName("region")), BinaryOperator.Equal, new LiteralExpression(7L, LiteralType.Integer)),
            new Dictionary<string, PolicyValue>());

        PolicyPredicateRowEvaluator.TryFilter(Rows(), predicate, Metadata, out var kept).ShouldBe(RowPredicateOutcome.Enforceable);
        kept.ShouldBeEmpty();
    }

    [Fact]
    public void Unsupported_shapes_are_pinned_and_deny_all()
    {
        foreach (var shape in PinnedUnsupported)
        {
            var predicate = Build(shape);
            PolicyPredicateRowEvaluator.TryFilter(Rows(), predicate, Metadata, out var kept).ShouldBe(RowPredicateOutcome.Unsupported, shape);
            kept.ShouldBeEmpty(shape);
            PolicyPredicateRowEvaluator.Filter(Rows(), predicate, Metadata).ShouldBeEmpty(shape);
            foreach (var row in Rows())
            {
                PolicyPredicateRowEvaluator.Matches(row, predicate, Metadata).ShouldBeFalse(shape);
            }
        }
    }

    [Theory]
    [MemberData(nameof(Shapes))]
    public void Single_row_matcher_agrees_with_the_set_backend(string shape)
    {
        var predicate = Build(shape);
        PolicyPredicateRowEvaluator.TryFilter(Rows(), predicate, Metadata, out var kept);
        var single = Rows().Where(r => PolicyPredicateRowEvaluator.Matches(r, predicate, Metadata)).ToList();

        Ids(single).ShouldBe(Ids(kept), ignoreOrder: true, shape);
    }

    [Fact]
    public void A_row_without_a_referenced_column_is_dropped_by_both_entry_points()
    {
        var predicate = Build("eq_string");
        var row = new Dictionary<string, object?> { ["id"] = 1L };

        PolicyPredicateRowEvaluator.Matches(row, predicate, Metadata).ShouldBeFalse();
        PolicyPredicateRowEvaluator.TryFilter([row], predicate, Metadata, out var kept).ShouldBe(RowPredicateOutcome.Enforceable);
        kept.ShouldBeEmpty();
    }

    private static PolicyPredicate Build(string shape)
    {
        var namer = new PolicyParameterNamer();
        var built = ShapeFactories()[shape](namer);
        return built.Predicate ?? PolicyPredicate.Create(built.Expression!, namer.Values);
    }

    private sealed record Shape(Expression? Expression, PolicyPredicate? Predicate);

    private static Dictionary<string, Func<PolicyParameterNamer, Shape>> ShapeFactories()
    {
        static ColumnReference C(string name) => PolicyParameterNamer.Column(name);
        static Expression S(PolicyParameterNamer n, string v) => n.Add(new PolicyValue(v, SqlParameterType.String));
        static Expression L(PolicyParameterNamer n, long v) => n.Add(new PolicyValue(v, SqlParameterType.Int64));
        static Expression D(PolicyParameterNamer n, decimal v) => n.Add(new PolicyValue(v, SqlParameterType.Decimal));
        static Expression T(PolicyParameterNamer n, DateTime v) => n.Add(new PolicyValue(v, SqlParameterType.Timestamp));
        static Expression B(PolicyParameterNamer n, bool v) => n.Add(new PolicyValue(v, SqlParameterType.Boolean));
        static Shape E(Expression e) => new(e, null);
        static Expression Bin(Expression l, BinaryOperator op, Expression r) => new BinaryExpression(l, op, r);
        static Expression Lit(string v) => new LiteralExpression(v, LiteralType.String);
        static Expression Null() => new LiteralExpression(null, LiteralType.Null);

        static Shape Consent(params ConsentRowFilter[] filters) =>
            new(null, new TypedRowFilterBuilder().BuildCombined([filters], [], default, TargetSqlDialect.DuckDb)!);

        static Shape ConsentAllowDeny(ConsentRowFilter[] allow, ConsentRowFilter[] deny) =>
            new(null, new TypedRowFilterBuilder().BuildCombined([allow], [deny], default, TargetSqlDialect.DuckDb)!);

        // The parse dialect only selects the function allowlist; the predicate itself is dialect-free.
        static Shape Admin(string text) =>
            new(null, new RowPolicyFactory(new PolicyPredicateRenderer(), new PolicyExpressionParser(FastSqlEngine.Default))
                .ParseAdminPredicate(text, default, ColumnNames, DatabaseDialect.PostgreSql));

        static ConsentRowFilter F(string column, string op, string type, string json, int group = 0) =>
            new() { ColumnName = column, Operator = op, ValueType = type, ValueJson = json, FilterGroup = group };

        return new(StringComparer.Ordinal)
        {
            ["eq_string"] = n => E(Bin(C("region"), BinaryOperator.Equal, S(n, "EU"))),
            ["ne_string"] = n => E(Bin(C("region"), BinaryOperator.NotEqual, S(n, "EU"))),
            ["lt_string"] = n => E(Bin(C("region"), BinaryOperator.LessThan, S(n, "EU"))),
            ["ge_string_unicode"] = n => E(Bin(C("region"), BinaryOperator.GreaterThanOrEqual, S(n, "Z"))),
            ["eq_empty_string"] = n => E(Bin(C("region"), BinaryOperator.Equal, S(n, ""))),
            ["eq_trailing_space"] = n => E(Bin(C("region"), BinaryOperator.Equal, S(n, "EU "))),
            ["eq_long"] = n => E(Bin(C("amount"), BinaryOperator.Equal, L(n, 20))),
            ["gt_long"] = n => E(Bin(C("amount"), BinaryOperator.GreaterThan, L(n, 0))),
            ["le_long_max"] = n => E(Bin(C("amount"), BinaryOperator.LessThanOrEqual, L(n, long.MaxValue))),
            ["lt_decimal"] = n => E(Bin(C("price"), BinaryOperator.LessThan, D(n, 20.50m))),
            ["eq_decimal_scale"] = n => E(Bin(C("price"), BinaryOperator.Equal, D(n, 10m))),
            ["decimal_vs_long"] = n => E(Bin(C("price"), BinaryOperator.GreaterThanOrEqual, L(n, 10))),
            ["ge_timestamp"] = n => E(Bin(C("created"), BinaryOperator.GreaterThanOrEqual, T(n, new DateTime(2024, 1, 1)))),
            ["lt_timestamp"] = n => E(Bin(C("created"), BinaryOperator.LessThan, T(n, new DateTime(2024, 1, 1, 0, 0, 1)))),
            ["eq_bool"] = n => E(Bin(C("active"), BinaryOperator.Equal, B(n, true))),
            ["ne_bool"] = n => E(Bin(C("active"), BinaryOperator.NotEqual, B(n, true))),
            ["column_vs_column"] = _ => E(Bin(C("region"), BinaryOperator.Equal, C("alt_region"))),
            ["and"] = n => E(Bin(Bin(C("region"), BinaryOperator.Equal, S(n, "EU")), BinaryOperator.And, Bin(C("amount"), BinaryOperator.GreaterThan, L(n, 0)))),
            ["or_with_null"] = n => E(Bin(Bin(C("amount"), BinaryOperator.GreaterThan, L(n, 15)), BinaryOperator.Or, Bin(C("active"), BinaryOperator.Equal, B(n, true)))),
            ["not_over_null"] = n => E(new UnaryExpression(UnaryOperator.Not, new ParenthesizedExpression(Bin(C("active"), BinaryOperator.Equal, B(n, false))))),
            ["not_and_or"] = n => E(new UnaryExpression(UnaryOperator.Not, new ParenthesizedExpression(
                Bin(Bin(C("region"), BinaryOperator.Equal, S(n, "EU")), BinaryOperator.Or, Bin(C("amount"), BinaryOperator.LessThan, L(n, 0)))))),
            ["is_null"] = _ => E(new UnaryExpression(UnaryOperator.IsNull, C("region"))),
            ["is_not_null"] = _ => E(new UnaryExpression(UnaryOperator.IsNotNull, C("amount"))),
            ["in_list"] = n => E(new InListExpression(C("region"), [S(n, "EU"), S(n, "US")], false)),
            ["not_in_list"] = n => E(new InListExpression(C("region"), [S(n, "EU"), S(n, "US")], true)),
            ["in_list_with_null"] = n => E(new InListExpression(C("region"), [S(n, "EU"), Null()], false)),
            ["not_in_list_with_null"] = n => E(new InListExpression(C("region"), [S(n, "EU"), Null()], true)),
            ["between"] = n => E(new BetweenExpression(C("amount"), L(n, 0), L(n, 20), false)),
            ["not_between"] = n => E(new BetweenExpression(C("amount"), L(n, 0), L(n, 20), true)),
            ["like_prefix_literal"] = _ => E(new LikeExpression(C("code"), Lit("A%"), null, false)),
            ["like_underscore_literal"] = _ => E(new LikeExpression(C("code"), Lit("a_1"), null, false)),
            ["not_like_literal"] = _ => E(new LikeExpression(C("code"), Lit("A%"), null, true)),
            ["like_escape"] = _ => E(new LikeExpression(C("code"), Lit("A!%1"), new LiteralExpression("!", LiteralType.String), false)),
            ["like_pattern_parameter"] = n => E(new LikeExpression(C("code"), n.Add(new PolicyValue("%1", SqlParameterType.String), isLikePattern: true), null, false)),
            ["is_distinct_from"] = n => E(new IsDistinctFromExpression(C("region"), S(n, "EU"), false)),
            ["is_not_distinct_from_null"] = _ => E(new IsDistinctFromExpression(C("region"), Null(), true)),
            ["deny_all"] = _ => new Shape(null, PolicyPredicate.DenyAll),
            ["consent_eq"] = _ => Consent(F("region", "EQ", "string", "\"EU\"")),
            ["consent_in"] = _ => Consent(F("region", "IN", "string", "[\"EU\",\"APAC\"]")),
            ["consent_like"] = _ => Consent(F("code", "LIKE", "string", "\"A%\"")),
            ["consent_int_range"] = _ => Consent(F("amount", "GTE", "int", "0"), F("amount", "LT", "int", "100")),
            ["consent_groups_or"] = _ => Consent(F("region", "EQ", "string", "\"US\"", 0), F("amount", "GT", "int", "50", 1)),
            ["consent_neq"] = _ => Consent(F("region", "NEQ", "string", "\"EU\"")),
            ["consent_allow_and_deny"] = _ => ConsentAllowDeny([F("amount", "GTE", "int", "0")], [F("region", "EQ", "string", "\"EU\"")]),
            ["admin_and_or"] = _ => Admin("region = 'EU' OR (amount > 5 AND active = true)"),
            ["admin_in_between"] = _ => Admin("region IN ('EU', 'APAC') AND amount BETWEEN -10 AND 100"),
            ["admin_like"] = _ => Admin("code LIKE 'A%'"),
            ["admin_is_null"] = _ => Admin("region IS NULL OR active IS NULL"),
            ["function_lower"] = _ => Admin("lower(region) = 'eu'"),
            ["arithmetic"] = n => E(Bin(Bin(C("amount"), BinaryOperator.Add, L(n, 1)), BinaryOperator.GreaterThan, L(n, 10))),
            ["negate"] = n => E(Bin(new UnaryExpression(UnaryOperator.Negate, C("amount")), BinaryOperator.GreaterThan, L(n, 0))),
        };
    }

    private static List<IReadOnlyDictionary<string, object?>> Rows() =>
        [.. Data.Select(values =>
        {
            var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < ColumnNames.Length; i++)
            {
                row[ColumnNames[i]] = values[i];
            }

            return (IReadOnlyDictionary<string, object?>)row;
        })];

    private static List<long> Ids(IEnumerable<IReadOnlyDictionary<string, object?>> rows) => [.. rows.Select(r => (long)r["id"]!)];

    private static List<long> RunSql(PolicyPredicate predicate)
    {
        var rendered = new PolicyPredicateRenderer().Render(predicate, TargetSqlDialect.DuckDb, Alias);

        using var connection = new DuckDBConnection("DataSource=:memory:");
        connection.Open();
        using (var create = connection.CreateCommand())
        {
            create.CommandText =
                "CREATE TABLE data (id BIGINT, region VARCHAR, amount BIGINT, price DECIMAL(18,2), created TIMESTAMP, active BOOLEAN, code VARCHAR, alt_region VARCHAR)";
            create.ExecuteNonQuery();
        }

        foreach (var values in Data)
        {
            using var insert = connection.CreateCommand();
            insert.CommandText = "INSERT INTO data VALUES ($1, $2, $3, $4, $5, $6, $7, $8)";
            foreach (var value in values)
            {
                insert.Parameters.Add(new DuckDBParameter(value ?? DBNull.Value));
            }

            insert.ExecuteNonQuery();
        }

        using var select = connection.CreateCommand();
        // The text consumers bind the named markers (@name); DuckDB.NET names a parameter $name.
        select.CommandText = $"SELECT id FROM data AS {Alias} WHERE " +
                             Regex.Replace(rendered.Sql, @"@([A-Za-z_][A-Za-z0-9_]*)", "$$$1", RegexOptions.None, TimeSpan.FromSeconds(1));
        foreach (var (marker, value) in rendered.Parameters)
        {
            select.Parameters.Add(new DuckDBParameter(marker.TrimStart('@'), value ?? DBNull.Value));
        }

        var ids = new List<long>();
        try
        {
            using var reader = select.ExecuteReader();
            while (reader.Read())
            {
                ids.Add(reader.GetInt64(0));
            }
        }
        catch (DuckDBException)
        {
            // A statement the database rejects (type mismatch, overflow) fails the request: no row reaches the caller.
            return [];
        }

        return ids;
    }
}
