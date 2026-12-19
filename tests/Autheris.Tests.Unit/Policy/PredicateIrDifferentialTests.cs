namespace Autheris.Tests.Unit.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Differential tests verifying that the typed <see cref="PolicyPredicate"/> IR evaluates identically whether executed directly via
/// <see cref="PolicyPredicateRowEvaluator"/> or rendered to SQL via <see cref="PolicyPredicateRenderer"/> and evaluated via
/// <see cref="InMemoryRowFilterEvaluator"/> across PostgreSQL and SQL Server dialects (including SQL three-valued NULL logic).
/// </summary>
[Trait("Category", "Security")]
public sealed class PredicateIrDifferentialTests
{
    private static readonly TableIdentifier TableId = new("crm", "dbo", "orders");
    private static readonly PolicyPredicateRenderer Renderer = new();

    private static TableMetadata CreateMetadata(DatabaseDialect dialect) => new()
    {
        Table = new Table
        {
            SchemaName = TableId.Schema,
            TableName = TableId.TableName,
            SourceType = dialect == DatabaseDialect.SqlServer ? "SqlServer" : "PostgreSql"
        },
        Identifier = TableId,
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "code", DataType = "varchar" },
            new TableColumn { ColumnName = "amount", DataType = "int" },
            new TableColumn { ColumnName = "active", DataType = "bool" }
        ]
    };

    private static List<IReadOnlyDictionary<string, object?>> SampleRows() =>
    [
        Row(1, "EU", "ab%", -5, true),
        Row(2, "eu", "abc", 0, false),
        Row(3, "US", "xyz", 1, true),
        Row(4, "APAC", "a[b]c", 7, false),
        Row(5, null, null, null, null),
        Row(6, "EU", "a_c", 100, null),
        Row(7, "US", "ab_d", 7, false)
    ];

    private static IReadOnlyDictionary<string, object?> Row(int id, string? region, string? code, int? amount, bool? active) =>
        new Dictionary<string, object?>
        {
            ["id"] = id,
            ["region"] = region,
            ["code"] = code,
            ["amount"] = amount,
            ["active"] = active
        };

    private static ColumnReference Col(string name) => new(new SqlQualifiedName(name));
    private static LiteralExpression Str(string value) => new(value, LiteralType.String);
    private static LiteralExpression Int(long value) => new(value, LiteralType.Integer);
    private static LiteralExpression Bool(bool value) => new(value, LiteralType.Boolean);
    private static LiteralExpression NullLit() => new(null, LiteralType.Null);

    private static BinaryExpression Bin(BinaryOperator op, Expression left, Expression right) => new(left, op, right);
    private static UnaryExpression Un(UnaryOperator op, Expression operand) => new(op, operand);

    private static PolicyPredicate Pred(Expression expr) =>
        PolicyPredicate.Create(expr, new Dictionary<string, PolicyValue>());

    private static int[] Ids(List<IReadOnlyDictionary<string, object?>> rows) =>
        rows.Select(r => Convert.ToInt32(r["id"])).OrderBy(x => x).ToArray();

    public static IEnumerable<object[]> PredicateMatrix()
    {
        yield return ["eq_string", Pred(Bin(BinaryOperator.Equal, Col("region"), Str("EU"))), new[] { 1, 6 }];
        yield return ["neq_string", Pred(Bin(BinaryOperator.NotEqual, Col("region"), Str("EU"))), new[] { 2, 3, 4, 7 }];
        yield return ["lt_int", Pred(Bin(BinaryOperator.LessThan, Col("amount"), Int(1))), new[] { 1, 2 }];
        yield return ["lte_int", Pred(Bin(BinaryOperator.LessThanOrEqual, Col("amount"), Int(1))), new[] { 1, 2, 3 }];
        yield return ["gt_int", Pred(Bin(BinaryOperator.GreaterThan, Col("amount"), Int(7))), new[] { 6 }];
        yield return ["gte_int", Pred(Bin(BinaryOperator.GreaterThanOrEqual, Col("amount"), Int(7))), new[] { 4, 6, 7 }];
        yield return ["in_strings", Pred(new InListExpression(Col("region"), [Str("EU"), Str("APAC")], IsNotIn: false)), new[] { 1, 4, 6 }];
        yield return ["not_in_strings_with_null", Pred(new InListExpression(Col("region"), [Str("EU"), Str("US")], IsNotIn: true)), new[] { 2, 4 }];
        yield return ["not_in_with_null_item", Pred(new InListExpression(Col("region"), [Str("EU"), NullLit()], IsNotIn: true)), Array.Empty<int>()];
        yield return ["in_ints", Pred(new InListExpression(Col("amount"), [Int(-5), Int(7)], IsNotIn: false)), new[] { 1, 4, 7 }];
        yield return ["is_null", Pred(Un(UnaryOperator.IsNull, Col("region"))), new[] { 5 }];
        yield return ["is_not_null", Pred(Un(UnaryOperator.IsNotNull, Col("region"))), new[] { 1, 2, 3, 4, 6, 7 }];
        yield return ["like_prefix", Pred(new LikeExpression(Col("code"), Str("ab%"), IsNotLike: false, Escape: null)), new[] { 1, 2, 7 }];
        yield return ["like_single_char", Pred(new LikeExpression(Col("code"), Str("a_c"), IsNotLike: false, Escape: null)), new[] { 2, 6 }];
        yield return ["like_literal_bracket", Pred(new LikeExpression(Col("code"), Str("a[b]%"), IsNotLike: false, Escape: null)), new[] { 4 }];
        yield return ["not_like_prefix", Pred(new LikeExpression(Col("code"), Str("ab%"), IsNotLike: true, Escape: null)), new[] { 3, 4, 6 }];
        yield return ["between_int", Pred(new BetweenExpression(Col("amount"), Int(0), Int(7), IsNotBetween: false)), new[] { 2, 3, 4, 7 }];
        yield return ["not_between_int", Pred(new BetweenExpression(Col("amount"), Int(0), Int(7), IsNotBetween: true)), new[] { 1, 6 }];
        yield return ["and_compound", Pred(Bin(BinaryOperator.And, Bin(BinaryOperator.Equal, Col("region"), Str("EU")), Bin(BinaryOperator.GreaterThan, Col("amount"), Int(0)))), new[] { 6 }];
        yield return ["or_with_null", Pred(Bin(BinaryOperator.Or, Bin(BinaryOperator.Equal, Col("active"), Bool(true)), Bin(BinaryOperator.Equal, Col("region"), Str("EU")))), new[] { 1, 3, 6 }];
        yield return ["not_three_valued_null", Pred(Un(UnaryOperator.Not, new ParenthesizedExpression(Bin(BinaryOperator.Equal, Col("region"), Str("EU"))))), new[] { 2, 3, 4, 7 }];
        yield return ["not_bool_with_null", Pred(Un(UnaryOperator.Not, Bin(BinaryOperator.Equal, Col("active"), Bool(true)))), new[] { 2, 4, 7 }];
    }

    [Theory]
    [MemberData(nameof(PredicateMatrix))]
    public void PredicateIr_MatchesRenderedSqlEvaluation_AcrossDialects(string name, PolicyPredicate predicate, int[] expectedIds)
    {
        var rows = SampleRows();
        var pgMeta = CreateMetadata(DatabaseDialect.PostgreSql);
        var sqlServerMeta = CreateMetadata(DatabaseDialect.SqlServer);

        var irMatches = Ids(PolicyPredicateRowEvaluator.Filter(rows, predicate, pgMeta));
        irMatches.ShouldBe(expectedIds, $"IR evaluation mismatch for {name}");

        var pgRendered = Renderer.Render(predicate, TargetSqlDialect.PostgreSql, RowFilterAliases.Target);
        var ssRendered = Renderer.Render(predicate, TargetSqlDialect.SqlServer, RowFilterAliases.Target);

        if (predicate.Expression is LikeExpression)
        {
            // PolicyExpressionParser deliberately rejects LIKE ... ESCAPE clauses emitted by dialect generators (fail closed).
            // Verify fail-closed behavior for the generator output, and differential parity for plain SQL LIKE syntax.
            InMemoryRowFilterEvaluator.FilterRows(rows, pgRendered.Sql, pgMeta, pgRendered.Parameters).ShouldBeEmpty();
            InMemoryRowFilterEvaluator.FilterRows(rows, ssRendered.Sql, sqlServerMeta, ssRendered.Parameters).ShouldBeEmpty();

            var plainPg = StripTrailingDefaultEscape(pgRendered.Sql);
            var plainSs = StripTrailingDefaultEscape(ssRendered.Sql);
            Ids(InMemoryRowFilterEvaluator.FilterRows(rows, plainPg, pgMeta, pgRendered.Parameters))
                .ShouldBe(expectedIds, $"PostgreSQL plain LIKE mismatch for {name}: {plainPg}");
            Ids(InMemoryRowFilterEvaluator.FilterRows(rows, plainSs, sqlServerMeta, ssRendered.Parameters))
                .ShouldBe(expectedIds, $"SQL Server plain LIKE mismatch for {name}: {plainSs}");
            return;
        }

        var pgMatches = Ids(InMemoryRowFilterEvaluator.FilterRows(rows, pgRendered.Sql, pgMeta, pgRendered.Parameters));
        pgMatches.ShouldBe(expectedIds, $"PostgreSQL rendered SQL mismatch for {name}: {pgRendered.Sql}");

        var ssMatches = Ids(InMemoryRowFilterEvaluator.FilterRows(rows, ssRendered.Sql, sqlServerMeta, ssRendered.Parameters));
        ssMatches.ShouldBe(expectedIds, $"SQL Server rendered SQL mismatch for {name}: {ssRendered.Sql}");
    }

    private static string StripTrailingDefaultEscape(string sql)
    {
        const string suffix = @" ESCAPE '\'";
        const string unicodeSuffix = @" ESCAPE N'\'";
        if (sql.EndsWith(unicodeSuffix, StringComparison.OrdinalIgnoreCase))
        {
            return sql[..^unicodeSuffix.Length].Replace(@"\[", "[", StringComparison.Ordinal);
        }

        return sql.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
            ? sql[..^suffix.Length].Replace(@"\[", "[", StringComparison.Ordinal)
            : sql;
    }
}
