using Autheris.Application.Policy.Enforcement;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Policy;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

namespace Autheris.Tests.Unit.Policy;

/// <summary>WP-ARC-B-04: the in-memory row filter evaluates the typed predicate (SQL three-valued logic), never re-parsed SQL text.</summary>
[Trait("Category", "Security")]
public sealed class InMemoryRowFilterTypedPredicateTests
{
    private static readonly TableIdentifier Table = new("erp", "main", "orders");

    private static readonly TableMetadata Meta = new()
    {
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "varchar" }
        ]
    };

    private static List<IReadOnlyDictionary<string, object?>> Rows() =>
    [
        new Dictionary<string, object?> { ["id"] = 1, ["region"] = "EU" },
        new Dictionary<string, object?> { ["id"] = 2, ["region"] = "US" },
        new Dictionary<string, object?> { ["id"] = 3, ["region"] = null },
        new Dictionary<string, object?> { ["id"] = 4, ["region"] = "EU-West" }
    ];

    private static ColumnReference Col(string name) => new(new SqlQualifiedName(name));

    private static LiteralExpression Str(string value) => new(value, LiteralType.String);

    private static LiteralExpression Int(long value) => new(value, LiteralType.Integer);

    private static PolicyParameterExpression Param(string name, SqlParameterType type = SqlParameterType.String, bool like = false) =>
        new(name, type, ParameterOrigin.Policy, like);

    private static PolicyPredicate Predicate(Expression expression, params (string Name, object? Value, SqlParameterType Type)[] values) =>
        PolicyPredicate.Create(expression, values.ToDictionary(v => v.Name, v => new PolicyValue(v.Value, v.Type)));

    private static IRowPolicy Policy(PolicyPredicate predicate) =>
        new PolicyPredicateRowPolicy(predicate, TargetSqlDialect.PostgreSql, new PolicyPredicateRenderer());

    private static BinaryExpression Binary(Expression left, BinaryOperator op, Expression right) => new(left, op, right);

    private static List<IReadOnlyDictionary<string, object?>> Filter(List<IReadOnlyDictionary<string, object?>> rows, IRowPolicy policy, TableMetadata table) =>
        EffectiveTablePolicy.Of(TableAccessDecision.Allowed(Table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true).WithAdditionalRowPolicy(policy), table)
            .FilterRows(rows);

    private static object?[] Ids(IEnumerable<IReadOnlyDictionary<string, object?>> rows) => rows.Select(r => r["id"]).ToArray();

    [Fact]
    public void EqualsParameter_KeepsOnlyMatchingRows()
    {
        var policy = Policy(Predicate(Binary(Col("region"), BinaryOperator.Equal, Param("p1")), ("p1", "EU", SqlParameterType.String)));

        Ids(Filter(Rows(), policy, Meta)).ShouldBe(new object?[] { 1 });
    }

    [Fact]
    public void UnknownPredicateNode_DeniesAllRows()
    {
        var unsupported = new FunctionCallExpression(new SqlQualifiedName("upper"), [Col("region")]);
        var policy = Policy(Predicate(Binary(unsupported, BinaryOperator.Equal, Str("EU"))));

        Should.Throw<GatewayForbiddenException>(() => Filter(Rows(), policy, Meta));
    }

    [Fact]
    public void UnknownNodeInAShortCircuitedBranch_StillDeniesAllRows()
    {
        var unsupported = new FunctionCallExpression(new SqlQualifiedName("upper"), [Col("region")]);
        var expression = Binary(
            Binary(Col("id"), BinaryOperator.GreaterThanOrEqual, Int(0)),
            BinaryOperator.Or,
            Binary(unsupported, BinaryOperator.Equal, Str("EU")));

        Should.Throw<GatewayForbiddenException>(() => Filter(Rows(), Policy(Predicate(expression)), Meta));
    }

    [Fact]
    public void ColumnUnknownToTheMetadata_DeniesAllRows()
    {
        var policy = Policy(Predicate(Binary(Col("secret"), BinaryOperator.Equal, Str("x"))));

        Should.Throw<GatewayForbiddenException>(() => Filter(Rows(), policy, Meta));
    }

    [Fact]
    public void NullColumn_IsUnknown_AndMatchesNeitherEqualsNorNotEquals()
    {
        var notEu = Policy(Predicate(Binary(Col("region"), BinaryOperator.NotEqual, Str("EU"))));

        Ids(Filter(Rows(), notEu, Meta)).ShouldBe(new object?[] { 2, 4 });
    }

    [Fact]
    public void IsNull_MatchesTheNullRowOnly()
    {
        var policy = Policy(Predicate(new UnaryExpression(UnaryOperator.IsNull, Col("region"))));

        Ids(Filter(Rows(), policy, Meta)).ShouldBe(new object?[] { 3 });
    }

    [Fact]
    public void NotOfUnknown_IsUnknown_SoTheNullRowStaysOut()
    {
        var policy = Policy(Predicate(new UnaryExpression(UnaryOperator.Not, Binary(Col("region"), BinaryOperator.Equal, Str("EU")))));

        Ids(Filter(Rows(), policy, Meta)).ShouldBe(new object?[] { 2, 4 });
    }

    [Fact]
    public void OrWithUnknown_UsesThreeValuedLogic()
    {
        var expression = Binary(
            Binary(Col("region"), BinaryOperator.Equal, Str("US")),
            BinaryOperator.Or,
            Binary(Col("id"), BinaryOperator.Equal, Int(3)));

        Ids(Filter(Rows(), Policy(Predicate(expression)), Meta)).ShouldBe(new object?[] { 2, 3 });
    }

    [Fact]
    public void ComparisonOfDifferentKinds_DeniesAllRows_NoImplicitCoercion()
    {
        Should.Throw<GatewayForbiddenException>(() => Filter(Rows(), Policy(Predicate(Binary(Col("id"), BinaryOperator.Equal, Str("1")))), Meta));
        Filter(Rows(), Policy(Predicate(Binary(Col("region"), BinaryOperator.Equal, Int(1)))), Meta).ShouldBeEmpty("no row holds a number in this text column");
    }

    [Fact]
    public void NumericParameter_ComparesAcrossIntegerWidths()
    {
        var policy = Policy(Predicate(Binary(Col("id"), BinaryOperator.Equal, Param("p1", SqlParameterType.Int64)), ("p1", 2L, SqlParameterType.Int64)));

        Ids(Filter(Rows(), policy, Meta)).ShouldBe(new object?[] { 2 });
    }

    [Fact]
    public void InList_WithAndWithoutNegation()
    {
        var inList = new InListExpression(Col("region"), [Str("EU"), Str("US")], false);
        var notIn = new InListExpression(Col("region"), [Str("EU"), Str("US")], true);

        Ids(Filter(Rows(), Policy(Predicate(inList)), Meta)).ShouldBe(new object?[] { 1, 2 });
        Ids(Filter(Rows(), Policy(Predicate(notIn)), Meta)).ShouldBe(new object?[] { 4 });
    }

    [Fact]
    public void Between_IsInclusive()
    {
        var policy = Policy(Predicate(new BetweenExpression(Col("id"), Int(2), Int(3), false)));

        Ids(Filter(Rows(), policy, Meta)).ShouldBe(new object?[] { 2, 3 });
    }

    [Fact]
    public void LikeLiteralPattern_KeepsItsWildcards()
    {
        var policy = Policy(Predicate(new LikeExpression(Col("region"), Str("EU%"))));

        Ids(Filter(Rows(), policy, Meta)).ShouldBe(new object?[] { 1, 4 });
    }

    [Fact]
    public void LikePolicyParameter_WithoutThePatternFlag_TreatsWildcardsAsText()
    {
        var policy = Policy(Predicate(new LikeExpression(Col("region"), Param("p1")), ("p1", "%", SqlParameterType.String)));

        Filter(Rows(), policy, Meta).ShouldBeEmpty();
    }

    [Fact]
    public void LikePolicyParameter_WithThePatternFlag_KeepsWildcards()
    {
        var policy = Policy(Predicate(new LikeExpression(Col("region"), Param("p1", like: true)), ("p1", "EU%", SqlParameterType.String)));

        Ids(Filter(Rows(), policy, Meta)).ShouldBe(new object?[] { 1, 4 });
    }

    [Fact]
    public void RowWithoutAReferencedColumn_IsDeniedIndividually()
    {
        var rows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["id"] = 1 },
            new Dictionary<string, object?> { ["id"] = 2, ["region"] = "EU" }
        };
        var policy = Policy(Predicate(new UnaryExpression(UnaryOperator.IsNull, Col("region"))));

        Filter(rows, policy, Meta).ShouldBeEmpty();
    }

    [Fact]
    public void DenyAllPolicy_ReturnsNoRows()
    {
        Filter(Rows(), Policy(PolicyPredicate.DenyAll), Meta).ShouldBeEmpty();
    }

    [Fact]
    public void Decision_WithTypedPolicy_IsEvaluatedFromThePredicate()
    {
        var policy = Policy(Predicate(Binary(Col("region"), BinaryOperator.Equal, Param("p1")), ("p1", "US", SqlParameterType.String)));
        var decision = TableAccessDecision.Allowed(Table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            .WithAdditionalRowPolicy(policy);

        decision.RowPolicy.ShouldNotBeNull();
        Ids(EffectiveTablePolicy.Of(decision, Meta).FilterRows(Rows())).ShouldBe(new object?[] { 2 });
    }

    [Fact]
    public void Decision_WhoseTextDriftedFromTheTypedPolicy_DeniesAllRows()
    {
        var policy = Policy(Predicate(Binary(Col("region"), BinaryOperator.Equal, Param("p1")), ("p1", "US", SqlParameterType.String)));
        var decision = TableAccessDecision.Allowed(Table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            .WithAdditionalRowPolicy(policy) with
        {
            CombinedRowFilterSql = "1 = 1"
        };

        Should.Throw<GatewayForbiddenException>(() => EffectiveTablePolicy.Of(decision, Meta).FilterRows(Rows()));
    }

    [Fact]
    public void Decision_WithoutAnyRowFilter_ReturnsAllRows()
    {
        var decision = TableAccessDecision.Allowed(Table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

        EffectiveTablePolicy.Of(decision, Meta).FilterRows(Rows()).Count.ShouldBe(4);
    }

    [Fact]
    public void Decision_WithStringOnlyFilter_StillUsesTheLegacyTextPath()
    {
        var decision = TableAccessDecision.Allowed(Table, new Dictionary<string, ColumnAccessLevel>(), "region = 'EU'", true);

        Ids(EffectiveTablePolicy.Of(decision, Meta).FilterRows(Rows())).ShouldBe(new object?[] { 1 });
    }
}
