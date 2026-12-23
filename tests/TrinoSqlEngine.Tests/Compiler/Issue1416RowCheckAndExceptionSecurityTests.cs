using TrinoSqlEngine.Tests.Security;

namespace TrinoSqlEngine.Tests.Compiler;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;
using Xunit;

[Trait("Category", "Security")]
public sealed class Issue1416RowCheckAndExceptionSecurityTests
{
    private static ColumnReference Col(string name) =>
        new(new SqlQualifiedName([new SqlIdentifier(name, IsQuoted: false)]));

    private static LiteralExpression Num(object v) => new(v, LiteralType.Integer);
    private static LiteralExpression Str(string v) => new(v, LiteralType.String);
    private static LiteralExpression Bool(bool v) => new(v, LiteralType.Boolean);

    private static IReadOnlyDictionary<string, PolicyValue> NoPol => ImmutableDictionary<string, PolicyValue>.Empty;

    private static void AssertRowAllowed(Expression predicate, IReadOnlyDictionary<string, object?> row, string? type = null)
    {
        var cols = new HashSet<string>(row.Keys, StringComparer.OrdinalIgnoreCase);
        PreExecutionRowCheck.ValidateRowMap(predicate, cols, NoPol, row, TypesOf(row, type), TargetSqlDialect.Databricks);
    }

    private static void AssertRowRejected(Expression predicate, IReadOnlyDictionary<string, object?> row, string? type = null)
    {
        var cols = new HashSet<string>(row.Keys, StringComparer.OrdinalIgnoreCase);
        Assert.Throws<DmlCheckOptionViolationException>(() =>
            PreExecutionRowCheck.ValidateRowMap(predicate, cols, NoPol, row, TypesOf(row, type), TargetSqlDialect.Databricks));
    }

    /// <summary>The catalog type of every column: the given one, or the one that matches the CLR type of the value.</summary>
    private static IReadOnlyDictionary<string, string> TypesOf(IReadOnlyDictionary<string, object?> row, string? type) =>
        type is null ? RowMapTestTypes.For(row) : row.Keys.ToDictionary(k => k, _ => type, StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void Not_OverIncompatibleTypes_FailsClosed()
    {
        var pred = new UnaryExpression(
            UnaryOperator.Not,
            new BinaryExpression(Col("tier"), BinaryOperator.Equal, Num(5L)));

        AssertRowRejected(pred, new Dictionary<string, object?> { ["tier"] = "abc" }, "bigint");
        AssertRowAllowed(pred, new Dictionary<string, object?> { ["tier"] = 7L });

        var check = PreExecutionRowCheck.Compile(
            pred,
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "tier" },
            [new SqlIdentifier("tier", false)],
            [new RowValueExpression([Str("abc")])]);
        Assert.Throws<DmlCheckOptionViolationException>(() =>
            check.Validate(NoPol, ImmutableDictionary<string, object?>.Empty, TargetSqlDialect.Databricks));
    }

    [Fact]
    public void NotIn_And_IsDistinctFrom_OverIncompatibleTypes_FailClosed()
    {
        var notIn = new InListExpression(Col("tier"), [Num(5L), Num(6L)], IsNotIn: true);
        AssertRowRejected(notIn, new Dictionary<string, object?> { ["tier"] = "abc" }, "bigint");
        AssertRowAllowed(notIn, new Dictionary<string, object?> { ["tier"] = 7L });

        var distinct = new IsDistinctFromExpression(Col("tier"), Num(5L), IsNotDistinctFrom: false);
        AssertRowRejected(distinct, new Dictionary<string, object?> { ["tier"] = "abc" }, "bigint");
        AssertRowAllowed(distinct, new Dictionary<string, object?> { ["tier"] = null });

        var notDistinct = new IsDistinctFromExpression(Col("tier"), new LiteralExpression(null, LiteralType.Null), IsNotDistinctFrom: true);
        AssertRowAllowed(notDistinct, new Dictionary<string, object?> { ["tier"] = null });
    }

    [Theory]
    [InlineData(3.5d, 3L)]
    [InlineData(3.9d, 3L)]
    [InlineData(-3.5d, -3L)]
    [InlineData("3.5", 3L)]
    public void CastToInt_TruncatesTowardZero(object input, long expected)
    {
        var eqExpected = new BinaryExpression(new CastExpression(Col("level"), "int"), BinaryOperator.Equal, Num(expected));
        AssertRowAllowed(eqExpected, new Dictionary<string, object?> { ["level"] = input }, input is string ? "decimal(10,1)" : "double precision");
    }

    [Fact]
    public void CastToInt_DoesNotBankersRound3Point5To4()
    {
        var eqFour = new BinaryExpression(new CastExpression(Col("level"), "int"), BinaryOperator.Equal, Num(4L));
        AssertRowRejected(eqFour, new Dictionary<string, object?> { ["level"] = 3.5d });
        AssertRowRejected(eqFour, new Dictionary<string, object?> { ["level"] = 3.5m });
    }

    [Theory]
    [InlineData("not-a-number")]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(1e35d)]
    public void ConversionAndOverflowFailures_MapToDmlCheckOptionViolationException(object badValue)
    {
        var castInt = new BinaryExpression(new CastExpression(Col("level"), "int"), BinaryOperator.Equal, Num(1L));
        AssertRowRejected(castInt, new Dictionary<string, object?> { ["level"] = badValue }, "double precision");
    }

    [Fact]
    public void MalformedBooleanCastAndDecimalOverflow_MapToDmlCheckOptionViolationException()
    {
        var castBool = new BinaryExpression(new CastExpression(Col("flag"), "boolean"), BinaryOperator.Equal, Bool(true));
        AssertRowRejected(castBool, new Dictionary<string, object?> { ["flag"] = "not-a-bool" }, "boolean");

        var compareNumeric = new BinaryExpression(Col("val"), BinaryOperator.Equal, Num(1L));
        AssertRowRejected(compareNumeric, new Dictionary<string, object?> { ["val"] = 1e35d });
    }

    [Theory]
    [InlineData("evil\nINFO forged log line")]
    [InlineData("bad\r\nfunc")]
    [InlineData("bad name()")]
    public void FunctionNotPermittedException_SanitizesUntrustedNameInMessage(string rawName)
    {
        var ex = new FunctionNotPermittedException(rawName, 3, 9);

        Assert.Equal(string.Empty, ex.FunctionName);
        Assert.Equal("Function is not permitted.", ex.Message);
        Assert.DoesNotContain("\n", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("\r", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void FunctionNotPermittedException_PreservesValidPublicSqlName()
    {
        var ex = new FunctionNotPermittedException("eval_secret", 2, 4);
        Assert.Equal("Function 'eval_secret' is not permitted.", ex.Message);
    }
}
