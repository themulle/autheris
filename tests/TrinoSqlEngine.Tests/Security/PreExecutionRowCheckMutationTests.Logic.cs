namespace TrinoSqlEngine.Tests.Security;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Security;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;
using Xunit;

[Trait("Category", "Security")]
[Trait("Category", "SqlGate")]
public sealed partial class PreExecutionRowCheckMutationTests
{
    // ---- three-valued logic ----

    [Fact]
    public void Validate_NotOfOrWithBothFalse_IsTrue() =>
        Passes(Not(Bin(Bin(Col("c"), BinaryOperator.Equal, Num(2)), BinaryOperator.Or, Bin(Col("c"), BinaryOperator.Equal, Num(3)))), Num(1));

    [Fact]
    public void Validate_NotOfOrFalseAndUnknown_IsUnknownAndViolates() =>
        Violates(Not(Bin(Bool(false), BinaryOperator.Or, Null())), Num(1));

    [Fact]
    public void Validate_NotOfOrUnknownAndFalse_IsUnknownAndViolates() =>
        Violates(Not(Bin(Null(), BinaryOperator.Or, Bool(false))), Num(1));

    [Fact]
    public void Validate_NotOfOrUnknownAndUnknown_IsUnknownAndViolates() =>
        Violates(Not(Bin(Null(), BinaryOperator.Or, Null())), Num(1));

    [Fact]
    public void Validate_OrWithTrueSide_ShortCircuitsToTrue()
    {
        Passes(Bin(Bool(true), BinaryOperator.Or, Null()), Num(1));
        Passes(Bin(Null(), BinaryOperator.Or, Bool(true)), Num(1));
        Passes(Bin(Bool(false), BinaryOperator.Or, Bool(true)), Num(1));
    }

    [Fact]
    public void Validate_OrFalseFalse_Violates() => Violates(Bin(Bool(false), BinaryOperator.Or, Bool(false)), Num(1));

    [Fact]
    public void Validate_AndTruthTable()
    {
        Passes(Bin(Bool(true), BinaryOperator.And, Bool(true)), Num(1));
        Violates(Bin(Bool(true), BinaryOperator.And, Bool(false)), Num(1));
        Violates(Bin(Bool(false), BinaryOperator.And, Bool(true)), Num(1));
        Violates(Bin(Bool(true), BinaryOperator.And, Null()), Num(1));
        Violates(Bin(Null(), BinaryOperator.And, Bool(true)), Num(1));
        Passes(Not(Bin(Null(), BinaryOperator.And, Bool(false))), Num(1));
        Violates(Not(Bin(Null(), BinaryOperator.And, Bool(true))), Num(1));
    }

    [Fact]
    public void Validate_NotOfTrueFalseAndUnknown()
    {
        Passes(Not(Bool(false)), Num(1));
        Violates(Not(Bool(true)), Num(1));
        Violates(Not(Null()), Num(1));
    }

    [Fact]
    public void Validate_IsNullAndIsNotNull()
    {
        Passes(IsNull(Col("c")), Null());
        Violates(IsNull(Col("c")), Num(1));
        Passes(new UnaryExpression(UnaryOperator.IsNotNull, Col("c")), Num(1));
        Violates(new UnaryExpression(UnaryOperator.IsNotNull, Col("c")), Null());
    }

    [Fact]
    public void Validate_ComparisonOperatorsAgainstNumbers()
    {
        Passes(Bin(Col("c"), BinaryOperator.LessThan, Num(5)), Num(4));
        Violates(Bin(Col("c"), BinaryOperator.LessThan, Num(5)), Num(5));
        Passes(Bin(Col("c"), BinaryOperator.LessThanOrEqual, Num(5)), Num(5));
        Violates(Bin(Col("c"), BinaryOperator.LessThanOrEqual, Num(5)), Num(6));
        Passes(Bin(Col("c"), BinaryOperator.GreaterThan, Num(5)), Num(6));
        Violates(Bin(Col("c"), BinaryOperator.GreaterThan, Num(5)), Num(5));
        Passes(Bin(Col("c"), BinaryOperator.GreaterThanOrEqual, Num(5)), Num(5));
        Violates(Bin(Col("c"), BinaryOperator.GreaterThanOrEqual, Num(5)), Num(4));
        Passes(Bin(Col("c"), BinaryOperator.NotEqual, Num(5)), Num(4));
        Violates(Bin(Col("c"), BinaryOperator.NotEqual, Num(5)), Num(5));
    }

    [Fact]
    public void Validate_ComparisonWithNullOrIncompatibleTypes_IsUnknownAndViolates()
    {
        Violates(Eq(Col("c"), Num(1)), Null());
        Violates(Eq(Num(1), Col("c")), Null());
        Violates(Eq(Col("c"), Num(1)), Str("1"));
        Violates(Not(Eq(Col("c"), Num(1))), Str("1"));
    }

    [Fact]
    public void Validate_NonBooleanTopLevelPredicate_Violates()
    {
        Violates(Num(1), Num(1));
        RowMapViolates(Col("c"), Row("c", true), "c");
        RowMapViolates(Cast(Col("c"), "bool"), Row("c", true), "c");
    }

    [Fact]
    public void Validate_UnsupportedValueExpressionInsideComparison_FailsClosed()
    {
        var predicate = Eq(Bin(Bool(true), BinaryOperator.And, Bool(true)), Bool(true));
        var ex = Assert.Throws<SecurityException>(() =>
            PreExecutionRowCheck.ValidateRowMap(predicate, Set(), NoPol, Row("c", 1), RowMapTestTypes.For(Row("c", 1)), Dialect));
        Assert.Equal("Unsupported expression in pre-execution row verification.", ex.Message);
    }

    // ---- IN / BETWEEN / DISTINCT ----

    [Fact]
    public void Validate_InList_Semantics()
    {
        Passes(new InListExpression(Col("c"), [Str("a"), Str("b")], false), Str("a"));
        Violates(new InListExpression(Col("c"), [Str("a"), Str("b")], false), Str("z"));
        Passes(new InListExpression(Col("c"), [Str("a"), Str("b")], true), Str("z"));
        Violates(new InListExpression(Col("c"), [Str("a"), Str("b")], true), Str("a"));
        Violates(new InListExpression(Col("c"), [Str("a")], false), Null());
        Violates(new InListExpression(Col("c"), [Str("a")], true), Null());
    }

    [Fact]
    public void Validate_NotInWithNullItem_IsUnknownAndViolates()
    {
        Violates(new InListExpression(Col("c"), [Null(), Str("b")], true), Str("a"));
        Violates(new InListExpression(Col("c"), [Str("b"), Null()], true), Str("a"));
        Violates(new InListExpression(Col("c"), [Null(), Str("b")], false), Str("a"));
        Passes(new InListExpression(Col("c"), [Null(), Str("a")], false), Str("a"));
        Violates(new InListExpression(Col("c"), [Num(1)], true), Str("a"));
    }

    [Fact]
    public void Validate_Between_Semantics()
    {
        Passes(new BetweenExpression(Col("c"), Num(1), Num(5), false), Num(3));
        Passes(new BetweenExpression(Col("c"), Num(1), Num(5), false), Num(1));
        Passes(new BetweenExpression(Col("c"), Num(1), Num(5), false), Num(5));
        Violates(new BetweenExpression(Col("c"), Num(1), Num(5), false), Num(0));
        Violates(new BetweenExpression(Col("c"), Num(1), Num(5), false), Num(6));
        Passes(new BetweenExpression(Col("c"), Num(1), Num(5), true), Num(6));
        Violates(new BetweenExpression(Col("c"), Num(1), Num(5), true), Num(3));
        Violates(new BetweenExpression(Col("c"), Num(1), Null(), false), Num(3));
        Violates(new BetweenExpression(Col("c"), Num(1), Null(), true), Num(3));
    }

    [Fact]
    public void Validate_IsDistinctFrom_Semantics()
    {
        Passes(new IsDistinctFromExpression(Col("c"), Null(), true), Null());
        Violates(new IsDistinctFromExpression(Col("c"), Null(), false), Null());
        Passes(new IsDistinctFromExpression(Col("c"), Num(1), false), Null());
        Violates(new IsDistinctFromExpression(Col("c"), Num(1), true), Null());
        Passes(new IsDistinctFromExpression(Num(1), Col("c"), false), Null());
        Passes(new IsDistinctFromExpression(Col("c"), Num(1), true), Num(1));
        Violates(new IsDistinctFromExpression(Col("c"), Num(1), false), Num(1));
        Passes(new IsDistinctFromExpression(Col("c"), Num(2), false), Num(1));
        Violates(new IsDistinctFromExpression(Col("c"), Num(2), true), Num(1));
        Violates(new IsDistinctFromExpression(Col("c"), Str("x"), true), Num(1));
        Violates(new IsDistinctFromExpression(Col("c"), Str("x"), false), Num(1));
    }

    // ---- negate ----

    [Theory]
    [InlineData(5, -5)]
    [InlineData(-5, 5)]
    public void Validate_NegateInt(int input, int expected) => Passes(Eq(Col("c"), Num(expected)), Neg(Num(input)));

    [Fact]
    public void Validate_NegateOtherNumericTypes()
    {
        Passes(Eq(Col("c"), Num(-7)), Neg(Num(7L)));
        Passes(Eq(Col("c"), Dec(-1.5m)), Neg(Dec(1.5m)));
        Passes(Eq(Col("c"), Dec(-2.5m)), Neg(Dec(2.5d)));
        Passes(Eq(Col("c"), Dec(-1.5m)), Neg(Dec(1.5f)));
        Violates(Eq(Col("c"), Num(0)), Neg(Null()));
    }

    [Fact]
    public void Validate_NegateUnsupportedType_FailsClosedWithSpecificMessage()
    {
        var check = CompileOne(Eq(Col("c"), Num(1)), Neg(Str("x")));
        var ex = Assert.Throws<SecurityException>(() => check.Validate(NoPol, NoClient, Dialect));
        Assert.Equal("Unsupported negated value in pre-execution row verification.", ex.Message);
    }

    // ---- casts ----

    [Theory]
    [InlineData("varchar")]
    [InlineData("nvarchar")]
    [InlineData("char")]
    [InlineData("nchar")]
    [InlineData("text")]
    [InlineData("string")]
    [InlineData("VARCHAR(10)")]
    [InlineData(" Text ")]
    public void Cast_ToStringTypes_ProducesString(string type) => Passes(Eq(Col("c"), Str("5")), Cast(Num(5), type));

    [Theory]
    [InlineData("int")]
    [InlineData("integer")]
    [InlineData("int4")]
    [InlineData("bigint")]
    [InlineData("int8")]
    [InlineData("smallint")]
    [InlineData("int2")]
    [InlineData("BIGINT")]
    public void Cast_ToIntegerTypes_ProducesNumber(string type) => Passes(Eq(Col("c"), Num(5)), Cast(Str("5"), type));

    [Theory]
    [InlineData("decimal")]
    [InlineData("numeric")]
    [InlineData("double")]
    [InlineData("float")]
    [InlineData("real")]
    [InlineData("decimal(18,2)")]
    public void Cast_ToDecimalTypes_ProducesNumber(string type) => Passes(Eq(Col("c"), Dec(1.5m)), Cast(Str("1.5"), type));

    [Theory]
    [InlineData("bool")]
    [InlineData("boolean")]
    [InlineData("bit")]
    public void Cast_ToBooleanTypes_ProducesBoolean(string type) => Passes(Eq(Col("c"), Bool(true)), Cast(Str("true"), type));

    [Theory]
    [InlineData("uuid")]
    [InlineData("uniqueidentifier")]
    public void Cast_ToGuidTypes_ProducesGuidComparedStructurally(string type)
    {
        const string upper = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
        const string lower = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        Passes(Eq(Col("c"), Str(lower)), Cast(Str(upper), type));
        Violates(Eq(Col("c"), Str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee0")), Cast(Str(upper), type));
        Passes(Eq(Col("c"), Str(lower)), Cast(new LiteralExpression(Guid.Parse(upper), LiteralType.String), type));
    }

    [Fact]
    public void Cast_ToUnknownType_PassesValueThrough() => Passes(Eq(Col("c"), Num(5)), Cast(Num(5), "json"));

    [Fact]
    public void Cast_OfNull_IsNull() => Passes(IsNull(Col("c")), Cast(Null(), "int"));

    [Fact]
    public void Cast_ParenthesizedTypeIsStripped()
    {
        Passes(Eq(Col("c"), Str("5")), Cast(Num(5), "varchar(5)"));
        // A leading parenthesis leaves an empty base name, which is an unknown type and passes the value through unchanged.
        Passes(Eq(Col("c"), Num(5)), Cast(Num(5), "(varchar)"));
    }

    [Fact]
    public void Cast_IntegerSources()
    {
        var p = Eq(Col("c"), Num(5));
        Passes(p, Cast(Num((sbyte)5), "bigint"));
        Passes(p, Cast(Num((byte)5), "bigint"));
        Passes(p, Cast(Num((short)5), "bigint"));
        Passes(p, Cast(Num((ushort)5), "bigint"));
        Passes(p, Cast(Num(5), "bigint"));
        Passes(p, Cast(Num(5U), "bigint"));
        Passes(p, Cast(Num(5L), "bigint"));
        Passes(p, Cast(Num(5UL), "bigint"));
        Passes(p, Cast(Dec(5.9m), "bigint"));
        Passes(p, Cast(Dec(5.9d), "bigint"));
        Passes(p, Cast(Dec(5.9f), "bigint"));
        Passes(p, Cast(Str(" 5 "), "bigint"));
        Passes(p, Cast(Str("5.9"), "bigint"));
        Passes(Eq(Col("c"), Num(-5)), Cast(Dec(-5.9d), "bigint"));
        Passes(Eq(Col("c"), Num(-5)), Cast(Str("-5.9"), "bigint"));
        Passes(Eq(Col("c"), Num(1)), Cast(Bool(true), "int"));
        Passes(Eq(Col("c"), Num(0)), Cast(Bool(false), "int"));
        Violates(Eq(Col("c"), Num(1)), Cast(Bool(false), "int"));
        Violates(Eq(Col("c"), Num(0)), Cast(Bool(true), "int"));
    }

    [Fact]
    public void Cast_OtherSourceTypeUsesConvert()
    {
        Passes(Eq(Col("c"), Num(5)), Cast(new LiteralExpression('\u0005', LiteralType.String), "int"));
        Violates(Eq(Col("c"), Num(5)), Cast(new LiteralExpression(new DateTime(2024, 1, 1), LiteralType.String), "int"));
    }

    [Theory]
    [InlineData("overflowUlong")]
    [InlineData("overflowDecimal")]
    [InlineData("nanDouble")]
    [InlineData("infDouble")]
    [InlineData("negInfDouble")]
    [InlineData("nanFloat")]
    [InlineData("upperBoundDouble")]
    [InlineData("belowLowerDouble")]
    [InlineData("hugeDouble")]
    [InlineData("hugeString")]
    [InlineData("garbageString")]
    [InlineData("emptyString")]
    public void Cast_OverflowOrMalformedIntegerSource_ViolatesInsteadOfWrapping(string kind)
    {
        Expression source = kind switch
        {
            "overflowUlong" => Num(ulong.MaxValue),
            "overflowDecimal" => Dec(1e20m),
            "nanDouble" => Dec(double.NaN),
            "infDouble" => Dec(double.PositiveInfinity),
            "negInfDouble" => Dec(double.NegativeInfinity),
            "nanFloat" => Dec(float.NaN),
            "upperBoundDouble" => Dec(9223372036854775808d),
            "belowLowerDouble" => Dec(-9223372036854777856d),
            "hugeDouble" => Dec(1e300d),
            "hugeString" => Str("99999999999999999999"),
            "garbageString" => Str("abc"),
            _ => Str(string.Empty)
        };

        // NotEqual makes a silently wrapped or defaulted value satisfy the predicate, so only a rejection can pass this test.
        Violates(Bin(Col("c"), BinaryOperator.NotEqual, Num(123456789)), Cast(source, "bigint"));
    }

    [Fact]
    public void Cast_DoubleBoundaries_AcceptedAtInt64Limits()
    {
        Passes(Eq(Col("c"), Num(long.MinValue)), Cast(Dec(-9223372036854775808d), "bigint"));
        Passes(Eq(Col("c"), Num(0)), Cast(Dec(0.5d), "bigint"));
        Passes(Eq(Col("c"), Num(0)), Cast(Dec(-0.5d), "bigint"));
        Passes(Eq(Col("c"), Num(0)), Cast(Dec(0.5f), "bigint"));
        Passes(Eq(Col("c"), Num(4611686018427387904L)), Cast(Dec(4611686018427387904d), "bigint"));
        Passes(Eq(Col("c"), Num(-4611686018427387904L)), Cast(Dec(-4611686018427387904d), "bigint"));
    }

    [Fact]
    public void Cast_NonFiniteToDecimal_Violates()
    {
        var p = Bin(Col("c"), BinaryOperator.NotEqual, Num(1));
        Violates(p, Cast(Dec(double.NaN), "decimal"));
        Violates(p, Cast(Dec(double.PositiveInfinity), "double"));
        Violates(p, Cast(Dec(float.NaN), "float"));
        Violates(p, Cast(Dec(float.NegativeInfinity), "real"));
        Passes(Eq(Col("c"), Dec(2.5m)), Cast(Dec(2.5d), "decimal"));
        Passes(Eq(Col("c"), Dec(2.5m)), Cast(Dec(2.5f), "numeric"));
    }

    [Fact]
    public void Cast_MalformedBoolean_Violates() =>
        Violates(Not(Eq(Col("c"), Bool(true))), Cast(Str("maybe"), "bool"));

    [Fact]
    public void Cast_MalformedGuid_ViolatesViaFormatException() =>
        Violates(Not(Eq(Col("c"), Str("x"))), Cast(Str("not-a-guid"), "uuid"));

    [Fact]
    public void ValidateRowMap_CastFailureInRowValue_ViolatesAndDoesNotEscape()
    {
        var p = Bin(Cast(Col("c"), "bigint"), BinaryOperator.NotEqual, Num(123456789));
        RowMapViolates(p, Row("c", ulong.MaxValue), "c");
        Assert.Throws<DmlCheckOptionViolationException>(() =>
            PreExecutionRowCheck.ValidateRowMap(p, Set("c"), NoPol, Row("c", "abc"), RowMapTestTypes.Of(("c", "double precision")), Dialect));
        RowMapViolates(p, Row("c", double.NaN), "c");
        RowMapPasses(p, Row("c", 7L), "c");
    }

    // ---- numeric / date comparison helpers ----

    [Fact]
    public void Compare_NumericTypesCompareByValue()
    {
        var row = Row("c", 5);
        RowMapPasses(Eq(Col("c"), Num(5L)), row, "c");
        RowMapPasses(Eq(Col("c"), Dec(5m)), row, "c");
        RowMapPasses(Eq(Col("c"), Dec(5d)), row, "c");
        RowMapPasses(Eq(Col("c"), Dec(5f)), row, "c");
        RowMapPasses(Eq(Col("c"), Num(5UL)), row, "c");
        RowMapPasses(Eq(Col("c"), Num(5U)), row, "c");
        RowMapPasses(Eq(Col("c"), Num((short)5)), row, "c");
        RowMapPasses(Eq(Col("c"), Num((ushort)5)), row, "c");
        RowMapPasses(Eq(Col("c"), Num((sbyte)5)), row, "c");
        RowMapPasses(Eq(Col("c"), Num((byte)5)), row, "c");
    }

    [Fact]
    public void Compare_NonFiniteFloatingPointIsIncomparableAndFailsClosed()
    {
        RowMapViolates(Eq(Col("c"), Num(1)), Row("c", double.NaN), "c");
        RowMapViolates(Eq(Col("c"), Num(1)), Row("c", float.PositiveInfinity), "c");
        RowMapViolates(Not(Eq(Col("c"), Num(1))), Row("c", double.NegativeInfinity), "c");
        RowMapViolates(Not(Eq(Col("c"), Num(1))), Row("c", float.NaN), "c");
    }

    [Fact]
    public void Compare_StringsAreOrdinalAndBooleansOrderFalseBeforeTrue()
    {
        Assert.Throws<SqlCompileNotSupportedException>(() => RowMapPasses(Bin(Col("c"), BinaryOperator.LessThan, Str("b")), Row("c", "a"), "c"));
        RowMapViolates(Eq(Col("c"), Str("a")), Row("c", "A"), "c");
        RowMapPasses(Bin(Col("c"), BinaryOperator.LessThan, Bool(true)), Row("c", false), "c");
        RowMapViolates(Eq(Col("c"), Bool(true)), Row("c", false), "c");
    }

    [Fact]
    public void Compare_DateTimeUnspecifiedIsTreatedAsUtc()
    {
        var instant = new DateTimeOffset(2024, 5, 6, 7, 8, 9, TimeSpan.Zero);
        var unspecified = new DateTime(2024, 5, 6, 7, 8, 9, DateTimeKind.Unspecified);
        var utc = new DateTime(2024, 5, 6, 7, 8, 9, DateTimeKind.Utc);
        var shifted = new DateTimeOffset(2024, 5, 6, 9, 8, 9, TimeSpan.FromHours(2));

        RowMapPasses(Eq(Col("c"), Col("d")), Pair(unspecified, instant), "c", "d");
        RowMapPasses(Eq(Col("c"), Col("d")), Pair(utc, instant), "c", "d");
        RowMapPasses(Eq(Col("c"), Col("d")), Pair(instant, shifted), "c", "d");
        RowMapPasses(Eq(Col("c"), Col("d")), Pair(utc.ToLocalTime(), instant), "c", "d");
        RowMapViolates(Eq(Col("c"), Col("d")), Pair(unspecified, instant.AddSeconds(1)), "c", "d");
    }

    [Fact]
    public void Compare_DateOnlyIsMidnightUtc()
    {
        var midnight = new DateTimeOffset(2024, 5, 6, 0, 0, 0, TimeSpan.Zero);
        RowMapPasses(Eq(Col("c"), Col("d")), Pair(new DateOnly(2024, 5, 6), midnight), "c", "d");
        RowMapViolates(Eq(Col("c"), Col("d")), Pair(new DateOnly(2024, 5, 7), midnight), "c", "d");
    }

    [Fact]
    public void Compare_GuidAndGuidStringCompareStructurally()
    {
        var g = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var types = RowMapTestTypes.Of(("c", "uuid"), ("d", "uuid"));
        PreExecutionRowCheck.ValidateRowMap(Eq(Col("c"), Col("d")), Set("c", "d"), NoPol, Pair(g, g.ToString().ToUpperInvariant()), types, Dialect);
        Assert.Throws<DmlCheckOptionViolationException>(() =>
            PreExecutionRowCheck.ValidateRowMap(Eq(Col("c"), Col("d")), Set("c", "d"), NoPol, Pair(g, Guid.NewGuid().ToString()), types, Dialect));
    }

    private static Dictionary<string, object?> Pair(object? c, object? d) =>
        new(StringComparer.OrdinalIgnoreCase) { ["c"] = c, ["d"] = d };
}
