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
    private const TargetSqlDialect Dialect = TargetSqlDialect.Databricks;

    private static readonly IReadOnlyDictionary<string, PolicyValue> NoPol = ImmutableDictionary<string, PolicyValue>.Empty;
    private static readonly IReadOnlyDictionary<string, object?> NoClient = ImmutableDictionary<string, object?>.Empty;
    private static readonly FunctionCallExpression Fn = new(new SqlQualifiedName("lower"), new Expression[] { Col("c") });

    private static ColumnReference Col(string name) => new(new SqlQualifiedName(name));
    private static LiteralExpression Str(string v) => new(v, LiteralType.String);
    private static LiteralExpression Num(object v) => new(v, LiteralType.Integer);
    private static LiteralExpression Dec(object v) => new(v, LiteralType.Decimal);
    private static LiteralExpression Bool(bool v) => new(v, LiteralType.Boolean);
    private static LiteralExpression Null() => new(null, LiteralType.Null);
    private static ParameterReference Param(string n) => new(n);
    private static PolicyParameterExpression Pol(string n) => new(n, SqlParameterType.String);
    private static BinaryExpression Bin(Expression l, BinaryOperator op, Expression r) => new(l, op, r);
    private static BinaryExpression Eq(Expression l, Expression r) => Bin(l, BinaryOperator.Equal, r);
    private static UnaryExpression Not(Expression e) => new(UnaryOperator.Not, e);
    private static UnaryExpression Neg(Expression e) => new(UnaryOperator.Negate, e);
    private static UnaryExpression IsNull(Expression e) => new(UnaryOperator.IsNull, e);
    private static CastExpression Cast(Expression e, string t) => new(e, t);
    private static SqlIdentifier Id(string n) => new(n);

    private static HashSet<string> Set(params string[] items) => new(items, StringComparer.OrdinalIgnoreCase);

    private static PreExecutionRowCheck CompileOne(Expression predicate, Expression cell) =>
        PreExecutionRowCheck.Compile(predicate, Set("c"), [Id("c")], [new RowValueExpression([cell])]);

    private static void Passes(
        Expression predicate,
        Expression cell,
        IReadOnlyDictionary<string, object?>? client = null,
        IReadOnlyDictionary<string, PolicyValue>? pol = null) =>
        CompileOne(predicate, cell).Validate(pol ?? NoPol, client ?? NoClient, Dialect);

    private static void Violates(
        Expression predicate,
        Expression cell,
        IReadOnlyDictionary<string, object?>? client = null,
        IReadOnlyDictionary<string, PolicyValue>? pol = null) =>
        Assert.Throws<DmlCheckOptionViolationException>(() =>
            CompileOne(predicate, cell).Validate(pol ?? NoPol, client ?? NoClient, Dialect));

    private static Dictionary<string, object?> Row(string key, object? value) => new(StringComparer.OrdinalIgnoreCase) { [key] = value };

    private static void RowMapPasses(Expression predicate, Dictionary<string, object?> row, params string[] policyColumns) =>
        PreExecutionRowCheck.ValidateRowMap(predicate, Set(policyColumns), NoPol, row, RowMapTestTypes.For(row), Dialect);

    private static void RowMapViolates(Expression predicate, Dictionary<string, object?> row, params string[] policyColumns) =>
        Assert.Throws<DmlCheckOptionViolationException>(() =>
            PreExecutionRowCheck.ValidateRowMap(predicate, Set(policyColumns), NoPol, row, RowMapTestTypes.For(row), Dialect));

    private static SqlCompileNotSupportedException RowMapUnsupported(Expression predicate) =>
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            PreExecutionRowCheck.ValidateRowMap(predicate, Set(), NoPol, Row("c", 1), RowMapTestTypes.For(Row("c", 1)), Dialect));

    // ---- argument guards ----

    [Fact]
    public void Compile_NullArguments_ThrowArgumentNull()
    {
        var p = Eq(Col("c"), Str("x"));
        IReadOnlyList<SqlIdentifier> cols = [Id("c")];
        IReadOnlyList<RowValueExpression> rows = [new RowValueExpression([Str("x")])];
        Assert.Throws<ArgumentNullException>(() => PreExecutionRowCheck.Compile(null!, Set("c"), cols, rows));
        Assert.Throws<ArgumentNullException>(() => PreExecutionRowCheck.Compile(p, null!, cols, rows));
        Assert.Throws<ArgumentNullException>(() => PreExecutionRowCheck.Compile(p, Set("c"), null!, rows));
        Assert.Throws<ArgumentNullException>(() => PreExecutionRowCheck.Compile(p, Set("c"), cols, null!));
    }

    [Fact]
    public void Validate_NullArguments_ThrowArgumentNull()
    {
        var check = CompileOne(Eq(Col("c"), Str("x")), Str("x"));
        Assert.Throws<ArgumentNullException>(() => check.Validate(null!, NoClient, Dialect));
        Assert.Throws<ArgumentNullException>(() => check.Validate(NoPol, null!, Dialect));
    }

    [Fact]
    public void ValidateRowMap_NullArguments_ThrowArgumentNull()
    {
        var p = Eq(Col("c"), Num(1));
        var row = Row("c", 1);
        Assert.Throws<ArgumentNullException>(() => PreExecutionRowCheck.ValidateRowMap(null!, Set("c"), NoPol, row, RowMapTestTypes.For(row), Dialect));
        Assert.Throws<ArgumentNullException>(() => PreExecutionRowCheck.ValidateRowMap(p, null!, NoPol, row, RowMapTestTypes.For(row), Dialect));
        Assert.Throws<ArgumentNullException>(() => PreExecutionRowCheck.ValidateRowMap(p, Set("c"), null!, row, RowMapTestTypes.For(row), Dialect));
        Assert.Throws<ArgumentNullException>(() => PreExecutionRowCheck.ValidateRowMap(p, Set("c"), NoPol, null!, RowMapTestTypes.For(null!), Dialect));
    }

    // ---- Compile messages ----

    [Fact]
    public void Compile_EmptyRows_RejectedWithSpecificMessage()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            PreExecutionRowCheck.Compile(Eq(Col("c"), Str("x")), Set("c"), [Id("c")], []));
        Assert.Equal("An INSERT VALUES clause without rows cannot be verified.", ex.Message);
    }

    [Fact]
    public void Compile_PolicyColumnNotWritten_RejectedWithSpecificMessage()
    {
        var ex = Assert.Throws<SecurityException>(() => PreExecutionRowCheck.Compile(
            Eq(Col("c"), Str("x")), Set("c"), [Id("other")], [new RowValueExpression([Str("x")])]));
        Assert.Equal("An INSERT into a table with a row-level policy must supply every column the policy references.", ex.Message);
    }

    [Fact]
    public void Compile_PredicateColumnNotWrittenWithEmptyPolicySet_RejectedByAstValidation()
    {
        var ex = Assert.Throws<SecurityException>(() => PreExecutionRowCheck.Compile(
            Eq(Col("c"), Str("x")), Set(), [Id("other")], [new RowValueExpression([Str("x")])]));
        Assert.Equal("An INSERT into a table with a row-level policy must supply every column the policy references.", ex.Message);
    }

    [Fact]
    public void Compile_ValueCountMismatch_RejectedWithSpecificMessage()
    {
        var ex = Assert.Throws<SecurityException>(() => PreExecutionRowCheck.Compile(
            Eq(Col("c"), Str("x")), Set("c"), [Id("c")], [new RowValueExpression([Str("x"), Str("y")])]));
        Assert.Equal("The number of inserted values does not match the column list.", ex.Message);
    }

    [Fact]
    public void Compile_PolicyColumnsAreNormalizedToLowerCaseAndExposed()
    {
        var check = PreExecutionRowCheck.Compile(
            Eq(Col("Dept"), Str("x")), Set("DEPT"), [Id("dept")], [new RowValueExpression([Str("x")]), new RowValueExpression([Str("y")])]);
        Assert.Equal(2, check.RowCount);
        Assert.Contains("dept", check.PolicyColumns);
        Assert.DoesNotContain("DEPT", check.PolicyColumns);
    }

    // ---- Covers ----

    private static PreExecutionRowCheck TwoColumnCheck() => PreExecutionRowCheck.Compile(
        Eq(Col("a"), Str("x")),
        Set("a"),
        [Id("a"), Id("b")],
        [new RowValueExpression([Str("x"), Str("y")])]);

    private static ValuesQueryBody OneRow() => new([new RowValueExpression([Str("x"), Str("y")])]);

    [Fact]
    public void Covers_NullRequiredColumns_SkipsCheckAndMatches() =>
        Assert.True(TwoColumnCheck().Covers(null, [Id("a"), Id("b")], OneRow()));

    [Fact]
    public void Covers_RequiredColumnMatchesCaseInsensitively() =>
        Assert.True(TwoColumnCheck().Covers(Set("A"), [Id("a"), Id("b")], OneRow()));

    [Fact]
    public void Covers_RequiredColumnWrittenButNotPolicyChecked_ReturnsFalse() =>
        Assert.False(TwoColumnCheck().Covers(Set("b"), [Id("a"), Id("b")], OneRow()));

    [Fact]
    public void Covers_RequiredColumnUnknown_ReturnsFalse() =>
        Assert.False(TwoColumnCheck().Covers(Set("zzz"), [Id("a"), Id("b")], OneRow()));

    [Fact]
    public void Covers_ColumnCountMismatch_ReturnsFalse() =>
        Assert.False(TwoColumnCheck().Covers(null, [Id("a")], OneRow()));

    [Fact]
    public void Covers_RowCountMismatch_ReturnsFalse()
    {
        var twoRows = new ValuesQueryBody([new RowValueExpression([Str("x"), Str("y")]), new RowValueExpression([Str("x"), Str("y")])]);
        Assert.False(TwoColumnCheck().Covers(null, [Id("a"), Id("b")], twoRows));
    }

    [Fact]
    public void Covers_ColumnNameMismatch_ReturnsFalse() =>
        Assert.False(TwoColumnCheck().Covers(null, [Id("a"), Id("c")], OneRow()));

    [Fact]
    public void Covers_ColumnOrderMismatch_ReturnsFalse() =>
        Assert.False(TwoColumnCheck().Covers(null, [Id("b"), Id("a")], OneRow()));

    // ---- Validate outcomes ----

    [Fact]
    public void Validate_MatchingRow_Passes() => Passes(Eq(Col("c"), Str("FIN")), Str("FIN"));

    [Fact]
    public void Validate_NonMatchingRow_Violates() => Violates(Eq(Col("c"), Str("FIN")), Str("HR"));

    [Fact]
    public void Validate_SecondRowViolating_Violates()
    {
        var check = PreExecutionRowCheck.Compile(
            Eq(Col("c"), Str("FIN")), Set("c"), [Id("c")], [new RowValueExpression([Str("FIN")]), new RowValueExpression([Str("HR")])]);
        Assert.Throws<DmlCheckOptionViolationException>(() => check.Validate(NoPol, NoClient, Dialect));
    }

    [Fact]
    public void Validate_ClientParameterPrefixesAreTrimmed()
    {
        foreach (var key in new[] { "v", "@v", ":v", "$v" })
        {
            Passes(Eq(Col("c"), Str("FIN")), Param("v"), new Dictionary<string, object?> { [key] = "FIN" });
        }

        Violates(Eq(Col("c"), Str("FIN")), Param("@v"), new Dictionary<string, object?> { ["$v"] = "HR" });
    }

    [Fact]
    public void Validate_ClientParameterDbNullBecomesNull()
    {
        var client = new Dictionary<string, object?> { ["v"] = DBNull.Value };
        Passes(IsNull(Col("c")), Param("v"), client);
        Violates(Eq(Col("c"), Str("x")), Param("v"), client);
    }

    [Fact]
    public void Validate_MissingClientParameter_FailsClosedWithSpecificMessage()
    {
        var check = CompileOne(Eq(Col("c"), Str("x")), Param("missing"));
        var ex = Assert.Throws<SecurityException>(() => check.Validate(NoPol, NoClient, Dialect));
        Assert.Equal("A client parameter value could not be resolved for pre-execution row verification.", ex.Message);
    }

    [Fact]
    public void Validate_PolicyParameter_ResolvedAndDbNullBecomesNull()
    {
        var pol = new Dictionary<string, PolicyValue> { ["p"] = new PolicyValue("FIN", SqlParameterType.String) };
        Passes(Eq(Col("c"), Str("FIN")), Pol("p"), pol: pol);
        Violates(Eq(Col("c"), Str("HR")), Pol("p"), pol: pol);

        var dbNull = new Dictionary<string, PolicyValue> { ["p"] = new PolicyValue(DBNull.Value, SqlParameterType.String) };
        Passes(IsNull(Col("c")), Pol("p"), pol: dbNull);
    }

    [Fact]
    public void Validate_MissingPolicyParameter_FailsClosedWithSpecificMessage()
    {
        var check = CompileOne(Eq(Col("c"), Str("x")), Pol("missing"));
        var ex = Assert.Throws<SecurityException>(() => check.Validate(NoPol, NoClient, Dialect));
        Assert.Equal("A policy parameter value could not be resolved for pre-execution row verification.", ex.Message);
    }

    [Fact]
    public void Validate_LiteralDbNullAndNullTypedLiteral_AreNull()
    {
        Passes(IsNull(Col("c")), new LiteralExpression(DBNull.Value, LiteralType.String));
        Passes(IsNull(Col("c")), new LiteralExpression("not-null", LiteralType.Null));
        Passes(IsNull(Col("c")), Null());
        Violates(Eq(Col("c"), Str("x")), new LiteralExpression(DBNull.Value, LiteralType.String));
    }

    [Fact]
    public void ValidateRowMap_ColumnValueDbNull_IsNull()
    {
        RowMapPasses(IsNull(Col("c")), Row("c", DBNull.Value), "c");
        RowMapViolates(Eq(Col("c"), Str("x")), Row("c", DBNull.Value), "c");
    }

    [Fact]
    public void ValidateRowMap_ColumnLookupIsCaseSensitiveOnRowMap_FailsClosedWithSpecificMessage()
    {
        var row = new Dictionary<string, object?> { ["C"] = 1 };
        var ex = Assert.Throws<SecurityException>(() =>
            PreExecutionRowCheck.ValidateRowMap(Eq(Col("c"), Num(1)), Set("C"), NoPol, row, RowMapTestTypes.For(row), Dialect));
        Assert.Equal("A policy column value could not be resolved for pre-execution row verification.", ex.Message);
    }

    [Fact]
    public void ValidateRowMap_PolicyColumnMissing_RejectedWithSpecificMessage()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            PreExecutionRowCheck.ValidateRowMap(Eq(Col("c"), Num(1)), Set("zzz"), NoPol, Row("c", 1), RowMapTestTypes.For(Row("c", 1)), Dialect));
        Assert.Equal("A bounded write into a table with a row-level policy must supply every column the policy references.", ex.Message);
    }

    [Fact]
    public void ValidateRowMap_PredicateColumnMissingWithEmptyPolicySet_RejectedByAstValidation()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            PreExecutionRowCheck.ValidateRowMap(Eq(Col("zzz"), Num(1)), Set(), NoPol, Row("c", 1), RowMapTestTypes.For(Row("c", 1)), Dialect));
        Assert.Equal("An INSERT into a table with a row-level policy must supply every column the policy references.", ex.Message);
    }

    [Fact]
    public void ValidateRowMap_UnsupportedPredicate_FailsAtCompileTimeNotAsViolation()
    {
        var ex = RowMapUnsupported(Fn);
        Assert.Contains("pre-execution row-level security evaluation does not support 'FunctionCallExpression'", ex.Message, StringComparison.Ordinal);
    }

    // ---- ValidatePolicyAst recursion: unsupported node nested at every position ----

    public static TheoryData<string> NestedPositions() => new()
    {
        "securityPredicate", "paren", "cast", "not", "negate", "isNull", "binaryLeft", "binaryRight",
        "inOperand", "inItem", "betweenOperand", "betweenLower", "betweenUpper", "distinctLeft", "distinctRight"
    };

    private static Expression Nest(string position) => position switch
    {
        "securityPredicate" => new SecurityPredicateExpression(Fn, new SecurityPredicateId("t", 0), SecurityScope.Root),
        "paren" => new ParenthesizedExpression(Fn),
        "cast" => Cast(Fn, "int"),
        "not" => Not(Fn),
        "negate" => Neg(Fn),
        "isNull" => IsNull(Fn),
        "binaryLeft" => Eq(Fn, Num(1)),
        "binaryRight" => Eq(Num(1), Fn),
        "inOperand" => new InListExpression(Fn, [Num(1)], false),
        "inItem" => new InListExpression(Num(1), [Num(1), Fn], false),
        "betweenOperand" => new BetweenExpression(Fn, Num(1), Num(2), false),
        "betweenLower" => new BetweenExpression(Num(1), Fn, Num(2), false),
        "betweenUpper" => new BetweenExpression(Num(1), Num(0), Fn, false),
        "distinctLeft" => new IsDistinctFromExpression(Fn, Num(1), false),
        "distinctRight" => new IsDistinctFromExpression(Num(1), Fn, false),
        _ => throw new ArgumentOutOfRangeException(nameof(position))
    };

    [Theory]
    [MemberData(nameof(NestedPositions))]
    public void ValidateRowMap_UnsupportedNodeNestedAnywhere_FailsClosed(string position)
    {
        var ex = RowMapUnsupported(Nest(position));
        Assert.Contains("'FunctionCallExpression'", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(NestedPositions))]
    public void Compile_UnsupportedNodeNestedAnywhere_FailsClosed(string position) =>
        Assert.Throws<SqlCompileNotSupportedException>(() => CompileOne(Nest(position), Str("x")));

    [Theory]
    [InlineData("securityPredicate")]
    [InlineData("paren")]
    [InlineData("cast")]
    [InlineData("not")]
    [InlineData("binaryLeft")]
    [InlineData("binaryRight")]
    [InlineData("inOperand")]
    [InlineData("inItem")]
    [InlineData("betweenOperand")]
    [InlineData("betweenLower")]
    [InlineData("betweenUpper")]
    [InlineData("distinctLeft")]
    [InlineData("distinctRight")]
    public void ValidateRowMap_MissingColumnNestedAnywhere_FailsClosedAsMissingPolicyColumn(string position)
    {
        var missing = Col("zzz");
        Expression nested = position switch
        {
            "securityPredicate" => new SecurityPredicateExpression(Eq(missing, Num(1)), new SecurityPredicateId("t", 0), SecurityScope.Root),
            "paren" => new ParenthesizedExpression(Eq(missing, Num(1))),
            "cast" => Eq(Cast(missing, "int"), Num(1)),
            "not" => Not(Eq(missing, Num(1))),
            "binaryLeft" => Eq(missing, Num(1)),
            "binaryRight" => Eq(Num(1), missing),
            "inOperand" => new InListExpression(missing, [Num(1)], false),
            "inItem" => new InListExpression(Num(1), [Num(1), missing], false),
            "betweenOperand" => new BetweenExpression(missing, Num(1), Num(2), false),
            "betweenLower" => new BetweenExpression(Num(1), missing, Num(2), false),
            "betweenUpper" => new BetweenExpression(Num(1), Num(0), missing, false),
            "distinctLeft" => new IsDistinctFromExpression(missing, Num(1), false),
            _ => new IsDistinctFromExpression(Num(1), missing, false)
        };

        var ex = Assert.Throws<SecurityException>(() =>
            PreExecutionRowCheck.ValidateRowMap(nested, Set(), NoPol, Row("c", 1), RowMapTestTypes.For(Row("c", 1)), Dialect));
        Assert.StartsWith("An INSERT into a table", ex.Message, StringComparison.Ordinal);
    }

    // ---- ValidateCellAst ----

    [Fact]
    public void Compile_CellColumnReference_RejectedWithSpecificMessage()
    {
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() => CompileOne(Eq(Col("c"), Str("x")), Col("c")));
        Assert.Contains("requires literal or parameter values for policy columns, not 'ColumnReference'", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Compile_CellNotUnary_Rejected() =>
        Assert.Throws<SqlCompileNotSupportedException>(() => CompileOne(Eq(Col("c"), Str("x")), Not(Bool(true))));

    [Fact]
    public void Compile_CellWrappersWithUnsupportedInner_Rejected()
    {
        var p = Eq(Col("c"), Str("x"));
        Assert.Throws<SqlCompileNotSupportedException>(() => CompileOne(p, new ParenthesizedExpression(Fn)));
        Assert.Throws<SqlCompileNotSupportedException>(() => CompileOne(p, Cast(Fn, "int")));
        Assert.Throws<SqlCompileNotSupportedException>(() => CompileOne(p, Neg(Fn)));
        Assert.Throws<SqlCompileNotSupportedException>(() => CompileOne(p, new ParenthesizedExpression(Cast(Neg(Fn), "int"))));
    }

    [Fact]
    public void Compile_CellWrappersWithSupportedInner_Accepted()
    {
        var p = Eq(Col("c"), Num(-5));
        Passes(p, new ParenthesizedExpression(Neg(Num(5))));
        Passes(p, Cast(Neg(Num(5)), "int"));
    }
}
