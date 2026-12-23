using System.Collections.Immutable;
using System.Security;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;
using Xunit;

namespace TrinoSqlEngine.Tests.Security;

/// <summary>
/// The row check of a bounded REST or GraphQL write judges the value the database stores, with the rule the SQL INSERT check applies:
/// values are normalised to the catalog type of the column, and a string column only appears in equality or IN with a bound value.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public class RowMapStoredValueTests
{
    private const TargetSqlDialect Dialect = TargetSqlDialect.SqlServer;

    private static ColumnReference Col(string name) => new(new SqlQualifiedName([new SqlIdentifier(name, IsQuoted: false)]));
    private static LiteralExpression Str(string v) => new(v, LiteralType.String);
    private static LiteralExpression Num(object v) => new(v, LiteralType.Integer);
    private static BinaryExpression Bin(Expression l, BinaryOperator op, Expression r) => new(l, op, r);
    private static readonly IReadOnlyDictionary<string, PolicyValue> NoPol = ImmutableDictionary<string, PolicyValue>.Empty;

    private static IReadOnlyDictionary<string, string> Types(params (string Column, string Type)[] columns) =>
        columns.ToDictionary(c => c.Column, c => c.Type, StringComparer.OrdinalIgnoreCase);

    private static Dictionary<string, object?> Row(params (string Column, object? Value)[] values) =>
        values.ToDictionary(v => v.Column, v => v.Value, StringComparer.OrdinalIgnoreCase);

    private static void Check(Expression predicate, Dictionary<string, object?> row, IReadOnlyDictionary<string, string> types) =>
        PreExecutionRowCheck.ValidateRowMap(predicate, new HashSet<string>(row.Keys, StringComparer.OrdinalIgnoreCase), NoPol, row, types, Dialect);

    [Theory]
    [InlineData("<>")]
    [InlineData("<")]
    [InlineData(">")]
    [InlineData("<=")]
    [InlineData(">=")]
    public void String_column_in_a_negated_or_range_comparison_is_refused(string op)
    {
        var binary = op switch
        {
            "<>" => BinaryOperator.NotEqual, "<" => BinaryOperator.LessThan, ">" => BinaryOperator.GreaterThan,
            "<=" => BinaryOperator.LessThanOrEqual, _ => BinaryOperator.GreaterThanOrEqual
        };
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            Check(Bin(Col("department"), binary, Str("HR")), Row(("department", "hr")), Types(("department", "nvarchar(20)"))));
    }

    [Fact]
    public void String_column_in_a_negated_expression_or_not_in_is_refused()
    {
        var types = Types(("department", "varchar(20)"));
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            Check(new UnaryExpression(UnaryOperator.Not, Bin(Col("department"), BinaryOperator.Equal, Str("HR"))), Row(("department", "hr")), types));
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            Check(new InListExpression(Col("department"), new Expression[] { Str("HR") }, true), Row(("department", "hr")), types));
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            Check(new BetweenExpression(Col("department"), Str("A"), Str("Z"), false), Row(("department", "hr")), types));
    }

    [Fact]
    public void String_column_in_equality_or_in_is_compared_exactly()
    {
        var types = Types(("department", "varchar(20)"));
        Check(Bin(Col("department"), BinaryOperator.Equal, Str("HR")), Row(("department", "HR")), types);
        Check(new InListExpression(Col("department"), new Expression[] { Str("HR"), Str("IT") }, false), Row(("department", "IT")), types);
        Assert.Throws<DmlCheckOptionViolationException>(() =>
            Check(Bin(Col("department"), BinaryOperator.Equal, Str("HR")), Row(("department", "hr")), types));
        Assert.Throws<DmlCheckOptionViolationException>(() =>
            Check(Bin(Col("department"), BinaryOperator.Equal, Str("HR")), Row(("department", "HR ")), types));
    }

    [Fact]
    public void Integer_column_is_judged_on_the_stored_integer()
    {
        var predicate = Bin(Col("level"), BinaryOperator.GreaterThan, Num(3));
        var types = Types(("level", "int"));
        Check(predicate, Row(("level", 4)), types);
        Check(predicate, Row(("level", "4")), types);
        Check(predicate, Row(("level", 4.0m)), types);
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(predicate, Row(("level", 3.5m)), types));
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(predicate, Row(("level", 3.5d)), types));
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(predicate, Row(("level", "3.5")), types));
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(predicate, Row(("level", 5_000_000_000L)), types));
    }

    [Fact]
    public void Decimal_column_is_judged_on_the_rounded_value()
    {
        var predicate = Bin(Col("amount"), BinaryOperator.Equal, new LiteralExpression(1.25m, LiteralType.Decimal));
        var types = Types(("amount", "decimal(10,2)"));
        Check(predicate, Row(("amount", 1.254m)), types);
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(predicate, Row(("amount", 1.255m)), types));
    }

    [Theory]
    [InlineData("geometry")]
    [InlineData("hierarchyid")]
    [InlineData("")]
    public void Policy_column_with_an_unsupported_catalog_type_is_refused(string type)
    {
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            Check(Bin(Col("c"), BinaryOperator.Equal, Num(1)), Row(("c", 1)), Types(("c", type))));
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            Check(Bin(Col("c"), BinaryOperator.Equal, Num(1)), Row(("c", 1)), Types()));
    }

    [Fact]
    public void Insert_check_and_row_check_refuse_the_same_string_forms()
    {
        bool IsText(string name) => name == "department";
        Expression[] forms =
        [
            Bin(Col("department"), BinaryOperator.NotEqual, Str("HR")),
            Bin(Col("department"), BinaryOperator.GreaterThan, Str("HR")),
            new UnaryExpression(UnaryOperator.Not, Bin(Col("department"), BinaryOperator.Equal, Str("HR"))),
            new InListExpression(Col("department"), new Expression[] { Str("HR") }, true),
            new BetweenExpression(Col("department"), Str("A"), Str("Z"), false)
        ];
        foreach (var form in forms)
        {
            Assert.Throws<InsertCheckPolicy.UnsupportedStringPredicateException>(() => InsertCheckPolicy.RequireExactStringForms(form, IsText));
        }

        InsertCheckPolicy.RequireExactStringForms(Bin(Col("department"), BinaryOperator.Equal, Str("HR")), IsText);
        InsertCheckPolicy.RequireExactStringForms(new InListExpression(Col("department"), new Expression[] { Str("HR") }, false), IsText);
    }

    [Fact]
    public void Boolean_column_is_compared_with_zero_and_one()
    {
        var types = Types(("flag", "bit"));
        var predicate = Bin(Col("flag"), BinaryOperator.Equal, Num(1));
        Check(predicate, Row(("flag", true)), types);
        Check(predicate, Row(("flag", 1)), types);
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(predicate, Row(("flag", false)), types));
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(predicate, Row(("flag", 0)), types));
    }

    [Fact]
    public void Temporal_value_with_an_ambiguous_offset_or_time_is_refused()
    {
        var offset = "2026-01-01T00:30:00+02:00";
        var notNull = new UnaryExpression(UnaryOperator.IsNotNull, Col("t"));
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(notNull, Row(("t", offset)), Types(("t", "date"))));
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(notNull, Row(("t", "2026-01-01T10:00:00")), Types(("t", "date"))));
        Check(notNull, Row(("t", "2026-01-01")), Types(("t", "date")));
        Assert.Throws<DmlCheckOptionViolationException>(() => Check(notNull, Row(("t", offset)), Types(("t", "timestamp without time zone"))));
        Check(notNull, Row(("t", offset)), Types(("t", "timestamp with time zone")));
        Check(notNull, Row(("t", offset)), Types(("t", "datetimeoffset")));
        Check(notNull, Row(("t", "2026-01-01T00:30:00Z")), Types(("t", "datetime2")));
    }
}
