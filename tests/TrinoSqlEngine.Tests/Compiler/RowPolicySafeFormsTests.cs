using System.Security;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;
using Xunit;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>
/// Issue #2007: explicitly written non-raising forms under a row policy on the strict (unfenced) path: <c>TRY_CAST</c> to a scalar type where
/// the source has it, a division by <c>NULLIF(&lt;constant&gt;, 0)</c>, and the Databricks <c>try_*</c> arithmetic. Each accepted form has a
/// refused raising variant (SEC-1); functions with a data-dependent run time stay refused inside them (SEC-2). Nothing is rewritten.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public sealed class RowPolicySafeFormsTests
{
    private readonly FastSqlEngine _engine = new();

    private static CompileRequest Request(TargetSqlDialect dialect, StatementPermissions permissions = StatementPermissions.ReadOnly)
    {
        var rowFilters = new DictPolicyProvider();
        rowFilters.Predicates[Orders] = PolicyPredicate.Create(
            new BinaryExpression(
                new ColumnReference(new SqlQualifiedName([new SqlIdentifier("Region", true)])),
                BinaryOperator.Equal, new PolicyParameterExpression("__pol_region", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__pol_region"] = new("EU", SqlParameterType.String) });
        rowFilters.NoPolicy.Add(Lookup);
        rowFilters.NoPolicy.Add(Entitlements);
        return new CompileRequest
        {
            TargetDialect = dialect,
            Statements = permissions,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            AllowedFunctions = SqlFunctionAllowlists.Build(dialect, null),
            Policy = new GovernancePolicy
            {
                RowFilters = rowFilters,
                Masks = new DictMaskProvider(),
                Catalog = Catalog()
            }
        };
    }

    private CompiledSql Compile(string sql, TargetSqlDialect dialect) => _engine.Compile(sql.AsMemory(), Request(dialect), CancellationToken.None);

    private static DialectCapabilities Caps(TargetSqlDialect dialect) => DialectCapabilityTable.Default.Get(dialect);

    // ---- try_* arithmetic (Databricks) ----

    [Theory]
    [InlineData("SELECT try_divide(Amount, Id) AS r FROM Orders")]
    [InlineData("SELECT Id FROM Orders WHERE try_divide(Amount, Id) > 1")]
    [InlineData("SELECT try_add(Amount, Id) AS a, try_subtract(Amount, Id) AS s, try_multiply(Amount, Id) AS m FROM Orders")]
    [InlineData("SELECT try_divide(try_multiply(Amount, 100), nullif(Id, 0)) AS pct FROM Orders")]
    [InlineData("SELECT try_divide(sum(TRY_CAST(Amount AS double)), count(*)) AS avg_amount FROM Orders")]
    public void TryArithmetic_OnDatabricks_IsAccepted(string sql)
    {
        Assert.True(Caps(TargetSqlDialect.Databricks).HasTryArithmetic);
        var compiled = Compile(sql, TargetSqlDialect.Databricks);
        Assert.Contains("TRY_", compiled.Sql, StringComparison.Ordinal);
    }

    [Fact]
    public void TryArithmetic_IsEmittedAsWritten_NotRewritten()
    {
        var compiled = Compile("SELECT try_divide(Amount, Id) AS r FROM Orders", TargetSqlDialect.Databricks);

        Assert.Contains("TRY_DIVIDE(", compiled.Sql, StringComparison.Ordinal);
        Assert.DoesNotContain("NULLIF", compiled.Sql, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    // SEC-1: the raising spelling of the same arithmetic stays refused.
    [InlineData("SELECT Amount / Id AS r FROM Orders")]
    [InlineData("SELECT Amount + Id AS r FROM Orders")]
    [InlineData("SELECT Amount * Id AS r FROM Orders")]
    // SEC-1: a raising operand inside the safe function is judged on its own.
    [InlineData("SELECT try_divide(Amount * 2, Id) AS r FROM Orders")]
    [InlineData("SELECT try_divide(CAST(Status AS integer), Id) AS r FROM Orders")]
    // SEC-1: only numeric operands (a text operand is an implicit conversion, a date operand is date arithmetic).
    [InlineData("SELECT try_divide(Status, Id) AS r FROM Orders")]
    [InlineData("SELECT try_add(Id, Status) AS r FROM Orders")]
    [InlineData("SELECT try_add(current_date, Id) AS r FROM Orders")]
    [InlineData("SELECT Id FROM Orders WHERE try_divide(Amount, Id) = 'x'")]
    // SEC-2: functions with a data-dependent error or run time stay refused inside the safe form.
    [InlineData("SELECT try_divide(sqrt(Amount), 2) AS r FROM Orders")]
    [InlineData("SELECT try_divide(regexp_replace(Status, 'a', 'b'), 2) AS r FROM Orders")]
    public void TryArithmetic_RaisingVariants_StayRefusedOnDatabricks(string sql)
    {
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, TargetSqlDialect.Databricks));
    }

    [Theory]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void TryArithmetic_OnOtherDialects_IsRefused(TargetSqlDialect dialect)
    {
        Assert.False(Caps(dialect).HasTryArithmetic);
        Assert.ThrowsAny<SecurityException>(() => Compile("SELECT try_divide(Amount, Id) AS r FROM Orders", dialect));

        // The guard itself refuses the call on a dialect without the non-raising semantics, even where a deployment permits the name.
        var call = new FunctionCallExpression(new SqlQualifiedName("try_divide"), [Number(1), Number(2)]);
        var ex = Assert.Throws<RowPolicyExpressionRejectedException>(() => RowPolicyErrorGuard.Enforce(call, Catalog(), dialect: dialect));
        Assert.Equal(dialect, ex.Dialect);
        Assert.Equal(RowPolicyErrorGuard.Message, ex.Message);
    }

    [Theory]
    [InlineData("try_divide", 1)]
    [InlineData("try_divide", 3)]
    [InlineData("try_add", 1)]
    public void TryArithmetic_WithAnotherArity_IsRefusedByTheGuard(string name, int arity)
    {
        var call = new FunctionCallExpression(new SqlQualifiedName(name), Enumerable.Range(1, arity).Select(i => (Expression)Number(i)).ToArray());
        Assert.Throws<RowPolicyExpressionRejectedException>(() => RowPolicyErrorGuard.Enforce(call, Catalog(), dialect: TargetSqlDialect.Databricks));
    }

    [Fact]
    public void TryArithmetic_WithoutDialect_IsRefusedByTheGuard()
    {
        var call = new FunctionCallExpression(new SqlQualifiedName("try_divide"), [Number(1), Number(2)]);
        Assert.Throws<RowPolicyExpressionRejectedException>(() => RowPolicyErrorGuard.Enforce(call, Catalog()));
    }

    [Fact]
    public void TryArithmetic_AsWindowOrDistinctCall_IsRefusedByTheGuard()
    {
        var name = new SqlQualifiedName("try_divide");
        Expression[] args = [Number(1), Number(2)];
        Assert.Throws<RowPolicyExpressionRejectedException>(() => RowPolicyErrorGuard.Enforce(
            new FunctionCallExpression(name, args, Distinct: true), Catalog(), dialect: TargetSqlDialect.Databricks));
        Assert.Throws<RowPolicyExpressionRejectedException>(() => RowPolicyErrorGuard.Enforce(
            new FunctionCallExpression(name, args, Window: new WindowSpecification(null, null)), Catalog(), dialect: TargetSqlDialect.Databricks));
    }

    // ---- division by NULLIF(<constant>, 0) ----

    [Theory]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Databricks)]
    public void DivisionByNullifOfASafeConstant_IsAccepted(TargetSqlDialect dialect)
    {
        var compiled = Compile("SELECT Amount / NULLIF(100, 0) AS r, Id % nullif(7, 0) AS m FROM Orders WHERE Amount / NULLIF(2.5, 0.0) > 1", dialect);
        Assert.Contains("NULLIF", compiled.Sql, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    // SEC-1: a column, bind or expression inside NULLIF can be a fraction or -1 (overflow), so it stays refused on the strict path.
    [InlineData("SELECT Amount / NULLIF(Id, 0) AS r FROM Orders")]
    [InlineData("SELECT Amount / NULLIF(Amount, 0) AS r FROM Orders")]
    [InlineData("SELECT Amount / NULLIF(__param_d, 0) AS r FROM Orders")]
    [InlineData("SELECT Amount / NULLIF(Id - 1, 0) AS r FROM Orders")]
    // SEC-1: a constant that is no safe divisor on its own (fraction, -1) stays refused inside NULLIF.
    [InlineData("SELECT Amount / NULLIF(0.5, 0) AS r FROM Orders")]
    [InlineData("SELECT Id / NULLIF(-1, 0) AS r FROM Orders")]
    // SEC-1: the second operand must be a literal zero.
    [InlineData("SELECT Amount / NULLIF(2, 1) AS r FROM Orders")]
    [InlineData("SELECT Amount / NULLIF(2, Id) AS r FROM Orders")]
    [InlineData("SELECT Amount / NULLIF(2, __param_z) AS r FROM Orders")]
    [InlineData("SELECT Amount / NULLIF(2) AS r FROM Orders")]
    [InlineData("SELECT Amount / coalesce(2, 0) AS r FROM Orders")]
    public void DivisionByNullif_RaisingVariants_StayRefused(string sql)
    {
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, TargetSqlDialect.DuckDb));
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, TargetSqlDialect.Databricks));
    }

    [Theory]
    // SEC-1: the smallest integer divided by -1 overflows (SQL Server, PostgreSQL, DuckDB), so -1 is no safe divisor.
    [InlineData("SELECT Id / -1 AS r FROM Orders")]
    [InlineData("SELECT Id % -1 AS r FROM Orders")]
    [InlineData("SELECT Id / (-1) AS r FROM Orders")]
    [InlineData("SELECT Id / -1.0 AS r FROM Orders")]
    public void DivisionByMinusOne_IsRefused(string sql)
    {
        Assert.Throws<RowPolicyExpressionRejectedException>(() => Compile(sql, TargetSqlDialect.DuckDb));
    }

    [Fact]
    public void DivisionByANegativeOneLiteral_IsRefusedByTheGuard()
    {
        foreach (var op in new[] { BinaryOperator.Divide, BinaryOperator.Modulo })
        {
            var division = new BinaryExpression(Number(5), op, new LiteralExpression(-1L, LiteralType.Integer));
            Assert.Throws<RowPolicyExpressionRejectedException>(() => RowPolicyErrorGuard.Enforce(division, Catalog(), dialect: TargetSqlDialect.DuckDb));
        }
    }

    [Theory]
    [InlineData("SELECT Id / 1 AS r FROM Orders")]
    [InlineData("SELECT Id / 2.5 AS r FROM Orders")]
    [InlineData("SELECT Id % 2 AS r FROM Orders")]
    public void DivisionBySafeConstant_StaysAccepted(string sql)
    {
        Assert.False(string.IsNullOrEmpty(Compile(sql, TargetSqlDialect.DuckDb).Sql));
    }

    // ---- TRY_CAST ----

    [Theory]
    [InlineData(TargetSqlDialect.DuckDb, "integer")]
    [InlineData(TargetSqlDialect.DuckDb, "decimal(10,2)")]
    [InlineData(TargetSqlDialect.DuckDb, "date")]
    [InlineData(TargetSqlDialect.DuckDb, "timestamp")]
    [InlineData(TargetSqlDialect.DuckDb, "boolean")]
    [InlineData(TargetSqlDialect.DuckDb, "varchar")]
    [InlineData(TargetSqlDialect.Databricks, "bigint")]
    [InlineData(TargetSqlDialect.Databricks, "double")]
    [InlineData(TargetSqlDialect.Databricks, "date")]
    public void TryCastToAScalarType_IsAccepted(TargetSqlDialect dialect, string type)
    {
        Assert.True(Caps(dialect).SupportsTryCast);
        Assert.False(string.IsNullOrEmpty(Compile($"SELECT TRY_CAST(Status AS {type}) AS v FROM Orders WHERE TRY_CAST(Status AS {type}) IS NOT NULL", dialect).Sql));
    }

    [Theory]
    // SEC-1: a conversion to a structured or binary type can still raise on malformed input (SQL Server TRY_CAST to xml), or has no
    // verified non-raising semantics on every dialect: refused on the strict path.
    [InlineData("xml")]
    [InlineData("json")]
    [InlineData("uuid")]
    [InlineData("uniqueidentifier")]
    [InlineData("varbinary(10)")]
    [InlineData("geography")]
    [InlineData("sql_variant")]
    [InlineData("hierarchyid")]
    public void TryCastToAStructuredOrBinaryType_IsRefusedByTheGuard(string type)
    {
        foreach (var dialect in new[] { TargetSqlDialect.SqlServer, TargetSqlDialect.DuckDb, TargetSqlDialect.Databricks })
        {
            var cast = new CastExpression(new LiteralExpression("a", LiteralType.String), type, IsTryCast: true);
            Assert.Throws<RowPolicyExpressionRejectedException>(() => RowPolicyErrorGuard.Enforce(cast, Catalog(), dialect: dialect));
        }
    }

    [Fact]
    public void TryCastToXml_OnTheStrictSqlServerPath_IsRefused()
    {
        const string sql = "DELETE FROM Orders WHERE TRY_CAST(Status AS xml) IS NULL";
        var request = Request(TargetSqlDialect.SqlServer, StatementPermissions.Delete).WithTestWritePermit(sql);
        var ex = Assert.Throws<RowPolicyExpressionRejectedException>(() => _engine.Compile(sql.AsMemory(), request, CancellationToken.None));
        Assert.False(ex.EvaluationFenced);
    }

    [Fact]
    public void TryCastToInteger_OnTheStrictSqlServerPath_IsAccepted()
    {
        const string sql = "DELETE FROM Orders WHERE TRY_CAST(Status AS integer) = 1";
        var request = Request(TargetSqlDialect.SqlServer, StatementPermissions.Delete).WithTestWritePermit(sql);
        Assert.False(string.IsNullOrEmpty(_engine.Compile(sql.AsMemory(), request, CancellationToken.None).Sql));
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void TryCast_OnADialectWithoutIt_IsRefusedByTheGuard(TargetSqlDialect dialect)
    {
        Assert.False(Caps(dialect).SupportsTryCast);
        var cast = new CastExpression(new LiteralExpression("1", LiteralType.String), "integer", IsTryCast: true);
        Assert.Throws<RowPolicyExpressionRejectedException>(() => RowPolicyErrorGuard.Enforce(cast, Catalog(), dialect: dialect));
    }

    [Fact]
    public void TryCast_WithoutDialect_IsRefusedByTheGuard()
    {
        var cast = new CastExpression(new LiteralExpression("1", LiteralType.String), "integer", IsTryCast: true);
        Assert.Throws<RowPolicyExpressionRejectedException>(() => RowPolicyErrorGuard.Enforce(cast, Catalog()));
    }

    [Theory]
    // SEC-1: the raising CAST of the same conversion stays refused on the strict path.
    [InlineData("SELECT CAST(Status AS integer) AS v FROM Orders")]
    // SEC-1: a raising operand inside TRY_CAST is judged on its own.
    [InlineData("SELECT TRY_CAST(Amount / Id AS integer) AS v FROM Orders")]
    [InlineData("SELECT TRY_CAST(sqrt(Amount) AS integer) AS v FROM Orders")]
    public void TryCast_RaisingVariants_StayRefused(string sql)
    {
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, TargetSqlDialect.DuckDb));
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, TargetSqlDialect.Databricks));
    }

    // ---- refusal message ----

    [Theory]
    [InlineData(TargetSqlDialect.Databricks, "SELECT Amount / Id AS r FROM Orders")]
    [InlineData(TargetSqlDialect.DuckDb, "SELECT Amount / NULLIF(Id, 0) AS r FROM Orders")]
    public void Refusal_KeepsTheFixedMessage_AndCarriesTheDialect(TargetSqlDialect dialect, string sql)
    {
        var ex = Assert.Throws<RowPolicyExpressionRejectedException>(() => Compile(sql, dialect));
        Assert.Equal(RowPolicyErrorGuard.Message, ex.Message);
        Assert.Equal(GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed, ex.Code);
        Assert.Equal(dialect, ex.Dialect);
        Assert.False(ex.EvaluationFenced);
    }

    private static LiteralExpression Number(int value) => new(value, LiteralType.Integer);
}
