using System.Collections.Immutable;
using System.Data;
using System.Reflection;
using System.Security;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;

namespace TrinoSqlEngine.Tests.Security;

/// <summary>
/// Non-ASCII values compared against SQL Server <c>varchar</c> columns must never be sent as <c>DbType.AnsiString</c>
/// (which lets providers replace unrepresentable characters with <c>?</c> or best-fit mappings such as <c>Ł</c> -> <c>L</c>):
/// they stay Unicode (<c>DbType.String</c>), while pure ASCII values retain <c>DbType.AnsiString</c> and <c>ConfigureAnsiString</c>
/// fails closed if a non-ASCII value ever reaches it.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public sealed class SqlServerVarcharBindSecurityTests
{
    private static readonly TableIdentity Departments = new("dbo", "Departments");

    private static InMemoryTableCatalog Catalog(string departmentType = "varchar(20)") => new(
        new[]
        {
            new TableCatalogEntry(
                Departments,
                ImmutableArray.Create(
                    new CatalogColumn("Id", "int"),
                    new CatalogColumn("TenantId", "varchar(64)"),
                    new CatalogColumn("Department", departmentType)),
                "TenantId",
                1)
        },
        "dbo");

    private static CompiledSql CompilePolicyQuery(string claimValue, string departmentType = "varchar(20)")
    {
        var rowFilters = new DictPolicyProvider();
        rowFilters.Predicates[Departments] = PolicyPredicate.Create(
            new BinaryExpression(
                new ColumnReference(new SqlQualifiedName([new SqlIdentifier("Department", true)])),
                BinaryOperator.Equal,
                new PolicyParameterExpression("__pol_dept", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__pol_dept"] = new(claimValue, SqlParameterType.String) });

        return new FastSqlEngine().Compile(
            "SELECT id FROM departments".AsMemory(),
            new CompileRequest
            {
                TargetDialect = TargetSqlDialect.SqlServer,
                TokenGuards = SqlTokenSecurityOptions.Strict,
                Policy = new GovernancePolicy
                {
                    RowFilters = rowFilters,
                    Masks = new DictMaskProvider(),
                    Catalog = Catalog(departmentType),
                    Tenant = new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String)
                }
            },
            CancellationToken.None);
    }

    private static (DbType DbType, int Size, object? Value) BindSlot(CompiledSql compiled, int ordinal)
    {
        using var command = new BinderMutationTests.RecCommand();
        new SqlServerCompiledSqlBinder().Bind(command, compiled, new Dictionary<string, object?>());
        var p = command.Parameters[ordinal];
        return (p.DbType, p.Size, p.Value);
    }

    [Theory]
    [InlineData("Łódź")]
    [InlineData("客户A")]
    [InlineData("café")]
    [InlineData("€100")]
    public void NonAsciiPolicyValue_AgainstVarcharColumn_IsBoundAsUnicode_NotAnsiString(string claimValue)
    {
        var compiled = CompilePolicyQuery(claimValue, "varchar(20)");
        var policy = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);
        Assert.Equal("varchar(20)", policy.ColumnType);

        var bound = BindSlot(compiled, policy.Ordinal);

        Assert.Equal(DbType.String, bound.DbType);
        Assert.Equal(claimValue, bound.Value);
        Assert.Equal(4000, bound.Size);
    }

    [Fact]
    public void AsciiPolicyValue_AgainstVarcharColumn_StillBindsAsAnsiString()
    {
        var compiled = CompilePolicyQuery("Sales", "varchar(20)");
        var policy = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);

        var bound = BindSlot(compiled, policy.Ordinal);

        Assert.Equal(DbType.AnsiString, bound.DbType);
        Assert.Equal(20, bound.Size);
        Assert.Equal("Sales", bound.Value);
    }

    [Theory]
    [InlineData("Łódź")]
    [InlineData("客户A")]
    public void NonAsciiUserLiteralAndKeysetSeek_AgainstVarcharColumn_AreBoundAsUnicode(string text)
    {
        var rowFilters = new DictPolicyProvider();
        rowFilters.NoPolicy.Add(Departments);
        var compiled = new FastSqlEngine().Compile(
            $"SELECT id FROM departments WHERE department = '{text}'".AsMemory(),
            new CompileRequest
            {
                TargetDialect = TargetSqlDialect.SqlServer,
                TokenGuards = SqlTokenSecurityOptions.Strict,
                Policy = new GovernancePolicy
                {
                    RowFilters = rowFilters,
                    Masks = new DictMaskProvider(),
                    Catalog = Catalog("varchar(20)"),
                    Tenant = new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String)
                }
            },
            CancellationToken.None);

        var literal = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.QueryLiteral);
        var boundLiteral = BindSlot(compiled, literal.Ordinal);
        Assert.Equal(DbType.String, boundLiteral.DbType);
        Assert.Equal(text, boundLiteral.Value);

        var seekCompiled = new CompiledSql(
            "SELECT 1",
            ImmutableArray.Create(new BoundParameter("@p0", "@p0", 0, text, SqlParameterType.String, ParameterOrigin.KeysetSeek, "keyset:0", "varchar(20)")),
            TargetSqlDialect.SqlServer,
            SqlStatementClass.Select,
            ImmutableArray<SecurityPredicateId>.Empty,
            "test");
        var boundSeek = BindSlot(seekCompiled, 0);
        Assert.Equal(DbType.String, boundSeek.DbType);
        Assert.Equal(text, boundSeek.Value);
    }

    [Fact]
    public void ColumnBindAdapter_SqlServer_OnlyProducesAnsiStringForPureAsciiValues()
    {
        Assert.True(ColumnBindAdapter.Adapt(ColumnBindStyle.SqlServer, SqlParameterType.String, "EU", "varchar(20)").AnsiString);
        Assert.False(ColumnBindAdapter.Adapt(ColumnBindStyle.SqlServer, SqlParameterType.String, "Łódź", "varchar(20)").AnsiString);
        Assert.False(ColumnBindAdapter.Adapt(ColumnBindStyle.SqlServer, SqlParameterType.String, "客户A", "char(10)").AnsiString);
    }

    [Fact]
    public void ConfigureAnsiString_FailsClosed_IfNonAsciiValueEverReachesIt()
    {
        var method = typeof(DbCommandCompiledSqlBinder).GetMethod("ConfigureAnsiString", BindingFlags.NonPublic | BindingFlags.Instance)
            ?? throw new MissingMethodException("ConfigureAnsiString");
        var binder = new SqlServerCompiledSqlBinder();
        var parameter = new BinderMutationTests.RecParameter();
        var adapted = new AdaptedBind(SqlParameterType.String, "Łódź", AnsiString: true, DeclaredLength: 20);

        var ex = Assert.Throws<TargetInvocationException>(() => method.Invoke(binder, [parameter, adapted]));
        Assert.IsType<SecurityException>(ex.InnerException);
    }
}
