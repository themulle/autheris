using System.Collections.Immutable;
using System.Data;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>CR-ADG-09 / SEC-ADG-16 item 2: policy binds take their type from the catalog type of the compared column.</summary>
[Trait("Category", "SqlGate")]
public class ColumnBindTypeTests
{
    private static readonly TableIdentity Orders = new("dbo", "Orders");
    private static readonly TableIdentity Entitlements = new("dbo", "Entitlements");

    private readonly FastSqlEngine _engine = new();
    private readonly DictPolicyProvider _rowFilters = new();
    private readonly DictMaskProvider _masks = new();

    private static InMemoryTableCatalog Catalog(string ordersTenantType, string entitlementsTenantType = "nvarchar(64)", string regionType = "varchar(20)") => new(new[]
    {
        new TableCatalogEntry(Orders, ImmutableArray.Create(
            new CatalogColumn("Id", "int"), new CatalogColumn("TenantId", ordersTenantType), new CatalogColumn("Region", regionType)), 1),
        new TableCatalogEntry(Entitlements, ImmutableArray.Create(
            new CatalogColumn("Id", "int"), new CatalogColumn("TenantId", entitlementsTenantType), new CatalogColumn("OrderId", "int")), 1)
    }, "dbo");

    private CompiledSql Compile(string sql, InMemoryTableCatalog catalog, TargetSqlDialect dialect = TargetSqlDialect.SqlServer) =>
        _engine.Compile(sql.AsMemory(), new CompileRequest
        {
            TargetDialect = dialect,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            Policy = new GovernancePolicy
            {
                RowFilters = _rowFilters,
                Masks = _masks,
                Catalog = catalog            }
        }, CancellationToken.None);

    private static PolicyPredicate Compare(string column, string value, BinaryOperator op = BinaryOperator.Equal) => PolicyPredicate.Create(
        new BinaryExpression(
            new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier(column, true) })), op,
            new PolicyParameterExpression("__pol_v", SqlParameterType.String)),
        new Dictionary<string, PolicyValue> { ["__pol_v"] = new(value, SqlParameterType.String) });

    private static DbParameter0 Bind(CompiledSql compiled, int index)
    {
        using var command = new TrinoSqlEngine.Tests.Compiler.BinderMutationTests.RecCommand();
        new SqlServerCompiledSqlBinder().Bind(command, compiled, new Dictionary<string, object?>());
        var p = command.Parameters[index];
        return new DbParameter0(p.DbType, p.Size, p.Value);
    }

    private sealed record DbParameter0(DbType DbType, int Size, object? Value);

    [Fact]
    public void BindType_FollowsCatalogColumnType_ForComparisons()
    {
        _rowFilters.Predicates[Orders] = Compare("TenantId", "acme");
        var varchar = Compile("SELECT id FROM orders", Catalog("varchar(64)"));
        var owner = Assert.Single(varchar.Parameters, p => p.Origin == ParameterOrigin.Policy);
        Assert.Equal("varchar(64)", owner.ColumnType);
        var ansi = Bind(varchar, owner.Ordinal);
        Assert.Equal(DbType.AnsiString, ansi.DbType);   // varchar column, varchar bind: the seek survives
        Assert.Equal(64, ansi.Size);

        var nvarchar = Compile("SELECT id FROM orders", Catalog("nvarchar(64)"));
        var unicode = Bind(nvarchar, Assert.Single(nvarchar.Parameters, p => p.Origin == ParameterOrigin.Policy).Ordinal);
        Assert.Equal(DbType.String, unicode.DbType);
    }

    [Fact]
    public void AnsiBind_NeverTruncatesALongPolicyValue()
    {
        string longValue = new('a', 70);
        _rowFilters.Predicates[Orders] = Compare("TenantId", longValue);
        var compiled = Compile("SELECT id FROM orders", Catalog("varchar(64)"));
        var bound = Bind(compiled, Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy).Ordinal);
        Assert.Equal(DbType.AnsiString, bound.DbType);
        Assert.True(bound.Size >= 70 || bound.Size == -1, "the parameter must not be smaller than the value (a provider truncates)");
        Assert.Equal(longValue, bound.Value);
    }

    [Fact]
    public void PolicyParameter_ComparedWithAColumn_CarriesTheColumnType()
    {
        _rowFilters.Predicates[Orders] = Compare("Region", "EU");
        var compiled = Compile("SELECT id FROM orders", Catalog("nvarchar(64)"));
        var policy = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);
        Assert.Equal("varchar(20)", policy.ColumnType);
        Assert.Equal(DbType.AnsiString, Bind(compiled, policy.Ordinal).DbType);
    }

    [Theory]
    [InlineData(BinaryOperator.NotEqual)]
    [InlineData(BinaryOperator.LessThan)]
    [InlineData(BinaryOperator.GreaterThanOrEqual)]
    public void PolicyParameter_InOtherComparisons_CarriesTheColumnType(BinaryOperator op)
    {
        _rowFilters.Predicates[Orders] = Compare("Region", "EU", op);
        var compiled = Compile("SELECT id FROM orders", Catalog("nvarchar(64)"));
        Assert.Equal("varchar(20)", Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy).ColumnType);
    }

    [Fact]
    public void PolicyParameter_InASubquery_KeepsTheValueType()
    {
        // The column inside the subquery belongs to another table; the target entry must not guess its type.
        var subquery = new ExistsExpression(new SelectStatement(null,
            new QuerySpecification(false, new SelectItem[] { new ColumnSelectItem(new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("e", true), new SqlIdentifier("Id", true) })), null) },
                new NamedTableSource(new SqlQualifiedName(new[] { new SqlIdentifier("dbo", true), new SqlIdentifier("Entitlements", true) }), new SqlIdentifier("e", true)),
                new BinaryExpression(new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("e", true), new SqlIdentifier("OrderId", true) })),
                    BinaryOperator.Equal, new PolicyParameterExpression("__pol_v", SqlParameterType.String)),
                null, null), null, null));
        _rowFilters.Predicates[Orders] = PolicyPredicate.Create(subquery, new Dictionary<string, PolicyValue> { ["__pol_v"] = new("7", SqlParameterType.String) });
        var compiled = Compile("SELECT id FROM orders", Catalog("nvarchar(64)"));
        Assert.All(compiled.Parameters.Where(p => p.Origin == ParameterOrigin.Policy), p => Assert.Null(p.ColumnType));
    }

    [Fact]
    public void CacheHit_KeepsTheColumnTypeAndRebindsTheValue()
    {
        _rowFilters.Predicates[Orders] = Compare("TenantId", "acme");
        var first = Compile("SELECT id FROM orders", Catalog("varchar(64)"));
        _rowFilters.Predicates[Orders] = Compare("TenantId", "other");
        var hit = Compile("SELECT id FROM orders", Catalog("varchar(64)"));
        Assert.True(_engine.CompileCache.Stats.Hits >= 1);
        var owner = Assert.Single(hit.Parameters, p => p.Origin == ParameterOrigin.Policy);
        Assert.Equal("varchar(64)", owner.ColumnType);
        Assert.Equal("other", owner.Value);
        _ = first;
    }

    [Theory]
    [InlineData("VARCHAR2(64)", ColumnTypeClass.AnsiText)]
    [InlineData("varchar(max)", ColumnTypeClass.AnsiText)]
    [InlineData("nvarchar(64)", ColumnTypeClass.UnicodeText)]
    [InlineData("NVARCHAR2(10)", ColumnTypeClass.UnicodeText)]
    [InlineData("NUMBER(10,2)", ColumnTypeClass.Numeric)]
    [InlineData("decimal(18,2)", ColumnTypeClass.Numeric)]
    [InlineData("int", ColumnTypeClass.Numeric)]
    [InlineData("uniqueidentifier", ColumnTypeClass.Other)]
    [InlineData("", ColumnTypeClass.Unknown)]
    [InlineData("varchar(64); DROP TABLE x", ColumnTypeClass.Unknown)]
    public void Classify_CatalogTypes(string type, ColumnTypeClass expected) =>
        Assert.Equal(expected, ColumnBindAdapter.Classify(type));

    [Fact]
    public void Oracle_NumericColumn_BindsANumericLookingStringAsNumber_AvoidingOra01722()
    {
        var adapted = ColumnBindAdapter.Adapt(ColumnBindStyle.Oracle, SqlParameterType.String, "42", "NUMBER(10)");
        Assert.Equal(SqlParameterType.Decimal, adapted.Type);
        Assert.Equal(42m, adapted.Value);

        // A value that is not a number stays text: Oracle then fails closed instead of converting the column.
        Assert.Equal(SqlParameterType.String, ColumnBindAdapter.Adapt(ColumnBindStyle.Oracle, SqlParameterType.String, "acme", "NUMBER(10)").Type);
    }

    [Fact]
    public void Oracle_TextColumn_BindsANumberAsText_NeverConvertingTheColumn()
    {
        var adapted = ColumnBindAdapter.Adapt(ColumnBindStyle.Oracle, SqlParameterType.Int32, 5, "VARCHAR2(20)");
        Assert.Equal(SqlParameterType.String, adapted.Type);
        Assert.Equal("5", adapted.Value);
        Assert.Equal(SqlParameterType.Int32, ColumnBindAdapter.Adapt(ColumnBindStyle.Oracle, SqlParameterType.Int32, 5, "NUMBER(10)").Type);
    }

    [Fact]
    public void OtherDialects_KeepTheValueType()
    {
        Assert.Equal(SqlParameterType.String, ColumnBindAdapter.Adapt(ColumnBindStyle.None, SqlParameterType.String, "42", "NUMBER(10)").Type);
        var compiled = Compile("SELECT id FROM orders", Catalog("varchar(64)"), dialect: TargetSqlDialect.PostgreSql);
        using var command = new TrinoSqlEngine.Tests.Compiler.BinderMutationTests.RecCommand();
        new PostgreSqlCompiledSqlBinder().Bind(command, compiled, new Dictionary<string, object?>());
        Assert.All(command.Parameters.Cast<System.Data.Common.DbParameter>(), p => Assert.NotEqual(DbType.AnsiString, p.DbType));
    }

    // ---- WP-X0-fix item 5: PostgreSQL leaves the type of a user literal to the server ----

    [Theory]
    [InlineData("integer")]
    [InlineData("bigint")]
    [InlineData("numeric(18,2)")]
    [InlineData("timestamp")]
    [InlineData("timestamp without time zone")]
    [InlineData("date")]
    [InlineData("uuid")]
    [InlineData("boolean")]
    public void PostgreSql_StringLiteralVsNonTextColumn_IsLeftToServerInference(string columnType)
    {
        var adapted = ColumnBindAdapter.Adapt(ColumnBindStyle.PostgreSql, SqlParameterType.String, "2", columnType);
        Assert.True(adapted.ServerInferredType);
        Assert.Equal("2", adapted.Value);
    }

    [Theory]
    [InlineData("text")]
    [InlineData("varchar(20)")]
    [InlineData("character varying")]
    [InlineData("citext")]   // a case-insensitive text type: the bind must keep text equality semantics
    [InlineData(null)]
    public void PostgreSql_StringLiteralVsTextOrUnknownColumn_KeepsTheTextBind(string? columnType) =>
        Assert.False(ColumnBindAdapter.Adapt(ColumnBindStyle.PostgreSql, SqlParameterType.String, "x", columnType).ServerInferredType);

    [Fact]
    public void PostgreSql_NonStringValues_KeepTheirType() =>
        Assert.False(ColumnBindAdapter.Adapt(ColumnBindStyle.PostgreSql, SqlParameterType.Int32, 2, "integer").ServerInferredType);

    [Theory]
    [InlineData("date", true)]
    [InlineData("numeric(18,2)", true)]
    [InlineData("uuid", true)]
    [InlineData("text", false)]
    [InlineData(null, false)]
    public void PostgreSql_Null_takes_the_type_of_the_column(string? columnType, bool inferred) =>
        Assert.Equal(inferred, ColumnBindAdapter.NullFollowsColumn(columnType));

    [Theory]
    [InlineData("5", true)]
    [InlineData(null, true)]
    [InlineData(5L, false)]
    public void PostgreSql_ClientValue_follows_the_column_it_is_compared_with(object? value, bool inferred)
    {
        var compiled = Compile("SELECT id FROM orders WHERE id = __param_p", Catalog("text"), TargetSqlDialect.PostgreSql);
        using var command = new BinderMutationTests.RecCommand(static () => new BinderMutationTests.NpgsqlParameter());

        new PostgreSqlCompiledSqlBinder().Bind(command, compiled, new Dictionary<string, object?> { ["p"] = value });

        var parameter = command.Parameters.Cast<BinderMutationTests.NpgsqlParameter>().Single();
        Assert.Equal(inferred, parameter.NpgsqlDbType == BinderMutationTests.FakeNpgsqlDbType.Unknown);
    }

    [Fact]
    public void ClientValue_of_a_typed_channel_takes_the_form_of_the_column()
    {
        var instant = new DateTime(2025, 2, 1, 0, 0, 0, DateTimeKind.Utc);
        var uuid = Guid.NewGuid();

        Assert.Equal(((object?)new DateTimeOffset(instant), SqlParameterType.TimestampTz), ColumnBindAdapter.ClientValue(instant, SqlParameterType.Timestamp, TargetSqlDialect.PostgreSql, "timestamptz"));
        var (wall, type) = ColumnBindAdapter.ClientValue(instant, SqlParameterType.Timestamp, TargetSqlDialect.PostgreSql, "timestamp");
        Assert.Equal((DateTimeKind.Unspecified, SqlParameterType.Timestamp), (((DateTime)wall!).Kind, type));
        Assert.Equal(((object?)uuid, SqlParameterType.Uuid), ColumnBindAdapter.ClientValue(uuid, SqlParameterType.String, TargetSqlDialect.PostgreSql, "uuid"));
        Assert.Equal(((object?)uuid, SqlParameterType.String), ColumnBindAdapter.ClientValue(uuid, SqlParameterType.String, TargetSqlDialect.PostgreSql, "varchar"));
    }

    [Fact]
    public void PostgreSql_PolicyBindAgainstACitextColumn_IsNeverServerInferred()
    {
        // A policy comparison on a citext column must stay a text comparison: an inferred citext bind would be case-insensitive.
        _rowFilters.Predicates[Orders] = Compare("TenantId", "acme");
        var compiled = Compile("SELECT id FROM orders", Catalog("citext"), TargetSqlDialect.PostgreSql);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);
        using var command = new TrinoSqlEngine.Tests.Compiler.BinderMutationTests.RecCommand();
        new PostgreSqlCompiledSqlBinder().Bind(command, compiled, new Dictionary<string, object?>());
        Assert.All(command.Parameters.Cast<System.Data.Common.DbParameter>(), p => Assert.Equal(DbType.String, p.DbType));
    }
}
