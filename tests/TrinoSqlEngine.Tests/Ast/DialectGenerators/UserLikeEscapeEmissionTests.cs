namespace TrinoSqlEngine.Tests.Ast.DialectGenerators;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Collections.Immutable;
using System.Threading;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

[Trait("Category", "Security")]
[Trait("Category", "SqlGate")]
[RowPolicyGuardOff]
public sealed class UserLikeEscapeEmissionTests
{
    private static readonly TableIdentity Orders = new("dbo", "Orders");

    private static readonly InMemoryTableCatalog Catalog = new(new[]
    {
        new TableCatalogEntry(
            Orders,
            ImmutableArray.Create(
                new CatalogColumn("Id", "int"),
                new CatalogColumn("TenantId", "nvarchar(64)"),
                new CatalogColumn("Email", "nvarchar(200)"),
                new CatalogColumn("Name", "nvarchar(200)")),
            "TenantId",
            1)
    }, "dbo");

    private static CompiledSql Compile(
        string sql,
        TargetSqlDialect dialect,
        FastSqlEngine? engine = null,
        DictPolicyProvider? rowFilters = null,
        string[]? gatewayParameters = null) =>
        (engine ?? new FastSqlEngine()).Compile(
            sql.AsMemory(),
            new CompileRequest
            {
                TargetDialect = dialect,
                GatewayLikePatternParameters = (gatewayParameters ?? Array.Empty<string>()).ToFrozenSet(StringComparer.Ordinal),
                TokenGuards = SqlTokenSecurityOptions.Strict with
                {
                    RejectBackslashInStrings = false,
                    RejectBracketLexerDifferentials = false
                },
                Policy = new GovernancePolicy
                {
                    RowFilters = rowFilters ?? new DictPolicyProvider(),
                    Masks = new DictMaskProvider(),
                    Catalog = Catalog,
                    Tenant = new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String)
                }
            },
            CancellationToken.None);

    [Fact]
    public void SqlServer_BracketInLiteralPattern_EscapesBracket_EmitsEscapeBackslash_AndBindsPattern()
    {
        var compiled = Compile("SELECT id FROM orders WHERE name LIKE 'a[b]%_c'", TargetSqlDialect.SqlServer);

        Assert.Contains("ESCAPE '\\'", compiled.Sql, StringComparison.Ordinal);
        Assert.DoesNotContain("a[b]", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(compiled.Parameters, p => Equals(p.Value, "a\\[b]%_c"));
    }

    [Fact]
    public void SqlServer_CustomEscapeChar_EscapesBracketsWithoutDoubleEscaping()
    {
        var compiled = Compile(
            "SELECT id FROM orders WHERE name LIKE 'a[b]!%c![d]!!' ESCAPE '!'",
            TargetSqlDialect.SqlServer);

        Assert.Contains("ESCAPE ", compiled.Sql, StringComparison.Ordinal);
        Assert.DoesNotContain("a[b]", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(compiled.Parameters, p => Equals(p.Value, "a![b]!%c![d]!!"));
        Assert.Contains(compiled.Parameters, p => Equals(p.Value, "!"));
    }

    [Theory]
    [InlineData("SELECT id FROM orders WHERE name LIKE 'a%' ESCAPE 'ab'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE 'a%' ESCAPE ''")]
    [InlineData("SELECT id FROM orders WHERE name LIKE 'a%' ESCAPE '%'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE 'a%' ESCAPE '_'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE 'a%' ESCAPE '\u0001'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE 'a%' ESCAPE email")]
    public void UserEscape_NonSinglePrintableAsciiOrWildcard_IsRejected(string sql)
    {
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() => Compile(sql, TargetSqlDialect.PostgreSql));
        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);
    }

    [Fact]
    public void SqlServer_GatewayOwnedParameterPattern_IsWrappedSoBracketIsLiteral_AndStaysBound()
    {
        var compiled = Compile(
            "SELECT id FROM orders WHERE name LIKE __param_gw_tf_0 ESCAPE '!'",
            TargetSqlDialect.SqlServer,
            gatewayParameters: new[] { "gw_tf_0" });

        Assert.Contains("REPLACE(CAST(", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains("AS nvarchar(max)", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains("'['", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(" ESCAPE ", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(compiled.Parameters, p => p.SourceName == "gw_tf_0");
        Assert.Contains(compiled.Parameters, p => Equals(p.Value, "!"));
        Assert.DoesNotContain("gw_tf_0", compiled.Sql, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_userp ESCAPE '!'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_gw_tf_1 ESCAPE '!'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_gw_tf_0 || '%' ESCAPE '!'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE email ESCAPE '!'")]
    public void SqlServer_NonGatewayOrUnescapedNonLiteralPattern_IsRejectedEvenWithAllowList(string sql)
    {
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() =>
            Compile(sql, TargetSqlDialect.SqlServer, gatewayParameters: new[] { "gw_tf_0" }));
        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);
    }

    [Fact]
    public void SqlServer_GatewayParameterPattern_WithBracketEscape_IsRejected()
    {
        Assert.Throws<SqlCompileNotSupportedException>(() => Compile(
            "SELECT id FROM orders WHERE name LIKE __param_gw_tf_0 ESCAPE '['",
            TargetSqlDialect.SqlServer,
            gatewayParameters: new[] { "gw_tf_0" }));
    }

    [Theory]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_userp ESCAPE '!'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_gw_tf_0 ESCAPE '!'")]
    public void SqlServer_ParameterPattern_WithEmptyAllowList_IsRejected(string sql)
    {
        Assert.Throws<SqlCompileNotSupportedException>(() => Compile(sql, TargetSqlDialect.SqlServer));
    }

    [Theory]
    [InlineData("SELECT id FROM orders WHERE name LIKE email")]
    [InlineData("SELECT id FROM orders WHERE name LIKE lower(email)")]
    [InlineData("SELECT id FROM orders WHERE name LIKE '%' || email || '%'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE concat('%', email)")]
    [InlineData("SELECT id FROM orders WHERE name LIKE concat('%', lower(__param_p))")]
    [InlineData("SELECT id FROM orders WHERE name LIKE upper(__param_p)")]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_p + 'a'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE CASE WHEN id = 1 THEN 'a%' ELSE 'b%' END")]
    public void SqlServer_ColumnOrFunctionPattern_IsRefusedAndNamed(string sql)
    {
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() => Compile(sql, TargetSqlDialect.SqlServer));
        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);
        Assert.Equal(TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.LikePatternExpression, ex.PublicConstruct);
        Assert.Equal(1, ex.Line);
        Assert.Equal(sql.IndexOf(" LIKE ", StringComparison.Ordinal) + 2, ex.Column);
        Assert.DoesNotContain("email", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_p ESCAPE '!'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE '%' || __param_p ESCAPE '!'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE concat('%', __param_p) ESCAPE '\\'")]
    public void SqlServer_CallerEscapeWithNonLiteralPattern_IsRefused(string sql)
    {
        // A REPLACE over the bound value cannot keep the caller's escape sequences intact, so the combination stays refused (named).
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() => Compile(sql, TargetSqlDialect.SqlServer));
        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);
        Assert.Equal(TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.LikePatternExpression, ex.PublicConstruct);
    }

    [Theory]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_p", "[name] LIKE REPLACE(CAST(@p1 AS nvarchar(max)), '[', '[[]')")]
    [InlineData("SELECT id FROM orders WHERE name NOT LIKE (__param_p)", "[name] NOT LIKE REPLACE(CAST(@p1 AS nvarchar(max)), '[', '[[]')")]
    [InlineData("SELECT id FROM orders WHERE name LIKE '%' || __param_p || '%'", "[name] LIKE REPLACE(CAST((@p1 + @p2 + @p1) AS nvarchar(max)), '[', '[[]')")]
    [InlineData("SELECT id FROM orders WHERE name LIKE concat('%', __param_p, '%')", "[name] LIKE REPLACE(CAST(CONCAT(@p1, @p2, @p1) AS nvarchar(max)), '[', '[[]')")]
    public void SqlServer_CallerParameterPattern_IsBoundNeverInlined_AndBracketIsReplaced(string sql, string expected)
    {
        var compiled = Compile(sql, TargetSqlDialect.SqlServer);

        Assert.True(compiled.Sql.Contains(expected, StringComparison.OrdinalIgnoreCase), compiled.Sql);
        // No ESCAPE: '\' stays literal and %/_ keep their wildcard meaning, exactly like a string-literal pattern.
        Assert.DoesNotContain("ESCAPE", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(compiled.Parameters, p => p.SourceName == "p");
        Assert.DoesNotContain("__param_p", compiled.Sql, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServer_CallerParameterPattern_InjectionValue_StaysBound()
    {
        const string hostile = "%[a-z]'; DROP TABLE orders;--]%";
        var compiled = Compile("SELECT id FROM orders WHERE name LIKE __param_p", TargetSqlDialect.SqlServer);
        var command = new BinderMutationTests.RecCommand();
        CompiledSqlBinders.For(TargetSqlDialect.SqlServer).Bind(command, compiled, new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["p"] = hostile });

        // The value is bound unchanged (the REPLACE runs in the database), and the text carries neither the value nor any part of it.
        Assert.DoesNotContain("DROP", command.CommandText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("[a-z]", command.CommandText, StringComparison.Ordinal);
        Assert.Contains(command.Parameters.Cast<System.Data.Common.DbParameter>(), p => Equals(p.Value, hostile));
    }

    [Fact]
    public void SqlServer_CallerParameterPattern_CacheHit_StaysBound()
    {
        var engine = new FastSqlEngine();
        const string sql = "SELECT id FROM orders WHERE name LIKE '%' || __param_p || '%'";

        var first = Compile(sql, TargetSqlDialect.SqlServer, engine);
        var second = Compile(sql, TargetSqlDialect.SqlServer, engine);

        Assert.Equal(first.Sql, second.Sql);
        Assert.Equal(1, CountOccurrences(second.Sql, "REPLACE("));
        Assert.Contains(second.Parameters, p => Equals(p.Value, "%"));
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Databricks)]
    public void OtherDialects_CallerParameterPattern_AreNotWrapped(TargetSqlDialect dialect)
    {
        var compiled = Compile("SELECT id FROM orders WHERE name LIKE '%' || __param_p || '%'", dialect);

        Assert.DoesNotContain("REPLACE(", compiled.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("[[]", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(compiled.Parameters, p => p.SourceName == "p");
    }

    private static int CountOccurrences(string text, string token)
    {
        int count = 0;
        for (int i = text.IndexOf(token, StringComparison.Ordinal); i >= 0; i = text.IndexOf(token, i + token.Length, StringComparison.Ordinal)) count++;
        return count;
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Databricks)]
    public void PostgreSql_And_Databricks_EmitExplicitEscape_ForLiteralAndNonLiteralPatterns(TargetSqlDialect dialect)
    {
        var literal = Compile("SELECT id FROM orders WHERE name LIKE 'a\\b%'", dialect);
        // Spark interprets backslash escapes inside quoted literals, so Databricks needs the doubled form and has no "no escape" spelling.
        var backslashEscape = dialect == TargetSqlDialect.Databricks ? "ESCAPE '\\\\'" : "ESCAPE '\\'";
        Assert.Contains(backslashEscape, literal.Sql, StringComparison.Ordinal);
        Assert.Contains(literal.Parameters, p => Equals(p.Value, "a\\\\b%"));

        var nonLiteral = Compile("SELECT id, name LIKE email AS m FROM orders", dialect);
        Assert.Contains(dialect == TargetSqlDialect.Databricks ? backslashEscape : "ESCAPE ''", nonLiteral.Sql, StringComparison.Ordinal);

        var custom = Compile("SELECT id FROM orders WHERE name LIKE 'a\\b%' ESCAPE '!'", dialect);
        Assert.Contains(custom.Parameters, p => Equals(p.Value, "a\\b%"));
        Assert.Contains(custom.Parameters, p => Equals(p.Value, "!"));
    }

    [Theory]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void Oracle_DuckDb_WithoutExplicitEscape_RemainsUntouched(TargetSqlDialect dialect)
    {
        var compiled = Compile("SELECT id FROM orders WHERE name LIKE 'a[b]%'", dialect);

        Assert.DoesNotContain("ESCAPE", compiled.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(compiled.Parameters, p => Equals(p.Value, "a[b]%"));
    }

    [Fact]
    public void RewrittenPattern_ExceedingMaxQueryLength_ThrowsSqlLimitExceeded()
    {
        string brackets = new string('[', 60);
        string sql = $"SELECT id FROM orders WHERE name LIKE '{brackets}'";
        var engine = new FastSqlEngine { MaxQueryLength = sql.Length + 10 };

        var ex = Assert.Throws<SqlLimitExceededException>(() => Compile(sql, TargetSqlDialect.SqlServer, engine));
        Assert.Equal(SqlLimitKind.QueryLength, ex.Kind);
    }

    [Theory]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_gw_tf_10 ESCAPE '!'")]
    [InlineData("SELECT id FROM orders WHERE name LIKE __param_GW_TF_1 ESCAPE '!'")]
    public void SqlServer_AllowListMatchIsExactAndCaseSensitive(string sql)
    {
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            Compile(sql, TargetSqlDialect.SqlServer, gatewayParameters: new[] { "gw_tf_1" }));
    }

    [Fact]
    public void SqlServer_GatewayParameterPattern_IsCastToMaxSoDoubledBracketsCannotTruncate()
    {
        // The engine only emits SQL: the invariant is the CAST in the text, because REPLACE keeps the type of its first argument
        // (a 4001-character value of only '[' doubles to 8002 characters and would be cut for a plain nvarchar(4000) parameter).
        var compiled = Compile(
            "SELECT id FROM orders WHERE name LIKE __param_gw_tf_0 ESCAPE '!'",
            TargetSqlDialect.SqlServer,
            gatewayParameters: new[] { "gw_tf_0" });

        Assert.Contains("REPLACE(CAST(", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains("AS nvarchar(max)), '[', ", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(compiled.Parameters, p => p.SourceName == "gw_tf_0");
    }

    [Fact]
    public void SqlServer_RepeatedCompileCacheHit_DoesNotDoubleEscapePattern()
    {
        var engine = new FastSqlEngine();
        const string sql = "SELECT id FROM orders WHERE name LIKE 'a[b]%'";

        var first = Compile(sql, TargetSqlDialect.SqlServer, engine);
        var second = Compile(sql, TargetSqlDialect.SqlServer, engine);

        Assert.Contains(first.Parameters, p => Equals(p.Value, "a\\[b]%"));
        Assert.Contains(second.Parameters, p => Equals(p.Value, "a\\[b]%"));
    }

    [Fact]
    public void PolicyLike_WithUserLikePresent_StillEscapesDeclaredValuesAndEmitsEscape()
    {
        var time = new FakeTimeProvider();
        var builder = Context(Orders);
        builder.Parameters["org"] = new PolicyValue("sales_eu", SqlParameterType.String);
        var pred = new PolicyExpressionParser(new FastSqlEngine(), time, null).Parse("email LIKE :org || '%'", builder.Build());

        var compiled = CompilerTestHelpers.Generate(
            TargetSqlDialect.SqlServer,
            new SelectStatement(
                null,
                new QuerySpecification(
                    false,
                    new SelectItem[] { new WildcardSelectItem(null) },
                    new NamedTableSource(new SqlQualifiedName("orders"), null),
                    pred.Expression,
                    null,
                    null),
                null,
                null),
            pred.Parameters.ToDictionary(x => x.Key, x => x.Value));

        Assert.Contains("ESCAPE '\\'", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(compiled.Parameters, p => Equals(p.Value, "sales\\_eu"));
    }
}
