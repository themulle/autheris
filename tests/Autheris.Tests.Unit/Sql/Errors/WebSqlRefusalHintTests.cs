namespace Autheris.Tests.Unit.Sql.Errors;

using System;
using System.Threading;
using Antlr4.Runtime.Misc;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Issues #1829, #1830, #1832: the fixed hints of a parameter in LIMIT/OFFSET/FETCH, a keyword used as an unquoted name, a denied or missing
/// object and a parenthesized query; the query guide states each hint verbatim, so the skill and the compiler cannot drift apart.
/// </summary>
public sealed class WebSqlRefusalHintTests
{
    private static readonly TableIdentity T = new("main", "t");

    private static SqlErrorMapping? Refusal(string sql, TargetSqlDialect dialect = TargetSqlDialect.PostgreSql, bool allowRecursion = false)
    {
        var catalog = new InMemoryTableCatalog(
            [new TableCatalogEntry(T, [new CatalogColumn("x", "INTEGER"), new CatalogColumn("where", "INTEGER"), new CatalogColumn("Label", "VARCHAR")], null, 1)],
            "main");
        var none = new NoPolicies();
        try
        {
            new FastSqlEngine { ParseTimeout = TimeSpan.Zero, ParseConcurrencyLimiter = new SemaphoreSlim(1, 1) }.Compile(
                sql.AsMemory(),
                new CompileRequest
                {
                    TargetDialect = dialect,
                    TokenGuards = SqlTokenSecurityOptions.Strict,
                    AllowRecursiveCte = allowRecursion,
                    AllowedFunctions = SqlFunctionAllowlists.EffectiveWebSql(dialect, null),
                    Policy = new GovernancePolicy
                    {
                        RowFilters = none, Masks = none, Catalog = catalog, Tenant = new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String),
                    },
                },
                CancellationToken.None);
            return null;
        }
        catch (Exception ex)
        {
            SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue(ex.ToString());
            return mapping;
        }
    }

    private static string Guide(WebSqlOptions? options = null) =>
        McpQueryGuideBuilder.Build(switches: null, new GraphQLOptions(), webSqlOptions: options ?? new WebSqlOptions { Enabled = true });

    [Theory]
    [InlineData("SELECT x FROM t ORDER BY x LIMIT __param_n")]
    [InlineData("SELECT x FROM t ORDER BY x LIMIT @n")]
    [InlineData("SELECT x FROM t ORDER BY x OFFSET __param_o")]
    [InlineData("SELECT x FROM t ORDER BY x OFFSET 0 ROWS FETCH NEXT __param_n ROWS ONLY")]
    [InlineData("select x from t order by x fetch first __param_n rows only")]
    public void ParameterInRowCount_IsASyntaxErrorWithTheRowCountHint(string sql)
    {
        var mapping = Refusal(sql).ShouldNotBeNull();

        mapping.Code.ShouldBe(GovernedSqlErrorCodes.SyntaxError);
        mapping.Hint.ShouldBe(SqlCompilerErrorMapper.ParameterInRowCountHint);
        mapping.Line.ShouldNotBeNull();
    }

    [Theory]
    [InlineData("SELEC x FROM t")]
    [InlineData("SELECT x FROM t ORDER BY x LIMIT 5 OFFSET 2")]
    [InlineData("SELECT x FROM t WHERE x = __param_n LIMIT")]
    [InlineData("SELECT x FROM t WHERE x = = 1")]
    public void OtherSyntaxErrors_CarryNoHint(string sql)
    {
        var mapping = Refusal(sql).ShouldNotBeNull();

        mapping.Code.ShouldBe(GovernedSqlErrorCodes.SyntaxError);
        mapping.Hint.ShouldBeNull();
    }

    [Theory]
    [InlineData("SELECT where FROM t")]
    [InlineData("SELECT x, order FROM t")]
    [InlineData("SELECT t.from FROM t")]
    [InlineData("SELECT x FROM t WHERE where = 1")]
    public void KeywordAsUnquotedName_IsASyntaxErrorWithTheQuotedNamesHint(string sql)
    {
        var mapping = Refusal(sql).ShouldNotBeNull();

        mapping.Code.ShouldBe(GovernedSqlErrorCodes.SyntaxError);
        mapping.Hint.ShouldBe(SqlCompilerErrorMapper.QuotedNamesHint);
    }

    [Fact]
    public void QuotedKeywordAndUpperCaseNames_Compile()
    {
        Refusal("SELECT \"where\", \"Label\" FROM main.\"t\" WHERE \"where\" = 1").ShouldBeNull();
    }

    [Fact]
    public void NegativeCacheHit_KeepsTheHint()
    {
        const string Sql = "SELECT x FROM t ORDER BY x LIMIT __param_cached";
        var first = Should.Throw<SqlSyntaxErrorException>(() => FastSqlEngine.Default.Parse(Sql.AsMemory(), ClientSqlTokenPolicy.Analysis));
        var second = Should.Throw<SqlSyntaxErrorException>(() => FastSqlEngine.Default.Parse(Sql.AsMemory(), ClientSqlTokenPolicy.Analysis));

        first.Hint.ShouldBe(SqlSyntaxHint.ParameterInRowCount);
        second.Hint.ShouldBe(SqlSyntaxHint.ParameterInRowCount);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void PolicyDenied_CarriesOneFixedHint_ForDeniedAndMissingObjects()
    {
        Exception[] causes =
        [
            SqlDataSourceResolver.TableDenied(new TableAccessTarget("ds", "dbo", "Exists", null, "ds.dbo.Exists")),
            SqlDataSourceResolver.TableDenied(new TableAccessTarget("ds", "dbo", "missing_table", null, "ds.dbo.missing_table")),
            new PolicyConflictException("Exists"),
            new PolicyParseException("secret predicate on Exists"),
            new GovernedSqlException(GovernedSqlErrorCodes.PolicyDenied, TargetSqlDialect.PostgreSql),
            new SqlUnknownColumnException("bad name", 1, 8, TargetSqlDialect.PostgreSql),
        ];

        SqlCompilerErrorMapper.TryMap(causes[0], out var expected).ShouldBeTrue();
        expected.Code.ShouldBe(GovernedSqlErrorCodes.PolicyDenied);
        expected.Hint.ShouldBe(SqlCompilerErrorMapper.QuotedNamesHint);
        expected.Line.ShouldBeNull();
        expected.Column.ShouldBeNull();
        expected.Subject.ShouldBeNull();
        foreach (var cause in causes)
        {
            SqlCompilerErrorMapper.TryMap(cause, out var mapping).ShouldBeTrue();
            mapping.ShouldBe(expected);
        }

        foreach (var name in new[] { "Exists", "missing_table", "secret", "bad name", "ds.dbo" })
        {
            expected.Hint!.ShouldNotContain(name);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SyntaxHints_AreFixedTexts_ThatNeverEchoTheStatement()
    {
        var keyword = Refusal("SELECT x, order FROM t WHERE x = 'secret_value_1830'").ShouldNotBeNull();
        var parameter = Refusal("SELECT x FROM t WHERE x = 'secret_value_1829' ORDER BY x LIMIT __param_secret_name").ShouldNotBeNull();

        keyword.Hint.ShouldBe(SqlCompilerErrorMapper.QuotedNamesHint);
        parameter.Hint.ShouldBe(SqlCompilerErrorMapper.ParameterInRowCountHint);
        foreach (var hint in new[] { keyword.Hint!, parameter.Hint! })
        {
            hint.ShouldNotContain("secret");
            hint.ShouldNotContain("__param_");
        }
    }

    [Theory]
    [InlineData("SELECT x FROM t UNION ALL (SELECT x FROM t ORDER BY x LIMIT 1)", false)]
    [InlineData("WITH RECURSIVE r (k) AS ((SELECT x FROM t ORDER BY x LIMIT 1) UNION ALL SELECT d.k + 1 FROM r AS d WHERE d.k < 3) SELECT k FROM r", true)]
    public void ParenthesizedQuery_NamesTheDerivedTableForm(string sql, bool allowRecursion)
    {
        var mapping = Refusal(sql, allowRecursion: allowRecursion).ShouldNotBeNull();

        mapping.Code.ShouldBe(GovernedSqlErrorCodes.ConstructNotSupported);
        mapping.Subject.ShouldBe(new SqlErrorSubject(SqlErrorSubject.Construct, SqlConstructCatalog.ParenthesizedQuery));
        mapping.Hint.ShouldBe(SqlCompilerErrorMapper.ParenthesizedQueryHint);
        mapping.Hint!.ShouldContain("SELECT x.* FROM (SELECT ... ORDER BY ... LIMIT 1) AS x");
    }

    [Fact]
    public void DerivedTableAnchor_FromTheGuide_Compiles()
    {
        Refusal(
            "WITH RECURSIVE r (k) AS (SELECT x.x FROM (SELECT t.x FROM t ORDER BY t.x LIMIT 1) AS x UNION ALL " +
            "SELECT n.x FROM (SELECT t.x, ROW_NUMBER() OVER (ORDER BY t.x) AS rn FROM t JOIN r AS p ON t.x > p.k) AS n WHERE n.rn = 1) SELECT k FROM r",
            TargetSqlDialect.SqlServer,
            allowRecursion: true).ShouldBeNull();
        Refusal("WITH RECURSIVE r (k) AS (SELECT x FROM t UNION ALL SELECT k + 1 FROM r WHERE k < 3) SELECT k FROM r OPTION (MAXRECURSION 5)", allowRecursion: true)
            .ShouldNotBeNull().Code.ShouldBe(GovernedSqlErrorCodes.SyntaxError);
    }

    [Fact]
    public void Guide_StatesEveryHintVerbatim()
    {
        var guide = Guide();

        guide.ShouldContain(SqlCompilerErrorMapper.ParameterInRowCountHint);
        guide.ShouldContain(SqlCompilerErrorMapper.QuotedNamesHint);
        guide.ShouldContain(McpQueryGuideBuilder.LimitLiteralSentence);
        guide.ShouldNotContain("LIMIT @");
        guide.ShouldContain("names are case-sensitive");
        guide.ShouldContain("`src.public.\"Orders\"`");
    }

    [Fact]
    public void Guide_RecursionSection_FollowsTheSwitch()
    {
        var off = Guide();
        var on = Guide(new WebSqlOptions { Enabled = true, AllowRecursiveCte = true, MaxRecursionDepth = 321 });

        off.ShouldContain("### Recursion (`WITH RECURSIVE`)");
        off.ShouldContain("`WITH RECURSIVE` is disabled on this instance");
        off.ShouldNotContain("SELECT x.* FROM (SELECT ... ORDER BY ... LIMIT 1) AS x");

        on.ShouldContain("`WITH RECURSIVE` is enabled on this instance");
        on.ShouldContain("On SQL Server sources the gateway sets the recursion depth (321 levels)");
        on.ShouldContain("On PostgreSQL and Databricks sources the gateway sets no depth");
        on.ShouldContain("`OPTION (MAXRECURSION n)` in the statement is a syntax error");
        on.ShouldContain("SELECT x.* FROM (SELECT ... ORDER BY ... LIMIT 1) AS x");
        on.ShouldContain("JOIN r AS p ON t.k > p.k");
    }

    private sealed class NoPolicies : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => false;
        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.DenyAll;
        public bool HasMask(TableIdentity table, string column) => false;
        public MaskSpec GetMask(TableIdentity table, string column) => default!;
    }
}
