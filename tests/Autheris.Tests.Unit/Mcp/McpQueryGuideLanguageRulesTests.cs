namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Threading;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Errors;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// The "Language Rules" of the SQL guide (#1799) are stated in the guide and hold in the compiler: each rule below is checked against the
/// governed compiler, so a change of the grammar fails here before the guide drifts.
/// </summary>
public sealed class McpQueryGuideLanguageRulesTests
{
    private static readonly TableIdentity T = new("main", "t");

    private static string Guide() => McpQueryGuideBuilder.Build(switches: null, new GraphQLOptions(), webSqlOptions: new WebSqlOptions { Enabled = true });

    private static string? Refusal(string sql, TargetSqlDialect dialect)
    {
        var catalog = new InMemoryTableCatalog(
            [
                new TableCatalogEntry(
                    T,
                    [new CatalogColumn("x", "INTEGER"), new CatalogColumn("created_at", "TIMESTAMP"), new CatalogColumn("Menge kg", "DOUBLE"), new CatalogColumn("label", "VARCHAR")],
                    null,
                    1)
            ],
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
                    TranslateTrinoDateFunctions = true,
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
            return SqlCompilerErrorMapper.TryMap(ex, out var mapping) ? mapping.Code : ex.GetType().Name;
        }
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Databricks)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void TimeLiterals_AndRelativeInstants_AsStated(TargetSqlDialect dialect)
    {
        Refusal("SELECT x FROM t WHERE created_at >= TIMESTAMP '2026-10-01 00:00:00'", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE created_at >= TIMESTAMP '2026-10-01T00:00:00'", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE created_at >= DATE '2026-10-01'", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE created_at >= CURRENT_TIMESTAMP - INTERVAL '30' DAY", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE created_at >= current_date - INTERVAL '1' MONTH", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE created_at >= TIMESTAMP '2026-10-01 00:00:00 UTC'", dialect).ShouldBe(GovernedSqlErrorCodes.ConstructNotSupported);
        Refusal("SELECT x FROM t WHERE created_at >= CURRENT_TIMESTAMP + INTERVAL '-30' DAY", dialect).ShouldBe(GovernedSqlErrorCodes.ConstructNotSupported);
        Refusal("SELECT mod(x, 5) AS m, x % 5 AS r FROM t", dialect).ShouldBeNull();
    }

    [Fact]
    public void DateParts_FormatAndQuotedNames_AsStated()
    {
        foreach (var dialect in new[] { TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql, TargetSqlDialect.Databricks })
        {
            Refusal("SELECT extract(day_of_week FROM created_at) AS d, extract(week FROM created_at) AS w, extract(day_of_year FROM created_at) AS y FROM t", dialect).ShouldBeNull();
            Refusal("SELECT format(created_at, 'yyyy-MM') AS f FROM t", dialect).ShouldBe(GovernedSqlErrorCodes.FunctionNotPermitted);
            Refusal("SELECT \"Menge kg\" FROM t", dialect).ShouldBeNull();
            Refusal("SELECT \"a.b\" FROM t", dialect).ShouldBe(GovernedSqlErrorCodes.SyntaxError);
        }

        Refusal("SELECT extract(day_of_week FROM created_at) AS d FROM t", TargetSqlDialect.Oracle).ShouldBe(GovernedSqlErrorCodes.ConstructNotSupported);
        Refusal("SELECT extract(year_of_week FROM created_at) AS d FROM t", TargetSqlDialect.SqlServer).ShouldBe(GovernedSqlErrorCodes.ConstructNotSupported);
        Refusal("SELECT extract(year_of_week FROM created_at) AS d FROM t", TargetSqlDialect.Oracle).ShouldBe(GovernedSqlErrorCodes.ConstructNotSupported);
        Refusal("SELECT datename(month, created_at) AS n FROM t", TargetSqlDialect.SqlServer).ShouldBeNull();
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void LikePatterns_AsStated(TargetSqlDialect dialect)
    {
        Refusal("SELECT x FROM t WHERE label LIKE '%12%'", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE label LIKE __param_p", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE label LIKE '%' || __param_p || '%'", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE label LIKE concat('%', __param_p, '%')", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE position(__param_p IN label) > 0", dialect).ShouldBeNull();
        Refusal("SELECT x FROM t WHERE label LIKE concat('%', label)", dialect)
            .ShouldBe(dialect == TargetSqlDialect.SqlServer ? GovernedSqlErrorCodes.ConstructNotSupported : null);
    }

    [Fact]
    public void Guide_StatesTheRules_WithTheirCodes()
    {
        var guide = Guide();

        guide.ShouldContain("### Language Rules");
        guide.ShouldContain("A statement without a table (`SELECT <expression>` without `FROM`) is refused");
        guide.ShouldContain("`TIMESTAMP '2026-10-01 00:00:00 UTC'`) is refused (422 `SQL_CONSTRUCT_NOT_SUPPORTED`)");
        guide.ShouldContain("`INTERVAL '-30' DAY` is refused");
        guide.ShouldContain("**No `FORMAT`:**");
        guide.ShouldContain("Write `a / NULLIF(b, 0)` as divisor there, and `TRY_CAST(x AS ...)` instead of `CAST` on SQL Server sources.");
        guide.ShouldContain("On Oracle and PostgreSQL sources `TRY_CAST` is refused (422 `SQL_CONSTRUCT_NOT_SUPPORTED`, construct `TRY_CAST`); write `CAST(x AS ...)` there.");
        guide.ShouldContain("On Databricks sources an expression that could raise an error on a hidden row");
        guide.ShouldContain("`ROW_POLICY_EXPRESSION_NOT_ALLOWED`");
        guide.ShouldContain("**Beyond ");
        guide.ShouldContain("end with the full key");
        guide.ShouldContain("`convert_timezone('UTC', 'Europe/Berlin', ts)`");
        guide.ShouldContain("`INDEXES_UNKNOWN`");
        guide.ShouldContain("`SHOW FUNCTIONS FROM <source>`");
        guide.ShouldContain("**LIKE on SQL Server:**");
        guide.ShouldContain("`[a-z]` is literal text, not a character class");
        guide.ShouldContain("`like_pattern_expression`");
    }

    private sealed class NoPolicies : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => false;
        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.DenyAll;
        public bool HasMask(TableIdentity table, string column) => false;
        public MaskSpec GetMask(TableIdentity table, string column) => default!;
    }
}
