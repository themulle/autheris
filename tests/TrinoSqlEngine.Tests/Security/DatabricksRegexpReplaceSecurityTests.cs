namespace TrinoSqlEngine.Tests.Security;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Security;
using System.Threading;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Generators;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;

[Trait("Category", "Security")]
[Trait("Category", "SqlGate")]
public sealed class DatabricksRegexpReplaceSecurityTests
{
    private static readonly TableIdentity TargetTable = new("main", "t");
    private static readonly TableIdentity TenantTable = new("main", "tenant_t");

    private static InMemoryTableCatalog Catalog() => new(
        [
            new TableCatalogEntry(
                TargetTable,
                ImmutableArray.Create(
                    new CatalogColumn("id", "int"),
                    new CatalogColumn("a", "string"),
                    new CatalogColumn("b", "string"),
                    new CatalogColumn("col", "string")),
                TenantColumn: null,
                Version: 1),
            new TableCatalogEntry(
                TenantTable,
                ImmutableArray.Create(
                    new CatalogColumn("id", "int"),
                    new CatalogColumn("tenantid", "string"),
                    new CatalogColumn("col", "string")),
                TenantColumn: "tenantid",
                Version: 2)
        ],
        "main");

    private static CompileRequest CreateRequest(
        TargetSqlDialect dialect,
        SqlTokenSecurityOptions? tokenGuards = null,
        StatementPermissions statements = StatementPermissions.ReadOnly,
        DmlWritePermit? writePermit = null)
    {
        var filters = new DictPolicyProvider();
        filters.NoPolicy.Add(TargetTable);
        filters.NoPolicy.Add(TenantTable);
        return new CompileRequest
        {
            TargetDialect = dialect,
            TokenGuards = tokenGuards ?? SqlTokenSecurityOptions.ForDialect(dialect),
            Statements = statements,
            Policy = new GovernancePolicy
            {
                RowFilters = filters,
                Masks = new DictMaskProvider(),
                Catalog = Catalog(),
                Tenant = new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String),
                Dml = DmlGuardOptions.Strict,
                Write = writePermit
            }
        };
    }

    private static CompiledSql Compile(
        string sql,
        TargetSqlDialect dialect = TargetSqlDialect.Databricks,
        SqlTokenSecurityOptions? tokenGuards = null) =>
        new FastSqlEngine().Compile(sql.AsMemory(), CreateRequest(dialect, tokenGuards), CancellationToken.None);

    private static SqlTokenSecurityOptions DatabricksAllowingBackslashInStrings =>
        SqlTokenSecurityOptions.ForDialect(TargetSqlDialect.Databricks) with { RejectBackslashInStrings = false };

    [Fact]
    public void Databricks_ExactConformancePattern_Succeeds()
    {
        var compiled = Compile("SELECT regexp_replace(a, 'x', 'y') AS r FROM t");

        Assert.Contains("REGEXP_REPLACE(`a`, :p1, :p2)", compiled.Sql);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.QueryLiteral && Equals(p.Value, "x"));
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.QueryLiteral && Equals(p.Value, "y"));
    }

    [Theory]
    [InlineData("SELECT regexp_replace(a, '[0-9]+', '') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, '^[a-zA-Z0-9_-]+$', 'x') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, '', 'y') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, '(foo|bar)+', 'x') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, '[(a+)+]', 'x') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, '[^^]', 'x') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, '[]a]', 'x') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, '[a-z&&[^aeiou]]', 'x') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, 'a{1,256}', 'x') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, ('x'), 'y') AS r FROM t")]
    [InlineData("SELECT regexp_replace(a, '[0-9]+', '0', 1) AS r FROM t")]
    public void Databricks_SafeLiteralPatterns_Succeed(string sql)
    {
        var compiled = Compile(sql);
        Assert.Contains("REGEXP_REPLACE(", compiled.Sql);
    }

    [Theory]
    [InlineData(@"^\s+|\s+$")]
    [InlineData(@"^\d+(\.\d+)?$")]
    [InlineData(@"\\1")]
    [InlineData(@"\(a\+\)\+")]
    [InlineData(@"(\Q+\E)+")]
    [InlineData(@"\p{Alpha}+")]
    [InlineData(@"[a-z]+\s+[0-9]+")]
    public void Databricks_SafeBackslashLiteralPatterns_SucceedWhenLexerAllowsBackslash(string pattern)
    {
        string sql = $"SELECT regexp_replace(a, '{pattern}', '') AS r FROM t";
        var compiled = Compile(sql, TargetSqlDialect.Databricks, DatabricksAllowingBackslashInStrings);

        Assert.Contains("REGEXP_REPLACE(", compiled.Sql);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.QueryLiteral && Equals(p.Value, pattern));
    }

    [Fact]
    public void Databricks_MaxLengthPattern256_Succeeds_And257_FailsWithSqlSecurityException()
    {
        string exactLimit = new('a', DatabricksRegexPatternValidator.MaxPatternLength);
        string overLimit = new('a', DatabricksRegexPatternValidator.MaxPatternLength + 1);

        var ok = Compile($"SELECT regexp_replace(col, '{exactLimit}', '') FROM t");
        Assert.Contains("REGEXP_REPLACE(", ok.Sql);

        Assert.Throws<SqlSecurityException>(() => Compile($"SELECT regexp_replace(col, '{overLimit}', '') FROM t"));
    }

    [Theory]
    [InlineData("SELECT regexp_replace(col, '(a+)+$', '') FROM t")]
    [InlineData("SELECT REGEXP_REPLACE(col, '(a+)+$', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, ('(a+)+$'), '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a*)*', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a+)*', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a*)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a{1,})+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a+){1,}', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a+){2}', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a+){2,5}', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a?)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a?)*', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(?:a+)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(?i:a+)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(?<g>a+)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '((a+)?)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a+?)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a++)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a+|b)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a|b+)*', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(?:a+|b)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a|a)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a|ab)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '([a-z]|[a-c])+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(|a)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a|)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '()+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(^|a)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '((|a)a)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(?i)(a|A)+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(a|(?i)A)+', '') FROM t")]
    public void Databricks_NestedQuantifierAndAmbiguousPatterns_FailWithSqlSecurityException(string sql)
    {
        var ex = Assert.Throws<SqlSecurityException>(() => Compile(sql));
        Assert.IsAssignableFrom<SecurityException>(ex);
    }

    [Theory]
    [InlineData("SELECT regexp_replace(col, '(?=foo)a', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(?!bar)a', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(?<=foo)a', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, '(?<!bar)a', '') FROM t")]
    public void Databricks_LookaroundPatterns_FailWithSqlSecurityException(string sql)
    {
        Assert.Throws<SqlSecurityException>(() => Compile(sql));
    }

    [Theory]
    [InlineData(@"(a)\1")]
    [InlineData(@"\1")]
    [InlineData(@"\9")]
    [InlineData(@"(?<g>a)\k<g>")]
    [InlineData(@"[\1]")]
    [InlineData(@"(\d|0)+")]
    public void Databricks_BackreferenceAndBackslashReDosPatterns_FailWithSqlSecurityException(string pattern)
    {
        string sql = $"SELECT regexp_replace(col, '{pattern}', '') FROM t";
        Assert.Throws<SqlSecurityException>(() => Compile(sql, TargetSqlDialect.Databricks, DatabricksAllowingBackslashInStrings));
    }

    [Theory]
    [InlineData("SELECT regexp_replace(col, b, '') FROM t")]
    [InlineData("SELECT regexp_replace(col, 'a' || '+', '') FROM t")]
    [InlineData("SELECT regexp_replace(col, lower('A'), '') FROM t")]
    [InlineData("SELECT regexp_replace(col, CAST('a' AS VARCHAR), '') FROM t")]
    [InlineData("SELECT regexp_replace(col, 123, '') FROM t")]
    [InlineData("SELECT regexp_replace(col, NULL, '') FROM t")]
    [InlineData("SELECT regexp_replace(col) FROM t")]
    public void Databricks_DynamicOrNonLiteralPattern_FailsWithSqlSecurityException(string sql)
    {
        Assert.Throws<SqlSecurityException>(() => Compile(sql));
    }

    [Fact]
    public void Databricks_ParameterPatternNode_FailsWithSqlSecurityException()
    {
        var call = new FunctionCallExpression(
            new SqlQualifiedName("regexp_replace"),
            [
                new ColumnReference(new SqlQualifiedName("col")),
                new ParameterReference("@pat", IsSynthetic: true),
                new LiteralExpression(string.Empty, LiteralType.String)
            ]);

        var stmt = new SelectStatement(
            null,
            new QuerySpecification(
                false,
                [new ColumnSelectItem(call, null)],
                new NamedTableSource(new SqlQualifiedName("t"), null),
                null,
                null,
                null),
            null,
            null);

        var caps = DialectCapabilityTable.Default.Get(TargetSqlDialect.Databricks);
        var filters = new DictPolicyProvider();
        filters.NoPolicy.Add(TargetTable);
        var typed = new TypedPolicyContext(
            Catalog(),
            filters,
            new DictMaskProvider(),
            new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String),
            caps);

        Assert.Throws<SqlSecurityException>(() => TypedVisitor.Secure(stmt, typed));
        Assert.Throws<SqlSecurityException>(() => DialectCapabilityValidator.Validate(stmt, caps));
        Assert.Throws<SqlSecurityException>(() =>
            SqlDialectGeneratorFactory.GetGenerator(TargetSqlDialect.Databricks)
                .Generate(stmt, new ParameterSource(ImmutableDictionary<string, PolicyValue>.Empty, new Dictionary<string, object?> { ["pat"] = "x" }), CancellationToken.None));
    }

    [Theory]
    [InlineData("(?x)a + b")]
    [InlineData("(?#comment)a")]
    [InlineData("(a")]
    [InlineData("a)")]
    [InlineData("[a-z")]
    [InlineData("[^]")]
    [InlineData("a**")]
    [InlineData("+a")]
    [InlineData("a{5,2}")]
    [InlineData("a{1,257}")]
    [InlineData("a{}")]
    [InlineData(@"a\")]
    [InlineData(@"\p{unclosed")]
    [InlineData(@"\xZZ")]
    [InlineData(@"(?i)+")]
    [InlineData(@"^+")]
    public void Databricks_MalformedOrDisallowedSyntaxPatterns_FailWithSqlSecurityException(string pattern)
    {
        Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidatePattern(pattern));
    }

    [Fact]
    public void Databricks_UnsafeRegexpReplaceInWhereUpdateAndTenantTable_FailsWithSqlSecurityException()
    {
        Assert.Throws<SqlSecurityException>(() => Compile("SELECT id FROM t WHERE regexp_replace(col, '(a+)+$', '') = 'x'"));
        Assert.Throws<SqlSecurityException>(() => Compile("SELECT regexp_replace(col, '(a+)+$', '') FROM tenant_t"));

        var permit = new DmlWritePermit(
            DmlWriteOperation.Update,
            ImmutableHashSet.Create(StringComparer.OrdinalIgnoreCase, "col"),
            ImmutableHashSet<string>.Empty);
        var updateRequest = CreateRequest(
            TargetSqlDialect.Databricks,
            statements: StatementPermissions.Update,
            writePermit: permit);

        Assert.Throws<SqlSecurityException>(() =>
            new FastSqlEngine().Compile(
                "UPDATE t SET col = regexp_replace(col, '(a+)+$', '') WHERE id = 1".AsMemory(),
                updateRequest,
                CancellationToken.None));
    }

    [Fact]
    public void Databricks_DirectGeneratorAndCapabilityValidator_RejectUnsafePattern()
    {
        var (tree, _) = new FastSqlEngine().Parse("SELECT regexp_replace(col, '(a+)+$', '') FROM t".AsMemory(), SqlTokenSecurityOptions.None);
        var ast = new SqlAstBuilder(new AstBuilderOptions
        {
            AllowedFunctions = SqlFunctionAllowlists.Databricks
        }).BuildStatement(tree);

        var caps = DialectCapabilityTable.Default.Get(TargetSqlDialect.Databricks);
        Assert.Throws<SqlSecurityException>(() => DialectCapabilityValidator.Validate(ast, caps));
        Assert.Throws<SqlSecurityException>(() =>
            CompilerTestHelpers.Generate(TargetSqlDialect.Databricks, ast));
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void NonBacktrackingDialects_AreNotRestrictedByDatabricksRegexGuard(TargetSqlDialect dialect)
    {
        var safe = Compile("SELECT regexp_replace(a, 'x', 'y') AS r FROM t", dialect);
        var dynamic = Compile("SELECT regexp_replace(a, b, 'y') AS r FROM t", dialect);
        var complex = Compile("SELECT regexp_replace(col, '(a+)+$', '') AS r FROM t", dialect);

        Assert.Contains("REGEXP_REPLACE(", safe.Sql);
        Assert.Contains("REGEXP_REPLACE(", dynamic.Sql);
        Assert.Contains("REGEXP_REPLACE(", complex.Sql);
    }
}
