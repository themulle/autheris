namespace TrinoSqlEngine.Tests.Ast.DialectGenerators;

using System;
using System.Collections.Generic;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Generators;
using TrinoSqlEngine.Ast.Nodes;
using Xunit;

[Trait("Category", "SqlGate")]
public sealed class SqlServerDialectTests
{
    private readonly SqlServerDialectGenerator _generator = new();

    [Fact]
    public void SqlServer_IdentifierQuoting_BracketAndDoubleBracket()
    {
        var stmt = new SelectStatement(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[] { new ColumnSelectItem(new ColumnReference(new SqlQualifiedName("col]name")), null) },
                From: new NamedTableSource(new SqlQualifiedName("tbl]name"), null),
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: null);

        string sql = _generator.GenerateSql(stmt);
        Assert.Contains("[col]]name]", sql, StringComparison.Ordinal);
        Assert.Contains("[tbl]]name]", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServer_StringLiterals_EmitsUnicodeNPrefixAndEscaping()
    {
        var stmt = new SelectStatement(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[] { new ColumnSelectItem(new LiteralExpression("O'Connor", LiteralType.String), null) },
                From: null,
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: null);

        string sql = _generator.GenerateSql(stmt);
        Assert.Contains("N'O''Connor'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServer_Booleans_PredicateVsProjection()
    {
        var stmt = new SelectStatement(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[] { new ColumnSelectItem(new LiteralExpression(true, LiteralType.Boolean), null) },
                From: new NamedTableSource(new SqlQualifiedName("t"), null),
                Where: new LiteralExpression(true, LiteralType.Boolean),
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: null);

        string sql = _generator.GenerateSql(stmt);
        // Projection: 1
        Assert.StartsWith("SELECT 1 FROM", sql, StringComparison.OrdinalIgnoreCase);
        // WHERE: (1 = 1)
        Assert.Contains("WHERE (1 = 1)", sql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SqlServer_Pagination_SyntheticOrderBy()
    {
        var stmt = new SelectStatement(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[] { new ColumnSelectItem(new ColumnReference(new SqlQualifiedName("id")), null) },
                From: new NamedTableSource(new SqlQualifiedName("orders"), null),
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: new PaginationClause(null, new LiteralExpression(25L, LiteralType.Integer)));

        string sql = _generator.GenerateSql(stmt);
        Assert.Contains("ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH NEXT 25 ROWS ONLY", sql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SqlServer_ParameterBudget_Exceeding2100_ThrowsLimitException()
    {
        // Generate a statement with 2101 parameters
        var paramsList = new List<Expression>();
        for (int i = 0; i < 2105; i++)
        {
            paramsList.Add(new ParameterReference("?"));
        }

        var stmt = new SelectStatement(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[] { new ColumnSelectItem(new InListExpression(new ColumnReference(new SqlQualifiedName("id")), paramsList, false), null) },
                From: new NamedTableSource(new SqlQualifiedName("orders"), null),
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: null);

        var ex = Assert.Throws<SqlLimitExceededException>(() => _generator.GenerateSql(stmt));
        Assert.Equal(SqlLimitKind.BindParameters, ex.Kind);
        Assert.Equal(2100, ex.Maximum);
    }

    [Fact]
    public void SqlServer_WithRecursive_OmitsRecursiveKeyword()
    {
        var cteQuery = new SelectStatement(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[] { new ColumnSelectItem(new LiteralExpression(1L, LiteralType.Integer), new SqlIdentifier("n")) },
                From: null,
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: null);

        var with = new WithClause(
            IsRecursive: true,
            Ctes: new[] { new CommonTableExpression(new SqlIdentifier("cte"), null, cteQuery) });

        var stmt = new SelectStatement(
            With: with,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[] { new WildcardSelectItem(null) },
                From: new NamedTableSource(new SqlQualifiedName("cte"), null),
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: null);

        string sql = _generator.GenerateSql(stmt);
        Assert.StartsWith("WITH [cte] AS (", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("RECURSIVE", sql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SqlServer_OrderBy_NullsOrderingEmulation()
    {
        var stmt = new SelectStatement(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[] { new ColumnSelectItem(new ColumnReference(new SqlQualifiedName("id")), null) },
                From: new NamedTableSource(new SqlQualifiedName("orders"), null),
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: new OrderByClause(new[]
            {
                new OrderByElement(new ColumnReference(new SqlQualifiedName("id")), SortDirection.Ascending, NullOrdering.Last)
            }),
            Pagination: null);

        string sql = _generator.GenerateSql(stmt);
        Assert.DoesNotContain("NULLS LAST", sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("CASE WHEN [id] IS NULL THEN 1 ELSE 0 END, [id] ASC", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServer_BooleanExpressionInProjection_WrapsInCaseWhen()
    {
        var stmt = new SelectStatement(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[]
                {
                    new ColumnSelectItem(
                        new BinaryExpression(
                            new ColumnReference(new SqlQualifiedName("a")),
                            BinaryOperator.Equal,
                            new ColumnReference(new SqlQualifiedName("b"))),
                        new SqlIdentifier("is_equal"))
                },
                From: new NamedTableSource(new SqlQualifiedName("tbl"), null),
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: null);

        string sql = _generator.GenerateSql(stmt);
        Assert.Contains("CASE WHEN [a] = [b] THEN 1 WHEN NOT ([a] = [b]) THEN 0 END AS [is_equal]", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("ELSE 0", sql, StringComparison.Ordinal);   // NULL operands fall through to NULL
    }

    [Fact]
    public void SqlServer_ThreePartName_StripsCatalogPrefix()
    {
        var stmt = new SelectStatement(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: new[]
                {
                    new ColumnSelectItem(new ColumnReference(new SqlQualifiedName(new[]
                    {
                        new SqlIdentifier("finance", IsQuoted: false),
                        new SqlIdentifier("dbo", IsQuoted: false),
                        new SqlIdentifier("invoices", IsQuoted: false),
                        new SqlIdentifier("id", IsQuoted: false)
                    })), null)
                },
                From: new NamedTableSource(new SqlQualifiedName(new[]
                {
                    new SqlIdentifier("finance", IsQuoted: false),
                    new SqlIdentifier("dbo", IsQuoted: false),
                    new SqlIdentifier("invoices", IsQuoted: false)
                }), null),
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: null);

        string sql = _generator.GenerateSql(stmt);
        Assert.Contains("FROM [dbo].[invoices]", sql, StringComparison.Ordinal);
        Assert.Contains("SELECT [dbo].[invoices].[id]", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("finance", sql, StringComparison.OrdinalIgnoreCase);
    }
}
