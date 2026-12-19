namespace TrinoSqlEngine.Tests.Ast;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Generators;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;

public sealed class JsonAggregateAstTests
{
    private static string Emit(TargetSqlDialect dialect, Expression expression)
    {
        var generator = (SqlDialectGeneratorBase)SqlDialectGeneratorFactory.GetGenerator(dialect);
        var builder = new ValueStringBuilder(stackalloc char[256]);
        var context = new SqlEmitterContext(dialect);
        try
        {
            generator.GenerateExpression(expression, ref builder, context);
            return builder.ToString();
        }
        finally
        {
            builder.Dispose();
        }
    }

    private static ColumnReference Col(string name) => new(new SqlQualifiedName([new SqlIdentifier(name)]));

    private static SelectStatement SelectWithProjection(Expression expr, string table = "Orders") =>
        new(
            With: null,
            Body: new QuerySpecification(
                Distinct: false,
                Projections: [new ColumnSelectItem(expr, new SqlIdentifier("payload"))],
                From: new NamedTableSource(new SqlQualifiedName([new SqlIdentifier("dbo"), new SqlIdentifier(table)]), Alias: null),
                Where: null,
                GroupBy: null,
                Having: null),
            OrderBy: null,
            Pagination: null);

    // ---- JsonObjectExpression ----

    [Fact]
    public void JsonObject_PostgreSql_Empty_EmitsEmptyJsonb()
    {
        var sql = Emit(TargetSqlDialect.PostgreSql, new JsonObjectExpression([]));
        Assert.Equal("'{}'::jsonb", sql);
    }

    [Fact]
    public void JsonObject_PostgreSql_TwoFields_EmitsJsonbBuildObject()
    {
        var expr = new JsonObjectExpression([
            new JsonObjectField("id", Col("id")),
            new JsonObjectField("total", Col("amount"))
        ]);

        var sql = Emit(TargetSqlDialect.PostgreSql, expr);
        Assert.Equal("jsonb_build_object('id', \"id\", 'total', \"amount\")", sql);
    }

    [Fact]
    public void JsonObject_PostgreSql_51Fields_ChunksAt50WithConcat()
    {
        var fields = Enumerable.Range(0, 51)
            .Select(i => new JsonObjectField($"k{i}", Col($"c{i}")))
            .ToList();

        var sql = Emit(TargetSqlDialect.PostgreSql, new JsonObjectExpression(fields));

        Assert.Contains(") || jsonb_build_object('k50', \"c50\")", sql);
        Assert.Equal(2, sql.Split("jsonb_build_object(", StringSplitOptions.None).Length - 1);
    }

    [Fact]
    public void JsonObject_PostgreSql_EscapesSingleQuotesInKeys()
    {
        var expr = new JsonObjectExpression([new JsonObjectField("user's_name", Col("name"))]);
        var sql = Emit(TargetSqlDialect.PostgreSql, expr);
        Assert.Equal("jsonb_build_object('user''s_name', \"name\")", sql);
    }

    [Fact]
    public void JsonObject_Databricks_EmptyAndFieldsAndEscaping()
    {
        Assert.Equal("named_struct()", Emit(TargetSqlDialect.Databricks, new JsonObjectExpression([])));

        var expr = new JsonObjectExpression([
            new JsonObjectField("user's_id", Col("id")),
            new JsonObjectField("total", Col("amount"))
        ]);
        Assert.Equal("named_struct('user''s_id', `id`, 'total', `amount`)", Emit(TargetSqlDialect.Databricks, expr));
    }

    [Fact]
    public void JsonObject_SqlServer_EmptyAndFieldsAndEscaping()
    {
        Assert.Equal("JSON_OBJECT()", Emit(TargetSqlDialect.SqlServer, new JsonObjectExpression([])));

        var expr = new JsonObjectExpression([
            new JsonObjectField("user's_id", Col("id")),
            new JsonObjectField("total", Col("amount"))
        ]);
        Assert.Equal("JSON_OBJECT('user''s_id': [id], 'total': [amount])", Emit(TargetSqlDialect.SqlServer, expr));
    }

    [Theory]
    [InlineData(TargetSqlDialect.Ansi)]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void JsonObject_UnsupportedDialect_ThrowsNotSupportedException(TargetSqlDialect dialect)
    {
        var expr = new JsonObjectExpression([new JsonObjectField("id", Col("id"))]);
        Assert.Throws<NotSupportedException>(() => Emit(dialect, expr));
    }

    // ---- JsonArrayAggExpression ----

    [Fact]
    public void JsonArrayAgg_PostgreSql_CoalesceAndOrderBy()
    {
        var elem = new JsonObjectExpression([new JsonObjectField("id", Col("id"))]);
        var orderBy = new[] { new OrderByElement(Col("created_at"), SortDirection.Descending, NullOrdering.Last) };

        Assert.Equal(
            "COALESCE(jsonb_agg(jsonb_build_object('id', \"id\")), '[]'::jsonb)",
            Emit(TargetSqlDialect.PostgreSql, new JsonArrayAggExpression(elem, OrderBy: [])));

        Assert.Equal(
            "jsonb_agg(jsonb_build_object('id', \"id\"))",
            Emit(TargetSqlDialect.PostgreSql, new JsonArrayAggExpression(elem, OrderBy: [], CoalesceEmptyArray: false)));

        Assert.Equal(
            "COALESCE(jsonb_agg(jsonb_build_object('id', \"id\") ORDER BY \"created_at\" DESC NULLS LAST), '[]'::jsonb)",
            Emit(TargetSqlDialect.PostgreSql, new JsonArrayAggExpression(elem, OrderBy: orderBy, CoalesceEmptyArray: true)));
    }

    [Fact]
    public void JsonArrayAgg_Databricks_CoalesceAndOrderByFailClosed()
    {
        var elem = new JsonObjectExpression([new JsonObjectField("id", Col("id"))]);
        var orderBy = new[] { new OrderByElement(Col("id")) };

        Assert.Equal(
            "COALESCE(to_json(collect_list(named_struct('id', `id`))), '[]')",
            Emit(TargetSqlDialect.Databricks, new JsonArrayAggExpression(elem, OrderBy: [])));

        Assert.Equal(
            "to_json(collect_list(named_struct('id', `id`)))",
            Emit(TargetSqlDialect.Databricks, new JsonArrayAggExpression(elem, OrderBy: [], CoalesceEmptyArray: false)));

        Assert.Throws<NotSupportedException>(() =>
            Emit(TargetSqlDialect.Databricks, new JsonArrayAggExpression(elem, OrderBy: orderBy)));
    }

    [Fact]
    public void JsonArrayAgg_SqlServer_CoalesceAndOrderBy()
    {
        var elem = new JsonObjectExpression([new JsonObjectField("id", Col("id"))]);
        var orderBy = new[] { new OrderByElement(Col("id"), SortDirection.Descending) };

        Assert.Equal(
            "COALESCE(JSON_ARRAYAGG(JSON_OBJECT('id': [id])), '[]')",
            Emit(TargetSqlDialect.SqlServer, new JsonArrayAggExpression(elem, OrderBy: [])));

        Assert.Equal(
            "JSON_ARRAYAGG(JSON_OBJECT('id': [id]))",
            Emit(TargetSqlDialect.SqlServer, new JsonArrayAggExpression(elem, OrderBy: [], CoalesceEmptyArray: false)));

        Assert.Equal(
            "COALESCE(JSON_ARRAYAGG(JSON_OBJECT('id': [id]) ORDER BY [id] DESC), '[]')",
            Emit(TargetSqlDialect.SqlServer, new JsonArrayAggExpression(elem, OrderBy: orderBy, CoalesceEmptyArray: true)));
    }

    [Theory]
    [InlineData(TargetSqlDialect.Ansi)]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void JsonArrayAgg_UnsupportedDialect_ThrowsNotSupportedException(TargetSqlDialect dialect)
    {
        var expr = new JsonArrayAggExpression(Col("id"), OrderBy: []);
        Assert.Throws<NotSupportedException>(() => Emit(dialect, expr));
    }

    // ---- Visitor & AstSecurityVisitor traversal ----

    [Fact]
    public void Rewriter_VisitsAndRewritesColumnsInsideJsonObjectAndJsonArrayAgg()
    {
        var rewriter = new MaskingColumnRewriter("email");
        var jsonExpr = new JsonObjectExpression([
            new JsonObjectField("id", Col("id")),
            new JsonObjectField("email", Col("email"))
        ]);

        var rewrittenObj = (JsonObjectExpression)rewriter.Visit(jsonExpr);
        Assert.IsType<ColumnReference>(rewrittenObj.Fields[0].Value);
        Assert.IsType<MaskExpression>(rewrittenObj.Fields[1].Value);

        var jsonAgg = new JsonArrayAggExpression(
            Element: Col("email"),
            OrderBy: [new OrderByElement(Col("email"), SortDirection.Ascending)]);

        var rewrittenAgg = (JsonArrayAggExpression)rewriter.Visit(jsonAgg);
        Assert.IsType<MaskExpression>(rewrittenAgg.Element);
        Assert.IsType<MaskExpression>(rewrittenAgg.OrderBy![0].Expression);
    }

    [Fact]
    public void SecurityVisitor_WrapsMaskedTableAndPreservesMaskExpressionForJsonObjectSelect()
    {
        var policyProvider = new DictPolicyProvider();
        policyProvider.NoPolicy.Add(PolicyFixtures.Orders);

        var maskProvider = new DictMaskProvider();
        maskProvider.Masks[(PolicyFixtures.Orders, "email")] =
            new MaskSpec(MaskKind.EmailDomain, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);

        var typed = new TypedPolicyContext(
            PolicyFixtures.Catalog(),
            policyProvider,
            maskProvider,
            DialectCapabilityTable.Default.Get(TargetSqlDialect.PostgreSql));

        var options = new AstSecurityVisitorOptions
        {
            MaskedColumns = new DictMaskLookup("Orders", "email"),
            TablesWithMaskedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "dbo.Orders" },
            TableColumns = _ => ["Id", "TenantId", "Region", "Status", "Amount", "Email"],
            TargetDialect = TargetSqlDialect.PostgreSql
        };

        var visitor = new AstSecurityVisitor(options, typed);
        var stmt = SelectWithProjection(new JsonObjectExpression([
            new JsonObjectField("id", Col("Id")),
            new JsonObjectField("email", Col("Email"))
        ]));

        var secured = (SelectStatement)visitor.Visit(stmt);
        var query = Assert.IsType<QuerySpecification>(secured.Body);
        var wrappedSource = Assert.IsType<SubqueryTableSource>(query.From);
        var innerQuery = Assert.IsType<QuerySpecification>(wrappedSource.Subquery.Body);

        Assert.Contains(innerQuery.Projections.OfType<ColumnSelectItem>(), p => p.Expression is MaskExpression { Kind: MaskKind.EmailDomain });
    }

    [Fact]
    public void SecurityVisitor_RejectsMaskedColumnInJsonArrayAggOrderBy()
    {
        var policyProvider = new DictPolicyProvider();
        policyProvider.NoPolicy.Add(PolicyFixtures.Orders);

        var maskProvider = new DictMaskProvider();
        maskProvider.Masks[(PolicyFixtures.Orders, "email")] =
            new MaskSpec(MaskKind.EmailDomain, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);

        var typed = new TypedPolicyContext(
            PolicyFixtures.Catalog(),
            policyProvider,
            maskProvider,
            DialectCapabilityTable.Default.Get(TargetSqlDialect.PostgreSql));

        var options = new AstSecurityVisitorOptions
        {
            MaskedColumns = new DictMaskLookup("Orders", "email"),
            TablesWithMaskedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "dbo.Orders" },
            TableColumns = _ => ["Id", "TenantId", "Region", "Status", "Amount", "Email"],
            TargetDialect = TargetSqlDialect.PostgreSql,
            RejectMaskedColumnsInPredicates = true
        };

        var visitor = new AstSecurityVisitor(options, typed);
        var stmt = SelectWithProjection(new JsonArrayAggExpression(
            Element: new JsonObjectExpression([new JsonObjectField("id", Col("Id"))]),
            OrderBy: [new OrderByElement(Col("Email"), SortDirection.Ascending)]));

        Assert.Throws<MaskedColumnPredicateException>(() => visitor.Visit(stmt));
    }

    [Fact]
    public void SecurityVisitor_RejectsDeniedColumnInsideJsonObjectAndJsonArrayAgg()
    {
        var policyProvider = new DictPolicyProvider();
        policyProvider.NoPolicy.Add(PolicyFixtures.Orders);

        var typed = new TypedPolicyContext(
            PolicyFixtures.Catalog(),
            policyProvider,
            new DictMaskProvider(),
            DialectCapabilityTable.Default.Get(TargetSqlDialect.PostgreSql));

        var options = new AstSecurityVisitorOptions
        {
            MaskedColumns = new DictMaskLookup("Orders", "email"),
            TablesWithMaskedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "dbo.Orders" },
            TableColumns = _ => ["Id", "TenantId", "Region", "Status", "Amount", "Email"],
            TargetDialect = TargetSqlDialect.PostgreSql,
            RejectMaskedColumnsInAggregates = true
        };

        var visitor = new AstSecurityVisitor(options, typed);
        var stmtWithMaskedInAggOrderBy = SelectWithProjection(new JsonArrayAggExpression(
            Element: Col("Id"),
            OrderBy: [new OrderByElement(Col("Email"))]));
        Assert.Throws<MaskedColumnPredicateException>(() => visitor.Visit(stmtWithMaskedInAggOrderBy));
    }

    // ---- Static SQL helper formatters (used by TreeSqlCompiler) ----

    [Fact]
    public void PostgreSql_FormatJsonArrayAggSql_CoversOrderCoalesceAndCast()
    {
        Assert.Equal(
            "coalesce(jsonb_agg(obj), '[]'::jsonb)",
            PostgreSqlDialectGenerator.FormatJsonArrayAggSql("obj"));

        Assert.Equal(
            "coalesce(jsonb_agg(obj ORDER BY \"id\" DESC), '[]'::jsonb)::text",
            PostgreSqlDialectGenerator.FormatJsonArrayAggSql("obj", "\"id\" DESC", coalesceEmptyArray: true, castToText: true));

        Assert.Equal(
            "jsonb_agg(x.\"autheris_row\" ORDER BY x.\"autheris_rn\")",
            PostgreSqlDialectGenerator.FormatJsonArrayAggSql("x.\"autheris_row\"", "x.\"autheris_rn\"", coalesceEmptyArray: false));

        Assert.Equal(
            "(jsonb_agg(obj))::text",
            PostgreSqlDialectGenerator.FormatJsonArrayAggSql("obj", orderBySql: null, coalesceEmptyArray: false, castToText: true));
    }

    [Fact]
    public void SqlServer_FormatForJsonPathSql_CoversRootChildAndSingleObject()
    {
        Assert.Equal(
            "ISNULL((SELECT [id] AS [id] FROM [Orders] FOR JSON PATH, INCLUDE_NULL_VALUES), N'[]')",
            SqlServerDialectGenerator.FormatForJsonPathSql("SELECT [id] AS [id] FROM [Orders]", includeNullValues: true, coalesceEmptyArray: true));

        Assert.Equal(
            "JSON_QUERY(ISNULL((SELECT [id] AS [id] FROM [Items] FOR JSON PATH, INCLUDE_NULL_VALUES), N'[]'))",
            SqlServerDialectGenerator.FormatForJsonPathSql("SELECT [id] AS [id] FROM [Items]", includeNullValues: true, coalesceEmptyArray: true, wrapJsonQuery: true));

        Assert.Equal(
            "JSON_QUERY((SELECT [id] AS [id] FROM [Profile] FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER))",
            SqlServerDialectGenerator.FormatForJsonPathSql("SELECT [id] AS [id] FROM [Profile]", includeNullValues: true, withoutArrayWrapper: true, wrapJsonQuery: true));

        Assert.Equal(
            "(SELECT [id] AS [id] FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER)",
            SqlServerDialectGenerator.FormatForJsonPathSql("SELECT [id] AS [id]", includeNullValues: true, withoutArrayWrapper: true));
    }

    [Fact]
    public void Databricks_FormatCollectListSql_And_FormatToJsonArraySql()
    {
        Assert.Equal(
            "collect_list(named_struct('id', `id`))",
            DatabricksDialectGenerator.FormatCollectListSql("named_struct('id', `id`)"));

        Assert.Equal(
            "coalesce(to_json(arr, map('ignoreNullFields', 'false')), '[]')",
            DatabricksDialectGenerator.FormatToJsonArraySql("arr"));

        Assert.Equal(
            "coalesce(to_json(arr), '[]')",
            DatabricksDialectGenerator.FormatToJsonArraySql("arr", ignoreNullFieldsFalse: false));
    }

    private sealed class DictMaskLookup(string table, string column) : IMaskedColumnLookup
    {
        public bool HasMask(string normalizedTableName, string columnName) =>
            normalizedTableName.EndsWith(table, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(columnName, column, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class MaskingColumnRewriter(string maskedColumn) : SqlAstRewriter
    {
        public override SqlNode VisitColumnReference(ColumnReference node) =>
            string.Equals(node.Name.SimpleName, maskedColumn, StringComparison.OrdinalIgnoreCase)
                ? new MaskExpression(MaskKind.EmailDomain, node, new MaskArguments(), "varchar")
                : node;
    }
}
