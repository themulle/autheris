namespace TrinoSqlEngine.Tests.Json;

using TrinoSqlEngine.Ast.Builder;
using Xunit;
using Xunit.Abstractions;
using static TrinoSqlEngine.Tests.Json.JsonFunctionTestSupport;

/// <summary>#1966: golden SQL of the governed JSON_VALUE/JSON_EXISTS subset per dialect, including the fail-closed dialect cases.</summary>
[Trait("Category", "SqlGate")]
public sealed class JsonFunctionEmissionTests(ITestOutputHelper output)
{
    private string Emit(TargetSqlDialect dialect, string sql, SqlServerVersion version = SqlServerVersion.Sql2017)
    {
        string emitted = Compile(dialect, sql, sqlServerVersion: version).Sql;
        output.WriteLine(emitted);
        return emitted;
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer, "SELECT (CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_VALUE([d].[Payload], N'$.\"a\".\"b c\"') END) AS [v] FROM (SELECT [Payload] AS [Payload] FROM [dbo].[Docs]) AS [d]")]
    [InlineData(TargetSqlDialect.PostgreSql,
        "SELECT (CASE pg_input_is_valid(CAST(\"d\".\"payload\" AS text), 'jsonb') WHEN TRUE THEN jsonb_path_query_first(CAST(\"d\".\"payload\" AS jsonb), 'strict $.\"a\".\"b c\" ? (@.type() != \"object\" && @.type() != \"array\")', '{}', true) #>> '{}' END) AS \"v\" FROM (SELECT \"Payload\" AS \"Payload\" FROM \"dbo\".\"Docs\") AS \"d\"")]
    [InlineData(TargetSqlDialect.Oracle,
        "SELECT JSON_VALUE(\"D\".\"PAYLOAD\", '$.\"a\".\"b c\"' RETURNING VARCHAR2(4000) NULL ON EMPTY NULL ON ERROR) AS \"V\" FROM (SELECT \"Payload\" AS \"Payload\" FROM \"dbo\".\"Docs\") \"D\"")]
    [InlineData(TargetSqlDialect.DuckDb,
        "SELECT (CASE json_valid(\"d\".\"payload\") WHEN TRUE THEN json_extract_string(json_value(\"d\".\"payload\", '$.\"a\".\"b c\"'), '$') END) AS \"v\" FROM (SELECT \"Payload\" AS \"Payload\" FROM \"dbo\".\"Docs\") AS \"d\"")]
    public void JsonValue_DefaultReturning_GoldenSql(TargetSqlDialect dialect, string expected)
    {
        Assert.Equal(expected, Emit(dialect, "SELECT JSON_VALUE(d.Payload, 'lax $.a.\"b c\"') AS v FROM dbo.Docs d"));
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql, "'strict $.\"a\"[0].\"b\"[12] ? (@.type() != \"object\" && @.type() != \"array\")'")]
    [InlineData(TargetSqlDialect.Oracle, "'$.\"a\"[0].\"b\"[12]' RETURNING")]
    [InlineData(TargetSqlDialect.DuckDb, "json_value(\"d\".\"payload\", '$.\"a\"[0].\"b\"[12]')")]
    public void JsonValue_ArrayIndex_GoldenSql(TargetSqlDialect dialect, string expected)
    {
        Assert.Contains(expected, Emit(dialect, "SELECT JSON_VALUE(d.Payload, '$.a[0].b[12]') AS v FROM dbo.Docs d"), StringComparison.Ordinal);
    }

    [Fact]
    public void JsonValue_ArrayIndex_SqlServer_IsRefusedByTheBracketLiteralGuard()
    {
        // The SQL Server token guard refuses '[' and ']' in any client string literal (lexer differential); the path is no exception.
        Assert.ThrowsAny<Exception>(() => Compile(TargetSqlDialect.SqlServer, "SELECT JSON_VALUE(d.Payload, '$.a[0]') AS v FROM dbo.Docs d"));
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer, "bigint", "TRY_CAST((CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_VALUE([d].[Payload], N'$.\"n\"') END) AS bigint)")]
    [InlineData(TargetSqlDialect.SqlServer, "integer", "TRY_CAST((CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_VALUE([d].[Payload], N'$.\"n\"') END) AS int)")]
    [InlineData(TargetSqlDialect.SqlServer, "double", "TRY_CAST((CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_VALUE([d].[Payload], N'$.\"n\"') END) AS float)")]
    [InlineData(TargetSqlDialect.SqlServer, "decimal(10, 2)", "TRY_CAST((CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_VALUE([d].[Payload], N'$.\"n\"') END) AS decimal(10,2))")]
    [InlineData(TargetSqlDialect.SqlServer, "boolean", "TRY_CAST((CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_VALUE([d].[Payload], N'$.\"n\"') END) AS bit)")]
    [InlineData(TargetSqlDialect.SqlServer, "date", "TRY_CAST((CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_VALUE([d].[Payload], N'$.\"n\"') END) AS date)")]
    [InlineData(TargetSqlDialect.SqlServer, "varchar", "SELECT (CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_VALUE([d].[Payload], N'$.\"n\"') END) AS [v]")]
    [InlineData(TargetSqlDialect.Oracle, "bigint", "RETURNING NUMBER(19) NULL ON EMPTY NULL ON ERROR)")]
    [InlineData(TargetSqlDialect.Oracle, "integer", "RETURNING NUMBER(10) NULL ON EMPTY NULL ON ERROR)")]
    [InlineData(TargetSqlDialect.Oracle, "double", "RETURNING BINARY_DOUBLE NULL ON EMPTY NULL ON ERROR)")]
    [InlineData(TargetSqlDialect.Oracle, "decimal(10,2)", "RETURNING NUMBER(10,2) NULL ON EMPTY NULL ON ERROR)")]
    [InlineData(TargetSqlDialect.Oracle, "date", "RETURNING DATE NULL ON EMPTY NULL ON ERROR)")]
    [InlineData(TargetSqlDialect.DuckDb, "bigint", "TRY_CAST((CASE json_valid(\"d\".\"payload\") WHEN TRUE THEN json_extract_string(json_value(\"d\".\"payload\", '$.\"n\"'), '$') END) AS bigint)")]
    [InlineData(TargetSqlDialect.DuckDb, "double", "TRY_CAST((CASE json_valid(\"d\".\"payload\") WHEN TRUE THEN json_extract_string(json_value(\"d\".\"payload\", '$.\"n\"'), '$') END) AS double)")]
    [InlineData(TargetSqlDialect.DuckDb, "decimal(10,2)", "TRY_CAST((CASE json_valid(\"d\".\"payload\") WHEN TRUE THEN json_extract_string(json_value(\"d\".\"payload\", '$.\"n\"'), '$') END) AS decimal(10,2))")]
    [InlineData(TargetSqlDialect.DuckDb, "boolean", "TRY_CAST((CASE json_valid(\"d\".\"payload\") WHEN TRUE THEN json_extract_string(json_value(\"d\".\"payload\", '$.\"n\"'), '$') END) AS boolean)")]
    [InlineData(TargetSqlDialect.DuckDb, "date", "TRY_CAST((CASE json_valid(\"d\".\"payload\") WHEN TRUE THEN json_extract_string(json_value(\"d\".\"payload\", '$.\"n\"'), '$') END) AS date)")]
    [InlineData(TargetSqlDialect.PostgreSql, "varchar", "'strict $.\"n\" ? (@.type() != \"object\" && @.type() != \"array\")'")]
    public void JsonValue_Returning_GoldenSql(TargetSqlDialect dialect, string type, string expected)
    {
        string sql = Emit(dialect, $"SELECT JSON_VALUE(d.Payload, '$.n' RETURNING {type}) AS v FROM dbo.Docs d");
        Assert.Contains(expected, sql, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer, "WHERE ((CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_PATH_EXISTS([d].[Payload], N'$.\"a\".\"b\"') WHEN 0 THEN 0 END) = 1)")]
    [InlineData(TargetSqlDialect.PostgreSql, "WHERE (CASE pg_input_is_valid(CAST(\"d\".\"payload\" AS text), 'jsonb') WHEN TRUE THEN jsonb_path_exists(CAST(\"d\".\"payload\" AS jsonb), 'lax $.\"a\".\"b\"', '{}', true) WHEN FALSE THEN FALSE END)")]
    [InlineData(TargetSqlDialect.Oracle, "WHERE JSON_EXISTS(\"D\".\"PAYLOAD\", '$.\"a\".\"b\"' FALSE ON ERROR)")]
    [InlineData(TargetSqlDialect.DuckDb, "WHERE (CASE json_valid(\"d\".\"payload\") WHEN TRUE THEN json_exists(\"d\".\"payload\", '$.\"a\".\"b\"') WHEN FALSE THEN FALSE END)")]
    public void JsonExists_InWhere_GoldenSql(TargetSqlDialect dialect, string expected)
    {
        string sql = Emit(dialect, "SELECT d.Id FROM dbo.Docs d WHERE JSON_EXISTS(d.Payload, '$.a.b')", SqlServerVersion.Sql2022);
        Assert.Contains(expected, sql, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer, "CASE WHEN ((CASE ISJSON([d].[Payload]) WHEN 1 THEN JSON_PATH_EXISTS([d].[Payload], N'$.\"a\"') WHEN 0 THEN 0 END) = 1) THEN 1 ELSE 0 END")]
    [InlineData(TargetSqlDialect.Oracle, "CASE WHEN JSON_EXISTS(\"D\".\"PAYLOAD\", '$.\"a\"' FALSE ON ERROR) THEN 1 ELSE 0 END")]
    [InlineData(TargetSqlDialect.PostgreSql, "jsonb_path_exists(CAST(\"d\".\"payload\" AS jsonb), 'lax $.\"a\"', '{}', true) WHEN FALSE THEN FALSE END) AS")]
    [InlineData(TargetSqlDialect.DuckDb, "json_exists(\"d\".\"payload\", '$.\"a\"') WHEN FALSE THEN FALSE END) AS")]
    public void JsonExists_InProjection_IsAValue(TargetSqlDialect dialect, string expected)
    {
        string sql = Emit(dialect, "SELECT JSON_EXISTS(d.Payload, '$.a') AS e FROM dbo.Docs d", SqlServerVersion.Sql2022);
        Assert.Contains(expected, sql, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void JsonFunctions_InEveryClause_Compile(TargetSqlDialect dialect)
    {
        string v = "JSON_VALUE(d.Payload, '$.k')";
        string e = "JSON_EXISTS(d.Payload, '$.k')";
        string[] statements =
        [
            $"SELECT {v} AS k FROM dbo.Docs d",
            $"SELECT d.Id FROM dbo.Docs d WHERE {v} = 'x' AND {e}",
            $"SELECT {v} AS k, count(*) AS n FROM dbo.Docs d GROUP BY {v}",
            $"SELECT d.Label FROM dbo.Docs d GROUP BY d.Label HAVING max({v}) = 'x'",
            $"SELECT d.Id FROM dbo.Docs d ORDER BY {v}",
            $"SELECT d.Id FROM dbo.Docs d JOIN dbo.Other o ON {v} = JSON_VALUE(o.Payload, '$.k')",
            $"WITH c AS (SELECT d.Payload AS p FROM dbo.Docs d) SELECT JSON_VALUE(c.p, '$.k') AS k FROM c",
            $"SELECT x.k FROM (SELECT {v} AS k FROM dbo.Docs d) x",
            "SELECT JSON_VALUE(JSON_VALUE(d.Payload, '$.inner'), '$.k') AS k FROM dbo.Docs d",
        ];
        foreach (string sql in statements)
        {
            Assert.False(string.IsNullOrEmpty(Emit(dialect, sql, SqlServerVersion.Sql2022)));
        }
    }

    [Fact]
    public void JsonValue_PathIsAConstant_NoBoundParameterAndNoClientText()
    {
        var compiled = Compile(TargetSqlDialect.PostgreSql, "SELECT JSON_VALUE(d.Payload, 'lax   $.a') AS v FROM dbo.Docs d");
        Assert.Empty(compiled.Parameters);
        Assert.DoesNotContain("lax   ", compiled.Sql, StringComparison.Ordinal);
    }

    [Fact]
    public void JsonExists_SqlServerBefore2022_IsRefusedWithTheCapabilityError()
    {
        foreach (var version in new[] { SqlServerVersion.Sql2017, SqlServerVersion.Sql2019 })
        {
            var ex = Assert.Throws<AstBuildException>(() => Compile(TargetSqlDialect.SqlServer, "SELECT d.Id FROM dbo.Docs d WHERE JSON_EXISTS(d.Payload, '$.a')", sqlServerVersion: version));
            Assert.Equal(SqlConstructCatalog.JsonExists, ex.PublicConstruct);
        }

        // JSON_VALUE has a form on every supported version
        Assert.Contains("JSON_VALUE(", Compile(TargetSqlDialect.SqlServer, "SELECT JSON_VALUE(d.Payload, '$.a') AS v FROM dbo.Docs d").Sql, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("SELECT JSON_VALUE(d.Payload, '$.a') AS v FROM dbo.Docs d", SqlConstructCatalog.JsonValue)]
    [InlineData("SELECT d.Id FROM dbo.Docs d WHERE JSON_EXISTS(d.Payload, '$.a')", SqlConstructCatalog.JsonExists)]
    public void Databricks_IsRefusedWithTheCapabilityError(string sql, string construct)
    {
        // get_json_object returns objects and arrays as text and JSON null as SQL NULL: no form with the lax SQL/JSON meaning.
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() => Compile(TargetSqlDialect.Databricks, sql));
        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);
        Assert.Equal(construct, ex.PublicConstruct);
    }

    [Theory]
    [InlineData("bigint")]
    [InlineData("integer")]
    [InlineData("double")]
    [InlineData("decimal(10,2)")]
    [InlineData("boolean")]
    [InlineData("date")]
    public void PostgreSql_TypedReturning_IsRefused(string type)
    {
        // PostgreSQL has no TRY_CAST: a CAST would raise a data-dependent error where Trino answers NULL ON ERROR.
        var ex = Assert.Throws<AstBuildException>(() => Compile(TargetSqlDialect.PostgreSql, $"SELECT JSON_VALUE(d.Payload, '$.n' RETURNING {type}) AS v FROM dbo.Docs d"));
        Assert.Equal(SqlConstructCatalog.JsonValue, ex.PublicConstruct);
    }

    [Fact]
    public void Oracle_ReturningBoolean_IsRefused()
    {
        var ex = Assert.Throws<AstBuildException>(() => Compile(TargetSqlDialect.Oracle, "SELECT JSON_VALUE(d.Payload, '$.n' RETURNING boolean) AS v FROM dbo.Docs d"));
        Assert.Equal(SqlConstructCatalog.JsonValue, ex.PublicConstruct);
    }

    [Theory]
    [InlineData("SELECT JSON_VALUE(d.Payload, '$.a' NULL ON EMPTY) AS v FROM dbo.Docs d")]
    [InlineData("SELECT JSON_VALUE(d.Payload, '$.a' NULL ON ERROR) AS v FROM dbo.Docs d")]
    [InlineData("SELECT JSON_VALUE(d.Payload, '$.a' RETURNING varchar NULL ON EMPTY NULL ON ERROR) AS v FROM dbo.Docs d")]
    [InlineData("SELECT d.Id FROM dbo.Docs d WHERE JSON_EXISTS(d.Payload, '$.a' FALSE ON ERROR)")]
    public void ExplicitDefaultBehaviors_AreAccepted(string sql)
    {
        foreach (var dialect in SupportedDialects)
        {
            Assert.False(string.IsNullOrEmpty(Emit(dialect, sql, SqlServerVersion.Sql2022)));
        }
    }
}
