namespace TrinoSqlEngine.Tests.Json;

using DuckDB.NET.Data;
using Xunit;
using static TrinoSqlEngine.Tests.Json.JsonFunctionTestSupport;

/// <summary>
/// #1966: the emitted DuckDB SQL runs against in-process DuckDB and answers like Trino's lax JSON_VALUE/JSON_EXISTS: scalars only (objects and
/// arrays are NULL), NULL on empty, JSON null as NULL, a failed RETURNING conversion as NULL, and JSON_EXISTS true for a present JSON null.
/// </summary>
[Trait("Category", "SqlGate")]
public sealed class JsonFunctionDuckDbSemanticsTests
{
    private const string Document =
        """{"a":"x","n":12,"f":1.5,"b":true,"d":"2024-02-03","o":{"k":1},"arr":[1,2],"nul":null,"s":"12x","b c":"sp"}""";

    private static DuckDBConnection Open(string payload = Document)
    {
        var connection = new DuckDBConnection("Data Source=:memory:");
        connection.Open();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = $"""
            CREATE SCHEMA dbo;
            CREATE TABLE dbo."Docs" ("Id" INTEGER, "TenantId" VARCHAR, "Payload" VARCHAR, "Secret" VARCHAR, "Label" VARCHAR);
            INSERT INTO dbo."Docs" VALUES (1, 't', '{payload.Replace("'", "''", StringComparison.Ordinal)}', NULL, 'l');
            """;
        cmd.ExecuteNonQuery();
        return connection;
    }

    private static object? Scalar(DuckDBConnection connection, string expression)
    {
        var compiled = Compile(TargetSqlDialect.DuckDb, $"SELECT {expression} AS v FROM dbo.Docs d");
        Assert.Empty(compiled.Parameters);
        using var cmd = connection.CreateCommand();
        cmd.CommandText = compiled.Sql;
        var value = cmd.ExecuteScalar();
        return value is DBNull ? null : value;
    }

    [Theory]
    [InlineData("JSON_VALUE(d.Payload, '$.a')", "x")]
    [InlineData("JSON_VALUE(d.Payload, 'lax $.n')", "12")]
    [InlineData("JSON_VALUE(d.Payload, '$.\"b c\"')", "sp")]
    [InlineData("JSON_VALUE(d.Payload, '$.arr[1]')", "2")]
    [InlineData("JSON_VALUE(d.Payload, '$.o.k')", "1")]
    [InlineData("JSON_VALUE(d.Payload, '$.b')", "true")]
    [InlineData("JSON_VALUE(d.Payload, '$.o')", null)]
    [InlineData("JSON_VALUE(d.Payload, '$.arr')", null)]
    [InlineData("JSON_VALUE(d.Payload, '$.nul')", null)]
    [InlineData("JSON_VALUE(d.Payload, '$.missing')", null)]
    [InlineData("JSON_VALUE(d.Payload, '$.arr[9]')", null)]
    [InlineData("JSON_VALUE(d.Payload, '$')", null)]
    public void JsonValue_Text(string expression, string? expected)
    {
        using var connection = Open();
        Assert.Equal(expected, Scalar(connection, expression));
    }

    [Fact]
    public void JsonValue_Returning_ConvertsOrIsNull()
    {
        using var connection = Open();
        Assert.Equal(12L, Scalar(connection, "JSON_VALUE(d.Payload, '$.n' RETURNING bigint)"));
        Assert.Equal(12, Scalar(connection, "JSON_VALUE(d.Payload, '$.n' RETURNING integer)"));
        Assert.Equal(1.5d, Scalar(connection, "JSON_VALUE(d.Payload, '$.f' RETURNING double)"));
        Assert.Equal(1.50m, Scalar(connection, "JSON_VALUE(d.Payload, '$.f' RETURNING decimal(10,2))"));
        Assert.Equal(true, Scalar(connection, "JSON_VALUE(d.Payload, '$.b' RETURNING boolean)"));
        Assert.Equal(new DateOnly(2024, 2, 3), Scalar(connection, "JSON_VALUE(d.Payload, '$.d' RETURNING date)") switch
        {
            DateOnly date => date,
            DateTime dateTime => DateOnly.FromDateTime(dateTime),
            var other => throw new Xunit.Sdk.XunitException($"unexpected {other?.GetType().Name}"),
        });

        // NULL ON ERROR: a value that does not convert, and a non-scalar, are NULL
        Assert.Null(Scalar(connection, "JSON_VALUE(d.Payload, '$.s' RETURNING bigint)"));
        Assert.Null(Scalar(connection, "JSON_VALUE(d.Payload, '$.a' RETURNING date)"));
        Assert.Null(Scalar(connection, "JSON_VALUE(d.Payload, '$.o' RETURNING bigint)"));
    }

    [Theory]
    [InlineData("$.a", true)]
    [InlineData("$.nul", true)]
    [InlineData("$.o.k", true)]
    [InlineData("$.arr[1]", true)]
    [InlineData("$.missing", false)]
    [InlineData("$.arr[5]", false)]
    [InlineData("$.o.missing", false)]
    public void JsonExists(string path, bool expected)
    {
        using var connection = Open();
        Assert.Equal(expected, Scalar(connection, $"JSON_EXISTS(d.Payload, '{path}')"));
    }

    public static TheoryData<string> MalformedPayloads() => new()
    {
        "not json",
        "{\"a\":",
        "{'a':'x'}",
        "",
    };

    /// <summary>#2011 L-2: a value that is not JSON yields NULL (JSON_VALUE) and FALSE (JSON_EXISTS) instead of failing the statement.</summary>
    [Theory]
    [MemberData(nameof(MalformedPayloads))]
    public void MalformedInput_IsNullOrFalse(string payload)
    {
        using var connection = Open(payload);
        Assert.Null(Scalar(connection, "JSON_VALUE(d.Payload, '$.a')"));
        Assert.Null(Scalar(connection, "JSON_VALUE(d.Payload, '$.a' RETURNING bigint)"));
        Assert.Equal(false, Scalar(connection, "JSON_EXISTS(d.Payload, '$.a')"));
    }

    /// <summary>#2011 L-2: NULL input stays NULL for both functions.</summary>
    [Fact]
    public void NullInput_IsNull()
    {
        using var connection = Open();
        Assert.Null(Scalar(connection, "JSON_VALUE(d.Secret, '$.a')"));
        Assert.Null(Scalar(connection, "JSON_EXISTS(d.Secret, '$.a')"));
    }
}
