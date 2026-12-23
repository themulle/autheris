namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Autheris.Application.Services;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Microsoft.Data.SqlClient;
using Npgsql;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>Issue #2022 on PostgreSQL: see <see cref="MaskedAggregateParity"/>.</summary>
public sealed class MaskedAggregatePostgreSqlTests
{
    private static readonly string[] Types =
        ["integer", "character varying(20)", "numeric(18,2)", "integer", "bigint", "smallint", "double precision", "real", "character varying(200)", "date", "timestamp without time zone"];

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task MaskedAggregates_KeepTheShapeOfTheResult()
    {
        await using var db = await PostgreSqlTestDatabase.CreateAsync();
        if (!db.IsAvailable) return;
        await using var connection = new NpgsqlConnection(db.ConnectionString);
        await connection.OpenAsync();
        await MaskedAggregateSetup.SeedAsync(connection, "public.", Types, d => $"DATE '{d}'", t => $"TIMESTAMP '{t}'");

        await MaskedAggregateParity.AssertSameShapeAsync(TargetSqlDialect.PostgreSql, "public", null, Types, c => MaskedAggregateParity.ReadAsync(connection, c));
    }
}

/// <summary>Issue #2022 on SQL Server: see <see cref="MaskedAggregateParity"/>.</summary>
public sealed class MaskedAggregateSqlServerTests
{
    private static readonly string[] Types =
        ["int", "nvarchar(20)", "decimal(18,2)", "int", "bigint", "smallint", "float", "real", "nvarchar(200)", "date", "datetime2(3)"];

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task MaskedAggregates_KeepTheShapeOfTheResult()
    {
        await using var db = await SqlServerTestDatabase.CreateAsync();
        if (!db.IsAvailable) return;
        await using var connection = new SqlConnection(db.ConnectionString);
        await connection.OpenAsync();
        await MaskedAggregateSetup.SeedAsync(connection, "dbo.", Types, d => $"'{d}'", t => $"'{t}'");

        await MaskedAggregateParity.AssertSameShapeAsync(TargetSqlDialect.SqlServer, "dbo", null, Types, c => MaskedAggregateParity.ReadAsync(connection, c));
    }
}

/// <summary>Issue #2022 on Oracle: see <see cref="MaskedAggregateParity"/>. The tables belong to the shared fixture.</summary>
[Collection(OracleCollection.Name)]
[Trait("Category", "Oracle")]
public sealed class MaskedAggregateOracleTests(AstCompilerOracleFixture fixture)
{
    private static readonly string[] Types =
        ["NUMBER(10)", "VARCHAR2(20)", "NUMBER(18,2)", "NUMBER(10)", "NUMBER(19)", "NUMBER(5)", "BINARY_DOUBLE", "BINARY_FLOAT", "VARCHAR2(200)", "DATE", "TIMESTAMP(6)"];

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaskedAggregates_KeepTheShapeOfTheResult()
    {
        var options = new DataSourceConnectionOptions { Provider = "Oracle", ConnectionString = fixture.AppConnectionString, DefaultSchema = AstCompilerOracleFixture.AppUser };
        await using var connection = await new SqlConnectionFactory(new DevelopmentEnvironment()).CreateOpenConnectionAsync(options);
        await new DbSessionContextInitializer().InitializeSessionAsync(connection, "Oracle", requireTransaction: false);

        await MaskedAggregateParity.AssertSameShapeAsync(TargetSqlDialect.Oracle, AstCompilerOracleFixture.AppUser, null, Types, c => MaskedAggregateParity.ReadAsync(connection, c));
    }
}

/// <summary>The Spark stand-in for Databricks with the tables of <see cref="MaskedAggregateParity"/>.</summary>
public sealed class MaskedAggregateSparkFixture : SparkProxyFixture
{
    internal static readonly string[] Types =
        ["INT", "STRING", "DECIMAL(18,2)", "INT", "BIGINT", "SMALLINT", "DOUBLE", "FLOAT", "STRING", "DATE", "TIMESTAMP_NTZ"];

    protected override async Task SeedAsync()
    {
        foreach (var table in new[] { MaskedAggregateParity.Filled, MaskedAggregateParity.Empty })
        {
            await Ddl(MaskedAggregateParity.Create("default." + table, Types) + " USING parquet");
        }

        await Ddl(MaskedAggregateParity.Insert("default." + MaskedAggregateParity.Filled, d => $"DATE '{d}'", t => $"TIMESTAMP_NTZ '{t}'"));
    }
}

/// <summary>Issue #2022 on Spark: see <see cref="MaskedAggregateParity"/>. The types are the ones Spark reports with <c>typeof</c>.</summary>
[Trait("Category", "Spark")]
public sealed class MaskedAggregateSparkTests(MaskedAggregateSparkFixture spark) : IClassFixture<MaskedAggregateSparkFixture>
{
    [SparkFact]
    [Trait("Category", "Security")]
    public async Task MaskedAggregates_KeepTheShapeOfTheResult()
    {
        if (!spark.IsAvailable) throw new InvalidOperationException("The Spark proxy did not start: " + spark.StartupError);

        await MaskedAggregateParity.AssertSameShapeAsync(TargetSqlDialect.Databricks, "default", "spark_catalog", MaskedAggregateSparkFixture.Types, RunAsync);
    }

    private async Task<MaskedAggregateParity.Result> RunAsync(CompiledSql compiled)
    {
        var result = await QueryAsync(compiled, compiled.Sql);
        var names = result["columns"]!.AsArray().Select(c => c!.GetValue<string>()).ToArray();
        var rows = result["rows"]!.AsArray().Select(r => r!.AsArray().Select(v => v?.ToString()).ToArray()).ToList();

        // typeof needs a row: the outer join gives one for an empty result too
        string typeOf = string.Join(", ", names.Select(n => $"typeof(q.`{n}`)"));
        var typed = await QueryAsync(compiled, $"SELECT {typeOf} FROM (SELECT 1 AS one) AS o LEFT JOIN ({compiled.Sql}) AS q ON true LIMIT 1");
        var types = typed["rows"]![0]!.AsArray().Select(v => v!.GetValue<string>()).ToArray();
        return new MaskedAggregateParity.Result(names, types, rows);
    }

    private async Task<JsonNode> QueryAsync(CompiledSql compiled, string sql)
    {
        var response = await spark.SendAsync(new JsonObject
        {
            ["op"] = "query", ["sql"] = sql, ["params"] = AstCompilerDatabricksSparkExecutionTests.Parameters(compiled, new Dictionary<string, object?>())
        });
        return response?["ok"]?.GetValue<bool>() == true
            ? response
            : throw new InvalidOperationException("Spark rejected the statement: " + response?["error"] + " | SQL: " + sql);
    }
}

internal static class MaskedAggregateSetup
{
    public static async Task SeedAsync(DbConnection connection, string prefix, string[] types, Func<string, string> date, Func<string, string> timestamp)
    {
        foreach (var statement in new[]
        {
            MaskedAggregateParity.Create(prefix + MaskedAggregateParity.Filled, types),
            MaskedAggregateParity.Create(prefix + MaskedAggregateParity.Empty, types),
            MaskedAggregateParity.Insert(prefix + MaskedAggregateParity.Filled, date, timestamp)
        })
        {
            await using var command = connection.CreateCommand();
            command.CommandText = statement;
            await command.ExecuteNonQueryAsync();
        }
    }
}
