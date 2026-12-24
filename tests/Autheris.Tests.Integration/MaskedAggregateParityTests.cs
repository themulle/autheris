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
using Autheris.Tests.Unit.Sql;
using Microsoft.Data.SqlClient;
using Npgsql;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>Issue #2022 on PostgreSQL: see <see cref="MaskedAggregateParity"/>.</summary>
public sealed class MaskedAggregatePostgreSqlTests
{
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task MaskedAggregates_KeepTheShapeOfTheResult()
    {
        await using var db = await PostgreSqlTestDatabase.CreateAsync();
        if (!db.IsAvailable) return;
        await using var connection = new NpgsqlConnection(db.ConnectionString);
        await connection.OpenAsync();
        await MaskedAggregateSetup.SeedAsync(connection, "public.", MaskedAggregateStatementSet.Types(TargetSqlDialect.PostgreSql), d => $"DATE '{d}'", t => $"TIMESTAMP '{t}'");

        await MaskedAggregateParity.AssertSameShapeAsync(TargetSqlDialect.PostgreSql, "public", null, c => MaskedAggregateParity.ReadAsync(connection, c));
    }
}

/// <summary>Issue #2022 on SQL Server: see <see cref="MaskedAggregateParity"/>.</summary>
public sealed class MaskedAggregateSqlServerTests
{
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task MaskedAggregates_KeepTheShapeOfTheResult()
    {
        await using var db = await SqlServerTestDatabase.CreateAsync();
        if (!db.IsAvailable) return;
        await using var connection = new SqlConnection(db.ConnectionString);
        await connection.OpenAsync();
        await MaskedAggregateSetup.SeedAsync(connection, "dbo.", MaskedAggregateStatementSet.Types(TargetSqlDialect.SqlServer), d => $"'{d}'", t => $"'{t}'");

        await MaskedAggregateParity.AssertSameShapeAsync(TargetSqlDialect.SqlServer, "dbo", null, c => MaskedAggregateParity.ReadAsync(connection, c));
    }
}

/// <summary>Issue #2022 on Oracle: see <see cref="MaskedAggregateParity"/>. The tables belong to the shared fixture.</summary>
[Collection(OracleCollection.Name)]
[Trait("Category", "Oracle")]
public sealed class MaskedAggregateOracleTests(AstCompilerOracleFixture fixture)
{
    [Fact]
    public async Task MaskedAggregates_KeepTheShapeOfTheResult()
    {
        var options = new DataSourceConnectionOptions { Provider = "Oracle", ConnectionString = fixture.AppConnectionString, DefaultSchema = AstCompilerOracleFixture.AppUser };
        await using var connection = await new SqlConnectionFactory(new DevelopmentEnvironment()).CreateOpenConnectionAsync(options);
        await new DbSessionContextInitializer().InitializeSessionAsync(connection, "Oracle", requireTransaction: false);

        await MaskedAggregateParity.AssertSameShapeAsync(TargetSqlDialect.Oracle, AstCompilerOracleFixture.AppUser, null, c => MaskedAggregateParity.ReadAsync(connection, c));
    }
}

/// <summary>The Spark stand-in for Databricks with the tables of <see cref="MaskedAggregateParity"/>.</summary>
public sealed class MaskedAggregateSparkFixture : SparkProxyFixture
{
    protected override async Task SeedAsync()
    {
        foreach (var table in new[] { MaskedAggregateStatementSet.Filled, MaskedAggregateStatementSet.Empty })
        {
            await Ddl(MaskedAggregateStatementSet.Create("default." + table, MaskedAggregateStatementSet.Types(TargetSqlDialect.Databricks)) + " USING parquet");
        }

        await Ddl(MaskedAggregateStatementSet.Insert("default." + MaskedAggregateStatementSet.Filled, d => $"DATE '{d}'", t => $"TIMESTAMP_NTZ '{t}'"));
    }
}

/// <summary>Issue #2022 on Spark: see <see cref="MaskedAggregateParity"/>. The types are the ones Spark reports with <c>typeof</c>.</summary>
[Trait("Category", "Spark")]
public sealed class MaskedAggregateSparkTests(MaskedAggregateSparkFixture spark) : IClassFixture<MaskedAggregateSparkFixture>
{
    [SparkFact]
    public async Task MaskedAggregates_KeepTheShapeOfTheResult()
    {
        if (!spark.IsAvailable) throw new InvalidOperationException("The Spark proxy did not start: " + spark.StartupError);

        await MaskedAggregateParity.AssertSameShapeAsync(TargetSqlDialect.Databricks, "default", "spark_catalog", RunAsync);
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
            MaskedAggregateStatementSet.Create(prefix + MaskedAggregateStatementSet.Filled, types),
            MaskedAggregateStatementSet.Create(prefix + MaskedAggregateStatementSet.Empty, types),
            MaskedAggregateStatementSet.Insert(prefix + MaskedAggregateStatementSet.Filled, date, timestamp)
        })
        {
            await using var command = connection.CreateCommand();
            command.CommandText = statement;
            await command.ExecuteNonQueryAsync();
        }
    }
}
