namespace Autheris.Tests.Integration.Federation;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using Autheris.Application.Olap;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Federation.Parameters;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using DuckDB.NET.Data;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// Compares the rows of a federated plan with the rows of the statement itself. The sources are attached in-memory DuckDB databases, so the
/// original statement runs on them directly; the plan is staged request by request and its generated SQL runs on the staged tables.
/// </summary>
public sealed class FederatedPlanRowsTests : IDisposable
{
    private static readonly FastSqlEngine Engine = new();

    private static readonly Dictionary<string, (string Name, string Type)[]> Catalog = new(StringComparer.OrdinalIgnoreCase)
    {
        ["pg.public.sales"] = [("id", "integer"), ("region_id", "integer"), ("product_id", "integer"), ("amount", "integer"), ("name", "varchar")],
        ["pg.public.regions"] = [("id", "integer"), ("name", "varchar")],
        ["pg.public.products"] = [("id", "integer"), ("region_id", "integer"), ("name", "varchar")],
        ["ms.dbo.orders"] = [("id", "integer"), ("sale_id", "integer"), ("product_id", "integer"), ("qty", "integer"), ("status", "varchar")]
    };

    private readonly DuckDBConnection _connection = new("DataSource=:memory:");

    public FederatedPlanRowsTests()
    {
        _connection.Open();
        Execute("""
            ATTACH ':memory:' AS pg; CREATE SCHEMA pg.public;
            ATTACH ':memory:' AS ms; CREATE SCHEMA ms.dbo;
            CREATE TABLE pg.public.sales (id INTEGER, region_id INTEGER, product_id INTEGER, amount INTEGER, name VARCHAR);
            CREATE TABLE pg.public.regions (id INTEGER, name VARCHAR);
            CREATE TABLE pg.public.products (id INTEGER, region_id INTEGER, name VARCHAR);
            CREATE TABLE ms.dbo.orders (id INTEGER, sale_id INTEGER, product_id INTEGER, qty INTEGER, status VARCHAR);
            INSERT INTO pg.public.sales VALUES (1, 1, 10, 5, 'a'), (2, 1, 11, 20, 'b'), (3, 2, 10, 30, 'c'), (4, NULL, 12, 40, NULL), (5, 1, 12, 50, 'e');
            INSERT INTO pg.public.regions VALUES (1, 'EU'), (2, 'US'), (3, 'E_U');
            INSERT INTO pg.public.products VALUES (10, 1, 'p10'), (11, 2, 'p11'), (12, 1, 'p12');
            INSERT INTO ms.dbo.orders VALUES (1, 1, 10, 7, 'open'), (2, 2, 11, 8, 'closed'), (3, 3, 10, 9, 'open'), (4, 5, 12, 10, 'open'), (5, NULL, 12, 11, 'open');
            """);
    }

    public void Dispose() => _connection.Dispose();

    // A filter on one table of a source must not act on a column of the same name of another table of that source.
    [Theory]
    [InlineData("SELECT s.id, o.qty FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE r.id = 1")]
    [InlineData("SELECT s.id, o.qty FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE r.name = 'EU'")]
    [InlineData("SELECT s.id, o.qty FROM pg.public.sales s LEFT JOIN pg.public.regions r ON s.region_id = r.id LEFT JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE r.name IS NULL")]
    [InlineData("SELECT s.id, o.qty FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE r.name LIKE 'E%'")]
    // A derived table stays part of the join, whatever its position and join type.
    [InlineData("SELECT s.id FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN (SELECT o.sale_id FROM ms.dbo.orders o WHERE o.status = 'closed') x ON x.sale_id = s.id")]
    [InlineData("SELECT s.id, x.qty FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN (SELECT o.sale_id, o.qty FROM ms.dbo.orders o WHERE o.status = 'closed') x ON x.sale_id = s.id")]
    [InlineData("SELECT s.id FROM (SELECT o.sale_id FROM ms.dbo.orders o WHERE o.status = 'closed') x JOIN pg.public.sales s ON x.sale_id = s.id JOIN pg.public.regions r ON s.region_id = r.id")]
    [InlineData("SELECT s.id FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id RIGHT JOIN (SELECT o.sale_id FROM ms.dbo.orders o) x ON x.sale_id = s.id")]
    // The table of the other source comes first, as a chain and as a star.
    [InlineData("SELECT o.id, r.name, p.name AS product FROM ms.dbo.orders o JOIN pg.public.products p ON o.product_id = p.id JOIN pg.public.regions r ON p.region_id = r.id")]
    [InlineData("SELECT o.id, p.name, s.amount FROM ms.dbo.orders o JOIN pg.public.products p ON o.product_id = p.id JOIN pg.public.sales s ON o.sale_id = s.id")]
    [InlineData("SELECT o.id, s.id, r.name FROM ms.dbo.orders o LEFT JOIN pg.public.sales s ON o.sale_id = s.id LEFT JOIN pg.public.regions r ON s.region_id = r.id")]
    // An alias is used again in an inner scope.
    [InlineData("SELECT s.id, r.name FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id WHERE EXISTS (SELECT 1 FROM ms.dbo.orders r WHERE r.id = s.id)")]
    // A wildcard returns the columns of its own table under their own names.
    [InlineData("SELECT s.* FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN ms.dbo.orders o ON o.sale_id = s.id")]
    [InlineData("SELECT s.id, r.name, o.qty FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN ms.dbo.orders o ON o.sale_id = s.id")]
    public void Plan_ReturnsTheRowsOfTheStatement(string sql) => AssertSameRows(sql, []);

    [Theory]
    [InlineData("SELECT s.id, r.name, o.qty FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE s.amount > @a")]
    [InlineData("SELECT s.id, o.qty FROM ms.dbo.orders o JOIN pg.public.sales s ON o.sale_id = s.id JOIN pg.public.regions r ON s.region_id = r.id WHERE r.id < @a AND o.qty < @a")]
    public void Plan_WithAClientParameter_ReturnsTheRowsOfTheStatement(string sql) => AssertSameRows(sql, new Dictionary<string, object?> { ["a"] = 10L });

    [Fact]
    [Trait("Category", "Security")]
    public void Plan_ReadsEveryTableWithItsOwnDecision()
    {
        var (plan, decisions) = Plan(
            "SELECT s.id, r.name, o.qty FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN ms.dbo.orders o ON o.sale_id = s.id",
            []);

        plan.StagingRequests.Select(static r => r.Reference.FullName).ShouldBe(["pg.public.sales", "pg.public.regions", "ms.dbo.orders"], ignoreOrder: true);
        plan.StagingRequests.ShouldAllBe(r => ReferenceEquals(r.Decision, decisions[r.Metadata.Identifier]));
    }

    private void AssertSameRows(string sql, Dictionary<string, object?> parameters)
    {
        var expected = Read(command =>
        {
            command.CommandText = sql.Replace("@", "$", StringComparison.Ordinal);
            AddNamed(command, parameters);
        });
        expected.Rows.ShouldNotBeEmpty();

        var (plan, _) = Plan(sql, parameters);
        foreach (var request in plan.StagingRequests)
        {
            Stage(request);
        }

        var actual = Read(command => CompiledSqlBinders.For(TargetSqlDialect.DuckDb).Bind(command, plan.Compiled, parameters));

        actual.Rows.ShouldBe(expected.Rows, plan.GeneratedDuckDbSql);
        actual.Columns.ShouldBe(expected.Columns, plan.GeneratedDuckDbSql);
    }

    private static (CrossSourcePlan Plan, Dictionary<TableIdentifier, TableAccessDecision> Decisions) Plan(string sql, Dictionary<string, object?> parameters)
    {
        var text = GovernedSqlExecutionService.NormalizeClientParameters(sql, parameters, out _);
        var metadata = Engine.Analyze(text.AsMemory());
        var tables = metadata.ReferencedTables.Select(static target =>
        {
            var table = Metadata(target.FullName);
            return new ResolvedSourceTable(target, table.Identifier, table, table.Identifier.Domain);
        }).ToList();
        var decisions = tables.Select(static t => t.Metadata.Identifier).Distinct().ToDictionary(
            static id => id,
            static id => TableAccessDecision.Allowed(id, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true));
        var plan = new CrossSourcePlanner(Engine).Plan(
            text, metadata, tables, decisions, new CrossSourceOptions { Enabled = true }, new ClaimsPrincipal(new ClaimsIdentity("test")),
            parameters: parameters.Count == 0 ? null : FederatedParameterContract.Create(parameters));
        return (plan, decisions);
    }

    private static TableMetadata Metadata(string fullName)
    {
        var parts = fullName.Split('.');
        return new TableMetadata
        {
            Identifier = new TableIdentifier(parts[0], parts[1], parts[2]),
            Table = new Table
            {
                TableName = parts[2],
                SchemaName = parts[1],
                SourceName = parts[0],
                SourceType = (parts[0] == "ms" ? DatabaseDialect.SqlServer : DatabaseDialect.PostgreSql).ToString(),
                DataSourceType = DataSourceType.Sql,
                IsActive = true
            },
            Columns = Catalog[fullName].Select(static c => new TableColumn { ColumnName = c.Name, DataType = c.Type }).ToList()
        };
    }

    /// <summary>Reads one staging request like the staging engine: every catalog column exists, only the projected ones carry values.</summary>
    private void Stage(StagingTableRequest request)
    {
        using var command = _connection.CreateCommand();
        string read;
        if (request.Subtree is { } subtree)
        {
            Execute($"USE {subtree.SourceName}");
            read = subtree.Compiled.Sql;
            foreach (var parameter in subtree.Compiled.Parameters)
            {
                command.Parameters.Add(new DuckDBParameter(parameter.Value!));
            }
        }
        else
        {
            var columns = Catalog[request.Reference.FullName].Select(c =>
                request.Projection.Contains(c.Name, StringComparer.OrdinalIgnoreCase) ? c.Name : $"CAST(NULL AS {c.Type}) AS {c.Name}");
            read = $"SELECT {string.Join(", ", columns)} FROM {request.Reference.FullName}";
            var conditions = new List<string>();
            if (request.PushdownFilter is { } filter)
            {
                conditions.Add($"({filter.GetTrinoPredicate().Replace("@", "$", StringComparison.Ordinal)})");
                AddNamed(command, filter.Parameters);
            }

            if (request.KeySetPlan is { } keySet)
            {
                conditions.Add($"{keySet.DrivenKeyColumn} IN (SELECT {keySet.DrivingKeyColumn} FROM memory.main.{keySet.DrivingStagingName})");
            }

            read += conditions.Count == 0 ? string.Empty : " WHERE " + string.Join(" AND ", conditions);
        }

        command.CommandText = $"CREATE TABLE memory.main.{request.StagingName} AS {read}";
        command.ExecuteNonQuery();
        Execute("USE memory");
    }

    private static void AddNamed(DuckDBCommand command, IReadOnlyDictionary<string, object?> parameters)
    {
        foreach (var (name, value) in parameters)
        {
            command.Parameters.Add(new DuckDBParameter(name.TrimStart('@'), value!));
        }
    }

    private (List<string> Columns, List<string> Rows) Read(Action<DuckDBCommand> prepare)
    {
        using var command = _connection.CreateCommand();
        prepare(command);
        using DbDataReader reader = command.ExecuteReader();
        var columns = Enumerable.Range(0, reader.FieldCount).Select(reader.GetName).ToList();
        var rows = new List<string>();
        while (reader.Read())
        {
            rows.Add(string.Join('|', Enumerable.Range(0, reader.FieldCount).Select(i =>
                reader.IsDBNull(i) ? "NULL" : Convert.ToString(reader.GetValue(i), CultureInfo.InvariantCulture))));
        }

        rows.Sort(StringComparer.Ordinal);
        return (columns, rows);
    }

    private void Execute(string sql)
    {
        using var command = _connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }
}
