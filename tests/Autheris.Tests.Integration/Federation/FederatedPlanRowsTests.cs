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
        ["pg.public.orders_v2"] = [("id", "integer"), ("sale_id", "integer")],
        ["ms.dbo.sales"] = [("id", "integer"), ("amount", "integer")],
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
            CREATE TABLE pg.public.orders_v2 (id INTEGER, sale_id INTEGER);
            CREATE TABLE ms.dbo.sales (id INTEGER, amount INTEGER);
            INSERT INTO pg.public.orders_v2 VALUES (1, 5), (2, 4), (9, NULL);
            INSERT INTO ms.dbo.sales VALUES (1, 100), (3, 300), (NULL, 1);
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
    [InlineData("SELECT s.id, o.qty FROM pg.public.regions r RIGHT JOIN pg.public.sales s ON s.region_id = r.id LEFT JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE r.name IS NULL")]
    [InlineData("SELECT s.id, o.qty FROM pg.public.regions r RIGHT JOIN pg.public.sales s ON s.region_id = r.id LEFT JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE r.name = 'EU'")]
    [InlineData("SELECT s.id, r.id, o.qty FROM pg.public.regions r FULL JOIN pg.public.sales s ON s.region_id = r.id LEFT JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE r.name IS NULL OR r.name <> 'EU'")]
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

    // An alias that equals the name of another table selects its own table, in every clause and scope.
    [Theory]
    [InlineData("SELECT orders.id, legacy.qty FROM pg.public.orders_v2 orders JOIN ms.dbo.orders legacy ON legacy.id = orders.id")]
    [InlineData("SELECT orders.sale_id, legacy.qty FROM ms.dbo.orders legacy JOIN pg.public.orders_v2 orders ON legacy.id = orders.id WHERE orders.id < 3")]
    [InlineData("SELECT regions.id, r.name, o.qty FROM pg.public.sales regions JOIN pg.public.regions r ON r.id = regions.region_id JOIN ms.dbo.orders o ON o.sale_id = regions.id WHERE regions.id > 1")]
    [InlineData("SELECT r.id, (SELECT count(*) FROM ms.dbo.orders regions WHERE regions.id > 2) AS n FROM pg.public.regions r")]
    [InlineData("SELECT sales.id, o.qty FROM (SELECT s.id, coalesce(s.name, 'none') AS name FROM pg.public.sales s) sales JOIN ms.dbo.orders o ON o.sale_id = sales.id WHERE sales.name <> 'b'")]
    [InlineData("SELECT regions.sale_id FROM (SELECT o.sale_id, o.id FROM ms.dbo.orders o) regions JOIN pg.public.regions r ON r.id = regions.id WHERE regions.id = 1")]
    [InlineData("WITH regions AS (SELECT o.id, o.qty FROM ms.dbo.orders o) SELECT regions.qty, r.name FROM regions JOIN pg.public.regions r ON r.id = regions.id WHERE regions.id > 1")]
    [InlineData("WITH s0 AS (SELECT o.id FROM ms.dbo.orders o WHERE o.qty > 8) SELECT s0.id, s.amount FROM s0 JOIN pg.public.sales s ON s.id = s0.id")]
    [InlineData("WITH x AS (SELECT r.id FROM pg.public.regions r) SELECT o.id FROM x o JOIN pg.public.sales s ON s.id = o.id WHERE o.id = 1 AND EXISTS (SELECT 1 FROM ms.dbo.orders o WHERE o.id = 2)")]
    [InlineData("SELECT orders.status, count(*) AS n FROM ms.dbo.orders orders JOIN pg.public.sales s0 ON s0.id = orders.sale_id GROUP BY orders.status HAVING max(orders.qty) > 8 ORDER BY orders.status")]
    [InlineData("SELECT s1.id, s0.qty FROM pg.public.sales s1 JOIN ms.dbo.orders s0 ON s0.sale_id = s1.id ORDER BY s0.qty DESC")]
    [InlineData("SELECT orders.* FROM pg.public.orders_v2 orders JOIN ms.dbo.orders o ON o.id = orders.id")]
    // Names without an alias, also where two tables end in the same name.
    [InlineData("SELECT sales.id, orders.qty FROM pg.public.sales JOIN ms.dbo.orders ON orders.sale_id = sales.id WHERE sales.amount > 5")]
    [InlineData("SELECT public.sales.name, ms.dbo.orders.qty FROM pg.public.sales JOIN ms.dbo.orders ON ms.dbo.orders.sale_id = public.sales.id ORDER BY pg.public.sales.name")]
    [InlineData("SELECT pg.public.sales.amount, ms.dbo.sales.amount FROM pg.public.sales JOIN ms.dbo.sales ON pg.public.sales.id = ms.dbo.sales.id")]
    [InlineData("SELECT sales.id, b.amount FROM pg.public.sales JOIN ms.dbo.sales b ON sales.id = b.id")]
    [InlineData("SELECT o.id FROM ms.dbo.orders o JOIN pg.public.regions ON public.regions.id = o.id WHERE public.regions.id IN (SELECT regions.id FROM ms.dbo.orders regions WHERE regions.qty = public.regions.id + 6)")]
    [InlineData("SELECT sales.id FROM pg.public.sales JOIN ms.dbo.orders ON orders.sale_id = sales.id WHERE EXISTS (SELECT 1 FROM ms.dbo.sales WHERE sales.id = 1 AND pg.public.sales.id < 3)")]
    [InlineData("SELECT orders.id FROM ms.dbo.orders JOIN pg.public.sales s ON s.id = orders.sale_id WHERE EXISTS (SELECT 1 FROM pg.public.regions orders WHERE orders.id = orders.sale_id)")]
    [InlineData("SELECT s.id FROM pg.public.sales s JOIN ms.dbo.orders ON ms.dbo.orders.sale_id = s.id WHERE NOT EXISTS (SELECT 1 FROM ms.dbo.orders o WHERE o.sale_id = ms.dbo.orders.id + 1)")]
    // The same table with the same alias in two scopes is one staged table, read whole.
    [InlineData("SELECT s.id, o.qty FROM pg.public.sales s JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE s.amount > 10 AND s.region_id IN (SELECT s.region_id FROM pg.public.sales s WHERE s.amount < 10)")]
    [InlineData("SELECT s.id, r.name FROM pg.public.sales s JOIN pg.public.regions r USING (id) JOIN ms.dbo.orders o ON o.sale_id = s.id")]
    public void Plan_ResolvesNamesByScope(string sql) => AssertSameRows(sql, []);

    // Reading a table by the keys of another one never changes the rows: outer joins, anti joins, NULL keys and chains, in both table orders.
    [Theory]
    [InlineData("SELECT s.id, o.qty FROM pg.public.sales s JOIN pg.public.regions r ON s.region_id = r.id JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE r.name = 'EU'", "sales,orders")]
    [InlineData("SELECT s.id, o.qty FROM ms.dbo.orders o JOIN pg.public.sales s ON o.sale_id = s.id JOIN pg.public.regions r ON s.region_id = r.id WHERE r.name = 'EU'", "sales,orders")]
    [InlineData("SELECT s.id, o.id FROM pg.public.sales s JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE o.qty = 9", "sales")]
    [InlineData("SELECT s.id, o.id FROM ms.dbo.orders o JOIN pg.public.sales s ON o.sale_id = s.id WHERE o.qty = 9", "sales")]
    [InlineData("SELECT s.id, r.name FROM pg.public.sales s, pg.public.regions r, ms.dbo.orders o WHERE s.region_id = r.id AND o.sale_id = s.id AND r.id = 1", "sales,orders")]
    [InlineData("SELECT s.id, r.name, o.qty FROM pg.public.sales s LEFT JOIN pg.public.regions r ON s.region_id = r.id AND r.name = 'EU' LEFT JOIN ms.dbo.orders o ON o.sale_id = s.id", "")]
    [InlineData("SELECT s.id, r.name, o.qty FROM pg.public.regions r RIGHT JOIN pg.public.sales s ON s.region_id = r.id AND r.name = 'EU' LEFT JOIN ms.dbo.orders o ON o.sale_id = s.id", "")]
    [InlineData("SELECT s.id, r.id, o.id FROM pg.public.sales s FULL JOIN pg.public.regions r ON s.region_id = r.id AND r.id = 1 LEFT JOIN ms.dbo.orders o ON o.sale_id = s.id", "")]
    [InlineData("SELECT s.id, o.id FROM pg.public.sales s LEFT JOIN ms.dbo.orders o ON o.sale_id = s.id WHERE s.region_id = 1 AND o.id IS NULL", "", false)]
    [InlineData("SELECT s.id, p.name FROM pg.public.sales s LEFT JOIN ms.dbo.orders o ON o.sale_id = s.id JOIN pg.public.products p ON p.id = o.product_id WHERE p.name = 'p10'", "orders")]
    [InlineData("SELECT s.id FROM pg.public.sales s WHERE s.amount > 10 AND NOT EXISTS (SELECT 1 FROM ms.dbo.orders o WHERE o.sale_id = s.id)", "")]
    [InlineData("SELECT s.id FROM pg.public.sales s WHERE s.amount > 10 AND s.id NOT IN (SELECT o.sale_id FROM ms.dbo.orders o WHERE o.sale_id IS NOT NULL)", "")]
    [InlineData("SELECT o.id, b.amount FROM ms.dbo.orders o JOIN pg.public.sales s ON o.sale_id = s.id JOIN ms.dbo.sales b ON b.id = s.id WHERE b.amount >= 1", "sales,orders")]
    public void Plan_ReducedByKeys_ReturnsTheRowsOfTheStatement(string sql, string reduced, bool rows = true)
    {
        AssertSameRows(sql, [], expectRows: rows);

        var (plan, _) = Plan(sql, []);
        plan.StagingRequests.Where(static r => r.KeySetPlan is not null).Select(static r => r.Metadata.Identifier.TableName)
            .ShouldBe(reduced.Split(',', StringSplitOptions.RemoveEmptyEntries), ignoreOrder: true);
    }

    [Theory]
    [InlineData("SELECT s.region_id, o.id FROM pg.public.sales s NATURAL JOIN pg.public.products p JOIN ms.dbo.orders o ON o.sale_id = s.region_id")]
    [InlineData("SELECT o.id FROM ms.dbo.orders o WHERE o.id IN (SELECT s.id FROM pg.public.sales s NATURAL JOIN pg.public.products p)")]
    public void NaturalJoin_IsRefusedWithAWayOut(string sql) =>
        Should.Throw<WebSqlStatementShapeException>(() => Plan(sql, [])).Hint.ShouldContain("Name the join columns with ON or USING");

    [Fact]
    public void AmbiguousQualifier_IsRefused() =>
        Should.Throw<WebSqlStatementShapeException>(() => Plan("SELECT sales.id FROM pg.public.sales JOIN ms.dbo.sales ON pg.public.sales.id = ms.dbo.sales.id", []))
            .Hint.ShouldContain("different aliases");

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

    private void AssertSameRows(string sql, Dictionary<string, object?> parameters, bool expectRows = true)
    {
        var expected = Read(command =>
        {
            command.CommandText = sql.Replace("@", "$", StringComparison.Ordinal);
            AddNamed(command, parameters);
        });
        (expected.Rows.Count > 0).ShouldBe(expectRows);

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
        var columns = Catalog[request.Reference.FullName].Select(c =>
            request.Projection.Contains(c.Name, StringComparer.OrdinalIgnoreCase) ? c.Name : $"CAST(NULL AS {c.Type}) AS {c.Name}");
        var read = $"SELECT {string.Join(", ", columns)} FROM {request.Reference.FullName}";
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
