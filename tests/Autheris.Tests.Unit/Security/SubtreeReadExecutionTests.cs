namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Tests.Common.Fakes;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Federation.Subtrees;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using Xunit;

/// <summary>The pushed-down same-source subtree read: source, row limit, truncation, column types and dialect.</summary>
[Trait("Category", "Security")]
public sealed class SubtreeReadExecutionTests
{
    private static readonly FastSqlEngine Engine = new();

    private static TableMetadata Table(string domain, string schema, string table, DatabaseDialect dialect, params (string Name, string Type)[] columns) => new()
    {
        Identifier = new TableIdentifier(domain, schema, table),
        Table = new Table { TableName = table, SchemaName = schema, SourceType = dialect.ToString(), DataSourceType = DataSourceType.Sql, SourceName = domain, IsActive = true },
        Columns = columns.Select(c => new TableColumn { ColumnName = c.Name, DataType = c.Type }).ToList()
    };

    private static TableAccessDecision Open(TableMetadata m) =>
        TableAccessDecision.Allowed(m.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

    private const string Sql =
        "SELECT o.amount, i.qty, s.tracking FROM pg.public.orders o " +
        "JOIN pg.public.items i ON o.id = i.order_id " +
        "JOIN other.dbo.shipments s ON o.shipment_id = s.id";

    private static (SqlQueryMetadata Metadata, List<ResolvedSourceTable> Tables, Dictionary<TableIdentifier, TableAccessDecision> Decisions) Setup(DatabaseDialect pgDialect)
    {
        var metadata = Engine.Analyze(Sql.AsMemory());
        var orders = Table("pg", "public", "orders", pgDialect, ("id", "bigint"), ("shipment_id", "bigint"), ("amount", "decimal"));
        var items = Table("pg", "public", "items", pgDialect, ("order_id", "bigint"), ("qty", "integer"));
        var ship = Table("other", "dbo", "shipments", DatabaseDialect.PostgreSql, ("id", "bigint"), ("tracking", "varchar"));
        var tables = new List<ResolvedSourceTable>
        {
            new(metadata.ReferencedTables[0], orders.Identifier, orders, "pg"),
            new(metadata.ReferencedTables[1], items.Identifier, items, "pg"),
            new(metadata.ReferencedTables[2], ship.Identifier, ship, "other")
        };
        var decisions = tables.ToDictionary(t => t.Metadata.Identifier, t => Open(t.Metadata));
        return (metadata, tables, decisions);
    }

    private static SubtreeExecutionPlan Subtree()
    {
        var (_, tables, decisions) = Setup(DatabaseDialect.PostgreSql);
        return Autheris.Tests.Unit.TestDoubles.SubtreePlans.Request(Engine, Sql, tables, decisions).Subtree!;
    }

    private static DataSourceExecutionContext Context(SubtreeExecutionPlan plan, int limit) =>
        new(
            SourceName: plan.SourceName,
            Metadata: plan.SyntheticMetadata,
            Principal: Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User,
            AccessDecision: Open(plan.SyntheticMetadata),
            Arguments: new Dictionary<string, object?>(),
            RequestedFields: plan.ProjectedColumns,
            Limit: limit,
            Offset: 0,
            Items: new Dictionary<string, object?> { ["SubtreePlan"] = plan });

    private static StubGovernedSqlExecutionService Governed(GovernedSqlResult result) =>
        new() { OnBuffered = (_, _, _) => Task.FromResult(result) };

    [Fact]
    public async Task Subtree_read_names_its_source_and_bounds_the_rows_by_the_staging_limit()
    {
        var plan = Subtree();
        var governed = Governed(new GovernedSqlResult("", [], [], 0, 0));
        var executor = new SqlTableReadExecutor(new GovernedTableReadPlanner(), () => governed);

        await executor.ExecuteAsync(Context(plan, 5001));

        var request = governed.Requests.Single();
        request.DataSourceName.ShouldBe("pg");
        request.RowLimit.ShouldNotBeNull();
        request.RowLimit!.DefaultMaxRows.ShouldBe(5001);
        request.RowLimit.MaxAllowedRows.ShouldBe(5001);
    }

    [Fact]
    public async Task Subtree_read_fails_closed_when_the_rows_were_cut_below_the_limit()
    {
        var plan = Subtree();
        var governed = Governed(new GovernedSqlResult("", [], [new Dictionary<string, object?> { ["amount"] = 1m }], 1, 0, Truncated: true));
        var executor = new SqlTableReadExecutor(new GovernedTableReadPlanner(), () => governed);

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => executor.ExecuteAsync(Context(plan, 5001)));
        ex.ErrorCode.ShouldBe("ROW_LIMIT_EXCEEDED");
    }

    [Fact]
    public void Subtree_metadata_keeps_the_source_column_types()
    {
        var plan = Subtree();

        var types = plan.SyntheticMetadata.Columns.ToDictionary(c => c.ColumnName, c => c.DataType, StringComparer.OrdinalIgnoreCase);
        types["amount"].ShouldBe("decimal");
        types["qty"].ShouldBe("integer");
    }

    [Fact]
    public void Same_source_tables_of_a_dialect_the_pipeline_does_not_parse_are_staged_separately()
    {
        var (metadata, tables, decisions) = Setup(DatabaseDialect.SqlServer);
        SubtreeCompiler.IsPushdownDialect(tables[0]).ShouldBeFalse();
        var plan = new CrossSourcePlanner(Engine).Plan(
            Sql, metadata, tables, decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User);

        plan.StagingRequests.ShouldAllBe(r => r.Subtree == null);
        plan.StagingRequests.Count.ShouldBe(3);
    }
}
