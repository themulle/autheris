namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Shouldly;
using Xunit;

/// <summary>The result columns of procedures carry the levels of the decision a call makes, and a list asks for all of them at once.</summary>
[Trait("Category", "Security")]
public sealed class McpProcedureColumnLevelTests
{
    private static readonly ClaimsPrincipal User = DiscoveryTestBuilder.User("S-1-5-21-USER");

    [Fact]
    public async Task List_makes_one_decision_per_result_table_and_reads_the_consents_once_at_most()
    {
        var pdp = Levels(ColumnAccessLevel.Mask, ColumnAccessLevel.Deny);
        var consents = new FakeDiscoveryConsentRepository();
        var catalog = Catalog(pdp, consents, Procedure("a", "orders"), Procedure("b", "orders"), Procedure("c", "returns"), Procedure("d", "missing"));

        var list = await catalog.ListDatasetsAsync(User, null, null, CancellationToken.None);

        list.Datasets.Where(d => d.Id.StartsWith("procedure:", StringComparison.Ordinal)).Select(d => (d.Id, d.ColumnCount)).ShouldBe(
            [("procedure:a", 2), ("procedure:b", 2), ("procedure:c", 2), ("procedure:d", 0)]);
        var asked = pdp.Requests.Where(r => r.Transport == AccessTransport.Procedure).ToList();
        asked.Select(r => (r.Object.Identifier.TableName, r.Operation)).ShouldBe([("orders", AccessOperation.Execute), ("returns", AccessOperation.Execute)]);
        consents.AllActiveReads.ShouldBeLessThanOrEqualTo(1);
    }

    [Theory]
    [InlineData(ColumnAccessLevel.Clear, "clear")]
    [InlineData(ColumnAccessLevel.Mask, "mask")]
    public async Task Description_takes_the_levels_of_the_decision_and_leaves_denied_columns_out(ColumnAccessLevel note, string label)
    {
        var description = await Catalog(Levels(note, ColumnAccessLevel.Deny), new FakeDiscoveryConsentRepository(), Procedure("a", "orders")).DescribeDatasetAsync(User, "procedure:a");

        description.Columns.Select(c => (c.Name, c.Access)).ShouldBe([("id", "clear"), ("note", label)]);
    }

    [Fact]
    public async Task Failing_decision_lists_no_column()
    {
        var pdp = new FakeAccessDecisionPoint(r => r.Transport == AccessTransport.Procedure ? throw new InvalidOperationException("down") : TableAccessDecision.Denied(r.Object.Identifier, "none"));

        (await Catalog(pdp, new FakeDiscoveryConsentRepository(), Procedure("a", "orders")).DescribeDatasetAsync(User, "procedure:a")).Columns.ShouldBeEmpty();
    }

    private static FakeAccessDecisionPoint Levels(ColumnAccessLevel note, ColumnAccessLevel hidden) => new(r => TableAccessDecision.Allowed(
        r.Object.Identifier,
        new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["id"] = ColumnAccessLevel.Clear, ["note"] = note, ["internal"] = hidden }));

    private static McpDatasetCatalog Catalog(FakeAccessDecisionPoint pdp, FakeDiscoveryConsentRepository consents, params RegisteredProcedure[] procedures)
    {
        var tables = new FakeDiscoveryTableRepository();
        tables.Tables.AddRange([Table("orders"), Table("returns")]);
        return new McpDatasetCatalog(
            tables, consents, new StubGatewayExecutionService(), new InMemoryAuditLogRepository(), pdp,
            procedureCatalog: new Procedures(procedures),
            discoveryService: DiscoveryTestBuilder.CreateService(tables: tables, pdp: pdp));
    }

    private static TableMetadata Table(string name) => new()
    {
        Identifier = new TableIdentifier("erp", "dbo", name),
        Table = new Table { Id = Guid.NewGuid(), SourceName = "erp", SchemaName = "dbo", TableName = name, DisplayName = name, DataSourceType = DataSourceType.Sql, IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "note", DataType = "text" }, new TableColumn { ColumnName = "internal", DataType = "text" }]
    };

    private static RegisteredProcedure Procedure(string name, string table) => new(
        ProcedureDefinitionParser.ParseYaml($"name: {name}\nprocedure: dbo.{name}\ndata_source: erp\nresult_table: dbo.{table}\noutputs:\n  - id\n", name, false, 60),
        ProcedureState.Active, null, null, null);

    private sealed class Procedures(RegisteredProcedure[] all) : IProcedureCatalog
    {
        public Task<IReadOnlyList<RegisteredProcedure>> ListVisibleAsync(ClaimsPrincipal user, CancellationToken ct) => Task.FromResult<IReadOnlyList<RegisteredProcedure>>(all);

        public Task<RegisteredProcedure?> FindVisibleAsync(string name, ClaimsPrincipal user, CancellationToken ct) => Task.FromResult(all.FirstOrDefault(p => p.Definition.Name == name));
    }
}
