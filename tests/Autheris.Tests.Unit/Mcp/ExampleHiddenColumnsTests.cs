namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>An example never names a column the caller does not see, on every surface that serves examples (issue #2053).</summary>
[Trait("Category", "Security")]
public sealed class ExampleHiddenColumnsTests
{
    private const string Caller = "S-1-5-21-EXAMPLES";
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private static readonly TableIdentifier Payroll = new("hr", "dbo", "payroll");

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task Describe_WithDiscovery_LeavesOutExamplesNamingAWithheldColumn(bool hiddenFromDiscovery, bool mapped)
    {
        var fixture = new Fixture(ordersNoteHidden: hiddenFromDiscovery, noteDenied: !hiddenFromDiscovery);
        var catalog = fixture.Catalog(
            withDiscovery: true,
            mapped ? [Mapping(Orders, ["id", "amount"], [])] : [],
            new GoldenQueryDefinition("note", "sales", "orders", "Notes", "Plain", "SELECT id, internal_note FROM sales.dbo.orders"),
            new GoldenQueryDefinition("clear", "sales", "orders", "Amounts", "Plain", "SELECT id, amount FROM sales.dbo.orders"));

        var result = await catalog.DescribeDatasetAsync(DiscoveryTestBuilder.User(Caller), "sales.dbo.orders");

        result.Columns.Select(c => c.Name).ShouldBe(["id", "amount"]);
        result.Examples.Select(e => e.Title).ShouldBe(["Amounts"]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Describe_LeavesOutExamplesNamingAWithheldColumnOfARelationTarget(bool withDiscovery)
    {
        // The mapping of the target does not list the withheld column: only the catalog metadata knows it.
        const string query = "{ orders { id payroll { id } } }";
        var fixture = new Fixture(ordersNoteHidden: false, noteDenied: false);
        var catalog = fixture.Catalog(
            withDiscovery,
            [Mapping(Orders, ["id", "amount"], [new GraphQlRelationMapping("payroll", Payroll, IsList: false)]), Mapping(Payroll, ["id"], [])],
            new GoldenQueryDefinition("target", "sales", "orders", "Orders with salary_band", "Plain", query),
            new GoldenQueryDefinition("clear", "sales", "orders", "Orders with payroll", "Plain", query));

        var result = await catalog.DescribeDatasetAsync(DiscoveryTestBuilder.User(Caller), "sales.dbo.orders");

        result.Examples.Select(e => e.Title).ShouldBe(["Orders with payroll"]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SqlExample_IsCheckedAgainstEveryTableItReads(bool withDiscovery)
    {
        var fixture = new Fixture(ordersNoteHidden: false, noteDenied: false);

        var described = await fixture.Catalog(withDiscovery, [], JoinExamples).DescribeDatasetAsync(DiscoveryTestBuilder.User(Caller), "sales.dbo.orders");
        var resource = await new SemanticMcpCompiler(
                fixture.Tables, NullLogger<SemanticMcpCompiler>.Instance, Golden(JoinExamples), fixture.Consents, catalogVisibility: fixture.Visibility(), decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll())
            .ReadSemanticResourceAsync(DiscoveryTestBuilder.User(Caller), "examples://sales/orders");

        described.Examples.Select(e => e.Title).ShouldBe(["Clear join"]);
        var text = resource.ShouldNotBeNull().Text;
        text.ShouldContain("Clear join");
        text.ShouldNotContain("salary_band");
        text.ShouldNotContain("not_registered");
        text.ShouldNotContain("secrets");
        text.ShouldNotContain("FROM FROM");
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task Relations_ShowJoinColumnsOnlyWhenTheTargetColumnIsShownInDiscovery(bool withDiscovery, bool targetHidden)
    {
        var fixture = new Fixture(ordersNoteHidden: false, noteDenied: false, payrollIdHidden: targetHidden);
        var relation = new GraphQlRelationMapping("payroll", Payroll, IsList: false, ["id"], ["id"]);
        var catalog = fixture.Catalog(withDiscovery, [Mapping(Orders, ["id", "amount"], [relation]), Mapping(Payroll, ["salary_band"], [])]);

        var result = await catalog.DescribeDatasetAsync(DiscoveryTestBuilder.User(Caller), "sales.dbo.orders");

        var shown = result.GraphQl.ShouldNotBeNull().Relations.ShouldHaveSingleItem();
        (shown.Columns is null).ShouldBe(targetHidden);
    }

    [Fact]
    public async Task ExamplesResource_LeavesOutExamplesNamingAWithheldColumn()
    {
        var fixture = new Fixture(ordersNoteHidden: false, noteDenied: true);
        var golden = Golden(
            new GoldenQueryDefinition("note", "sales", "orders", "Notes", "Plain", "SELECT id, internal_note FROM sales.dbo.orders"),
            new GoldenQueryDefinition("clear", "sales", "orders", "Amounts", "Plain", "SELECT id, amount FROM sales.dbo.orders"));
        var compiler = new SemanticMcpCompiler(
            fixture.Tables, NullLogger<SemanticMcpCompiler>.Instance, golden, fixture.Consents, catalogVisibility: fixture.Visibility(), decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll());

        var resource = await compiler.ReadSemanticResourceAsync(DiscoveryTestBuilder.User(Caller), "examples://sales/orders");

        var text = resource.ShouldNotBeNull().Text;
        text.ShouldContain("Amounts");
        text.ShouldNotContain("internal_note");
    }

    /// <summary>One example that may be shown, and one each that names a withheld column of the joined table, reads an unknown or an invisible table or is no SQL.</summary>
    internal static readonly GoldenQueryDefinition[] JoinExamples =
    [
        new("join-clear", "sales", "orders", "Clear join", "Plain", "SELECT o.id, p.id FROM sales.dbo.orders o JOIN hr.dbo.payroll p ON p.id = o.id"),
        new("join-hidden", "sales", "orders", "Hidden join", "Plain", "SELECT o.id, p.salary_band FROM sales.dbo.orders o JOIN hr.dbo.payroll p ON p.id = o.id"),
        new("join-cte", "sales", "orders", "Hidden in a subquery", "Plain", "WITH p AS (SELECT id, salary_band AS b FROM hr.dbo.payroll) SELECT o.id FROM sales.dbo.orders o JOIN p ON p.id = o.id"),
        new("join-unknown", "sales", "orders", "Unknown table", "Plain", "SELECT o.id FROM sales.dbo.orders o JOIN hr.dbo.not_registered n ON n.id = o.id"),
        new("join-invisible", "sales", "orders", "Invisible table", "Plain", "SELECT o.id FROM sales.dbo.orders o JOIN hr.dbo.secrets s ON s.id = o.id"),
        new("broken", "sales", "orders", "Broken", "Plain", "SELECT id FROM FROM sales.dbo.orders")
    ];

    private static GoldenQueryService Golden(params GoldenQueryDefinition[] queries) => new(
        Options.Create(new GatewayOptions { GoldenQueries = new GoldenQueryOptions { InitialQueries = [.. queries] } }),
        NullLogger<GoldenQueryService>.Instance,
        new DemoDataSwitch(false));

    private static GraphQlTableMapping Mapping(TableIdentifier id, string[] columns, IReadOnlyList<GraphQlRelationMapping> relations) =>
        new(id, id.TableName, id.TableName, id.TableName + "_filter", id.TableName + "_order", columns.Select(c => new GraphQlColumnMapping(c, c, "String")).ToList(), relations);

    private sealed class Fixture
    {
        private readonly bool _noteDenied;

        public Fixture(bool ordersNoteHidden, bool noteDenied, bool payrollIdHidden = false)
        {
            _noteDenied = noteDenied;
            Tables.Tables.Add(DiscoveryTestBuilder.MakeTable("sales", "orders", columns: [("id", false, false), ("amount", false, false), ("internal_note", false, ordersNoteHidden)]));
            Tables.Tables.Add(DiscoveryTestBuilder.MakeTable("hr", "payroll", columns: [("id", false, payrollIdHidden), ("salary_band", false, false)]));
            Tables.Tables.Add(DiscoveryTestBuilder.MakeTable("hr", "secrets"));
            Consents.Active.Add(Grant(Orders, noteDenied ? ["id", "amount"] : ["id", "amount", "internal_note"]));
            Consents.Active.Add(Grant(Payroll, ["id"]));
        }

        public FakeDiscoveryTableRepository Tables { get; } = new();

        public FakeDiscoveryConsentRepository Consents { get; } = new();

        public CatalogVisibilityService Visibility() => new(Tables, Consents, Options.Create(new GatewayOptions()));

        public McpDatasetCatalog Catalog(bool withDiscovery, IReadOnlyList<GraphQlTableMapping> mappings, params GoldenQueryDefinition[] queries)
        {
            var options = new GatewayOptions();
            var pdp = new FakeAccessDecisionPoint(r => TableAccessDecision.Allowed(
                r.Object.Identifier,
                r.Object.Columns.ToDictionary(
                    c => c.ColumnName,
                    c => _noteDenied && c.ColumnName == "internal_note" ? ColumnAccessLevel.Deny : ColumnAccessLevel.Clear,
                    StringComparer.OrdinalIgnoreCase)));
            return new McpDatasetCatalog(
                Tables, Consents, InertDependency.Of<IGatewayExecutionService>(), Golden(queries), Options.Create(options),
                new MappingCatalogMap(mappings.ToDictionary(m => m.Table)),
                visibilityService: Visibility(),
                discoveryService: withDiscovery ? DiscoveryTestBuilder.CreateService(Tables, pdp, Consents) : null,
                switches: ReadPathSwitches.From(options));
        }

        private static Consent Grant(TableIdentifier id, string[] columns) => new()
        {
            Id = Guid.NewGuid(),
            GranteeSid = new Sid(Caller),
            TableIdentifier = id,
            Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = columns.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList()
        };
    }

    private sealed class MappingCatalogMap(IReadOnlyDictionary<TableIdentifier, GraphQlTableMapping> map) : IGraphQlCatalogMap
    {
        public Task<GraphQlTableMapping?> GetTableAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(map.GetValueOrDefault(table));

        public Task<string?> GetRootFieldAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(map.GetValueOrDefault(table)?.QueryField);

        public Task<TableIdentifier?> ResolveRootFieldAsync(string field, CancellationToken ct = default) => Task.FromResult<TableIdentifier?>(null);

        public Task<IReadOnlyList<TableIdentifier>?> ResolveDocumentTablesAsync(string document, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableIdentifier>?>(null);
    }
}
