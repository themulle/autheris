namespace Autheris.Tests.Unit.DataSources;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Governance.Provisioning;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.Databricks.Provisioning;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>The probe answers only what the source said: an unknown column, no answer and a refused question are three different things.</summary>
[Trait("Category", "Security")]
public sealed class SourceColumnProbeTests
{
    [Fact]
    public async Task Known_and_unknown_columns_are_told_apart_with_few_statements()
    {
        var columns = Enumerable.Range(0, 1000).Select(i => $"c{i}").ToList();
        var source = new Source(["id", .. columns.Where(c => c is not ("c17" or "c900"))]);

        var answer = await Probe(source).ProbeAsync(Table(), columns, new());

        answer.Status.ShouldBe(SourceColumnProbeStatus.Answered);
        columns.Except(answer.Known).ShouldBe(["c17", "c900"]);
        source.Statements.ShouldBeLessThan(50);
        source.Requests.ShouldAllBe(r => r.ColumnsOnly && r.Keys.Count == 0 && r.RowPolicy == null);
    }

    [Fact]
    public async Task Names_that_are_no_identifiers_never_reach_the_source()
    {
        var source = new Source("id", "fine");

        var answer = await Probe(source).ProbeAsync(Table(), ["fine", "a\"b", "x; y", "", new string('n', 129)], new());

        answer.Known.ShouldBe(["fine"]);
        source.Requests.SelectMany(r => r.ProjectedColumns).ShouldBe(["fine"]);
    }

    [Fact]
    public async Task Column_with_the_name_of_the_table_is_not_taken_as_known()
    {
        var source = new Source("id", "orders");

        (await Probe(source).ProbeAsync(Table(), ["orders"], new())).Status.ShouldBe(SourceColumnProbeStatus.Refused);
        source.Statements.ShouldBe(0);
    }

    [Fact]
    public async Task Table_that_differs_from_the_source_does_not_make_every_column_unknown()
    {
        (await Probe(new Source("other_key", "note")).ProbeAsync(Table(), ["note"], new())).Status.ShouldBe(SourceColumnProbeStatus.Refused);
    }

    [Theory]
    [InlineData("42P01", SourceColumnProbeStatus.Refused)]
    [InlineData("42501", SourceColumnProbeStatus.Refused)]
    [InlineData("08006", SourceColumnProbeStatus.Unavailable)]
    [InlineData("57014", SourceColumnProbeStatus.TimedOut)]
    public async Task Other_errors_are_no_answer(string sqlState, SourceColumnProbeStatus expected)
    {
        var answer = await Probe(new Source("id") { Failure = new SourceException(sqlState) }).ProbeAsync(Table(), ["note"], new());

        answer.Status.ShouldBe(expected);
        answer.Known.ShouldBeEmpty();
    }

    [Fact]
    public async Task Table_without_a_sql_source_or_a_configured_connection_is_not_asked()
    {
        var source = new Source("id", "note");

        (await Probe(source).ProbeAsync(Table() with { Table = Table().Table with { DataSourceType = DataSourceType.HttpDeclarative } }, ["note"], new())).Status.ShouldBe(SourceColumnProbeStatus.NotSql);
        (await Probe(source).ProbeAsync(Table() with { Table = Table().Table with { SourceName = "elsewhere" } }, ["note"], new())).Status.ShouldBe(SourceColumnProbeStatus.Unavailable);
        source.Statements.ShouldBe(0);
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    [InlineData("Oracle")]
    [InlineData("Databricks")]
    public void Question_has_a_constant_false_condition_and_no_value(string sourceType)
    {
        var table = Table() with { Table = Table().Table with { SourceType = sourceType } };

        var (sql, parameters) = GovernedCrossSourceRowReader.BuildStatement(
            new CrossSourceKeyReadRequest(table with { Columns = [.. table.Columns, new TableColumn { ColumnName = "note" }] }, ["id"], ["note"], [], null) { ColumnsOnly = true });

        sql.ShouldEndWith(" WHERE (1 = 0)");
        sql.ShouldContain("note");
        parameters.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Delegated_table_is_not_asked(bool byTable, bool byConnection)
    {
        var source = new Source("id", "note");
        var mode = byConnection ? EnforcementMode.Delegated : EnforcementMode.AutherisEnforced;
        var table = Table() with { Table = Table().Table with { EnforcementMode = byTable ? EnforcementMode.Delegated : EnforcementMode.AutherisEnforced } };

        (await Probe(source, new() { Provider = "PostgreSql", EnforcementMode = mode }).ProbeAsync(table, ["note"], new())).Status.ShouldBe(SourceColumnProbeStatus.Delegated);
        source.Statements.ShouldBe(0);
    }

    [Theory]
    [InlineData(UcLedgerState.Applied, DatabricksProvisioningMode.Enforce, SourceColumnProbeStatus.GrantedInUnityCatalog)]
    [InlineData(UcLedgerState.Pending, DatabricksProvisioningMode.Enforce, SourceColumnProbeStatus.GrantedInUnityCatalog)]
    [InlineData(UcLedgerState.RevokePending, DatabricksProvisioningMode.Enforce, SourceColumnProbeStatus.Answered)]
    [InlineData(UcLedgerState.Applied, DatabricksProvisioningMode.Off, SourceColumnProbeStatus.Answered)]
    public async Task Table_that_autheris_granted_in_unity_catalog_is_not_asked(UcLedgerState state, DatabricksProvisioningMode mode, SourceColumnProbeStatus expected)
    {
        var store = new FakeUcStore();
        var entry = new UcLedgerEntry { DataSource = "sales", SecurableType = UcSecurableType.Table, FullName = "main.dbo.orders", Principal = "readers", PrincipalExternalId = "1", Privilege = "SELECT", State = state };
        store.Ledger[("sales", entry.Key)] = entry;
        var probe = Probe(new Source("id", "note"), new() { Provider = "Databricks", Databricks = new() { Catalog = "Main", Provisioning = new() { Mode = mode } } }, store);
        var table = Table() with { Identifier = new TableIdentifier("Sales", "Dbo", "Orders"), Table = Table().Table with { SourceType = "Databricks" } };
        var run = new SourceColumnProbeRun();

        (await probe.ProbeAsync(table, ["note"], run)).Status.ShouldBe(expected);
        (await probe.ProbeAsync(table, ["note"], run, evenIfGranted: true)).Known.ShouldBe(["note"]);

        // Another table of the same source is asked as always.
        var other = table with { Identifier = new TableIdentifier("sales", "dbo", "returns") };
        (await probe.ProbeAsync(other, ["note"], run)).Known.ShouldBe(["note"]);
    }

    [Fact]
    public async Task Timeout_skips_the_table_and_several_in_a_row_the_source()
    {
        var source = new Source("id", "note") { Failure = new SourceException("57014") };
        var probe = Probe(source);
        var run = new SourceColumnProbeRun();

        (await probe.ProbeAsync(Table(), ["note"], run)).Status.ShouldBe(SourceColumnProbeStatus.TimedOut);
        source.Failure = null;
        (await probe.ProbeAsync(Table(), ["note"], run)).Known.ShouldBe(["note"]);

        source.Failure = new SourceException("57014");
        for (var i = 0; i < SourceColumnProbeRun.MaxTimeoutsInARow; i++)
        {
            (await probe.ProbeAsync(Table(), ["note"], run)).Status.ShouldBe(SourceColumnProbeStatus.TimedOut);
        }

        var asked = source.Statements;
        (await probe.ProbeAsync(Table(), ["note"], run)).Status.ShouldBe(SourceColumnProbeStatus.Unavailable);
        source.Statements.ShouldBe(asked);
    }

    [Fact]
    public async Task Source_that_cannot_be_reached_is_asked_once_per_run()
    {
        var source = new Source("id", "note") { Failure = new SourceException("08006") };
        var run = new SourceColumnProbeRun();

        (await Probe(source).ProbeAsync(Table(), ["note"], run)).Status.ShouldBe(SourceColumnProbeStatus.Unavailable);
        (await Probe(source).ProbeAsync(Table(), ["note"], run)).Status.ShouldBe(SourceColumnProbeStatus.Unavailable);

        source.Statements.ShouldBe(1);
    }

    [Fact]
    public async Task Statements_are_limited_per_table_and_over_all_tables()
    {
        var source = new Source("id", "fine");
        var run = new SourceColumnProbeRun();
        List<string> columns = ["fine", .. Enumerable.Range(0, 900).Select(i => $"c{i}")];

        for (var table = 1; table * SourceColumnProbeRun.MaxStatementsPerTable <= SourceColumnProbeRun.MaxStatements; table++)
        {
            var answer = await Probe(source).ProbeAsync(Table(), columns, run);
            (answer.Status, source.Statements).ShouldBe((SourceColumnProbeStatus.LimitReached, table * SourceColumnProbeRun.MaxStatementsPerTable));
            answer.Known.ShouldBe(["fine"]);
        }

        (await Probe(source).ProbeAsync(Table(), ["fine"], run)).Status.ShouldBe(SourceColumnProbeStatus.LimitReached);
        source.Statements.ShouldBe(SourceColumnProbeRun.MaxStatements);
        (await Probe(source).ProbeAsync(Table(), ["fine"], new())).Known.ShouldBe(["fine"]);
    }

    [Fact]
    public async Task Column_without_permission_does_not_hide_the_others()
    {
        var source = new Source("id", "a", "b", "salary") { Forbidden = ["salary"] };

        var answer = await Probe(source).ProbeAsync(Table(), ["a", "salary", "b", "missing"], new());

        answer.Status.ShouldBe(SourceColumnProbeStatus.Answered);
        answer.Known.ShouldBe(["a", "b"], ignoreOrder: true);
        answer.Refused.ShouldBe(["salary"]);
    }

    [Fact]
    public async Task Table_without_permission_costs_two_statements()
    {
        var source = new Source("id") { Failure = new SourceException("42501") };

        (await Probe(source).ProbeAsync(Table(), [.. Enumerable.Range(0, 500).Select(i => $"c{i}")], new())).Status.ShouldBe(SourceColumnProbeStatus.Refused);

        source.Statements.ShouldBe(2);
    }

    private static SourceColumnProbe Probe(ICrossSourceRowReader source, DataSourceConnectionOptions? connection = null, IUcProvisioningStore? provisioning = null) => new(
        source,
        Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Connections = new Dictionary<string, DataSourceConnectionOptions> { ["sales"] = connection ?? new() { Provider = "PostgreSql" } } }
        }),
        provisioning ?? UnavailableUcProvisioningStore.Instance,
        NullLogger<SourceColumnProbe>.Instance);

    private static TableMetadata Table() => new()
    {
        Identifier = new TableIdentifier("sales", "dbo", "orders"),
        Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "orders", SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql },
        Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }]
    };

    /// <summary>A PostgreSQL source with the given columns.</summary>
    private sealed class Source(params string[] columns) : ICrossSourceRowReader
    {
        public SourceException? Failure { get; set; }

        /// <summary>Columns that exist but that the login of the connection may not read.</summary>
        public IReadOnlyList<string> Forbidden { get; init; } = [];

        public List<CrossSourceKeyReadRequest> Requests { get; } = [];

        public int Statements => Requests.Count;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ReadRowsByKeysAsync(CrossSourceKeyReadRequest request, CancellationToken ct = default)
        {
            Requests.Add(request);
            var asked = request.ProjectedColumns.Concat(request.JoinKeyColumns).ToList();
            var failure = Failure ?? (!asked.TrueForAll(c => columns.Contains(c)) ? new SourceException("42703") : asked.Exists(c => Forbidden.Contains(c)) ? new SourceException("42501") : null);
            return failure is null
                ? Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>([])
                : Task.FromException<IReadOnlyList<IReadOnlyDictionary<string, object?>>>(failure);
        }
    }

    private sealed class SourceException(string sqlState) : DbException("refused")
    {
        public override string SqlState => sqlState;
    }
}
