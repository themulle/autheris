namespace Autheris.Tests.Unit.DataSources;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Relations;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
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

        var answer = await Probe(source).ProbeAsync(Table(), columns);

        answer.Status.ShouldBe(SourceColumnProbeStatus.Answered);
        columns.Except(answer.Known).ShouldBe(["c17", "c900"]);
        source.Statements.ShouldBeLessThan(50);
        source.Requests.ShouldAllBe(r => r.Keys.Count == 1 && r.Keys[0].Values[0] == null && r.RowPolicy == null);
    }

    [Fact]
    public async Task Names_that_are_no_identifiers_never_reach_the_source()
    {
        var source = new Source("id", "fine");

        var answer = await Probe(source).ProbeAsync(Table(), ["fine", "a\"b", "x; y", "", new string('n', 129)]);

        answer.Known.ShouldBe(["fine"]);
        source.Requests.SelectMany(r => r.ProjectedColumns).ShouldBe(["fine"]);
    }

    [Fact]
    public async Task Column_with_the_name_of_the_table_is_not_taken_as_known()
    {
        var source = new Source("id", "orders");

        (await Probe(source).ProbeAsync(Table(), ["orders"])).Status.ShouldBe(SourceColumnProbeStatus.Refused);
        source.Statements.ShouldBe(0);
    }

    [Fact]
    public async Task Table_that_differs_from_the_source_does_not_make_every_column_unknown()
    {
        (await Probe(new Source("other_key", "note")).ProbeAsync(Table(), ["note"])).Status.ShouldBe(SourceColumnProbeStatus.Refused);
    }

    [Theory]
    [InlineData("42P01", SourceColumnProbeStatus.Refused)]
    [InlineData("42501", SourceColumnProbeStatus.Refused)]
    [InlineData("08006", SourceColumnProbeStatus.Unavailable)]
    [InlineData("57014", SourceColumnProbeStatus.Unavailable)]
    public async Task Other_errors_are_no_answer(string sqlState, SourceColumnProbeStatus expected)
    {
        var answer = await Probe(new Source("id") { Failure = new SourceException(sqlState) }).ProbeAsync(Table(), ["note"]);

        answer.Status.ShouldBe(expected);
        answer.Known.ShouldBeEmpty();
    }

    [Fact]
    public async Task Table_without_a_sql_source_or_a_configured_connection_is_not_asked()
    {
        var source = new Source("id", "note");

        (await Probe(source).ProbeAsync(Table() with { Table = Table().Table with { DataSourceType = DataSourceType.HttpDeclarative } }, ["note"])).Status.ShouldBe(SourceColumnProbeStatus.NotSql);
        (await Probe(source).ProbeAsync(Table() with { Table = Table().Table with { SourceName = "elsewhere" } }, ["note"])).Status.ShouldBe(SourceColumnProbeStatus.Unavailable);
        source.Statements.ShouldBe(0);
    }

    private static SourceColumnProbe Probe(ICrossSourceRowReader source) => new(
        source,
        Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Connections = new Dictionary<string, DataSourceConnectionOptions> { ["sales"] = new() { Provider = "PostgreSql" } } }
        }),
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
        public SourceException? Failure { get; init; }

        public List<CrossSourceKeyReadRequest> Requests { get; } = [];

        public int Statements => Requests.Count;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ReadRowsByKeysAsync(CrossSourceKeyReadRequest request, CancellationToken ct = default)
        {
            Requests.Add(request);
            var failure = Failure ?? (request.ProjectedColumns.Concat(request.JoinKeyColumns).All(c => columns.Contains(c)) ? null : new SourceException("42703"));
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
