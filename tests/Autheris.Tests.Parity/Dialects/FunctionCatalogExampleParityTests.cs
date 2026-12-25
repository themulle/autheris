using Autheris.Application.Sql;
using Autheris.Tests.Parity.Infrastructure;
using Autheris.Tests.Parity.Robin;
using Autheris.Tests.Parity.Seed;
using TrinoSqlEngine;
using TrinoSqlEngine.Functions;

namespace Autheris.Tests.Parity.Dialects;

/// <summary>
/// Every documented example of the function catalog runs against real hosts: each core example on PostgreSQL and SQL Server and in one
/// federated statement, each source example on a listed dialect that has a parity host. Examples use the placeholder columns
/// <c>x</c>, <c>name</c>, <c>amount</c> and <c>created_at</c>, mapped onto <c>parity_sales</c> by a derived table.
/// </summary>
public static class FunctionCatalogExamples
{
    private const string Mapped = "SELECT qty AS x, product AS name, amount AS amount, sold_at AS created_at FROM " + ParitySeed.SalesTable;

    private const string MappedFederated =
        "SELECT a.qty AS x, a.product AS name, a.amount AS amount, a.sold_at AS created_at " +
        "FROM default.public.parity_sales a JOIN second.public.parity_sales b ON a.id = b.id";

    private static readonly IReadOnlyList<TargetSqlDialect> Admitted = SqlDialectMapper.AdmittedDialects
        .Select(d => SqlDialectMapper.TryToTargetDialect(d, out var t) ? (TargetSqlDialect?)t : null)
        .Where(static t => t.HasValue)
        .Select(static t => t!.Value)
        .Distinct()
        .ToArray();

    public static string SingleSourceSql(string example) => $"SELECT {example} AS v FROM ({Mapped}) t";

    public static string FederatedSql(string example) => $"SELECT {example} AS v FROM ({MappedFederated}) t";

    public static IEnumerable<object[]> CoreNames() =>
        SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.CoreOnly(), Admitted, null, timeZoneConversionAvailable: false).Functions
            .Where(static f => f.Scope == SqlFunctionScope.Core && f.Example is not null)
            .Select(static f => new object[] { f.Name });

    public static IEnumerable<object[]> SourceNames(TargetSqlDialect dialect) =>
        SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.SingleSource(dialect), Admitted, null, timeZoneConversionAvailable: false).Functions
            .Where(static f => f.Scope == SqlFunctionScope.Source && !f.Instance && f.Example is not null)
            .Select(static f => new object[] { f.Name });

    public static IEnumerable<object[]> PostgresSourceNames() => SourceNames(TargetSqlDialect.PostgreSql);

    public static IEnumerable<object[]> SqlServerSourceNames() => SourceNames(TargetSqlDialect.SqlServer);

    public static string ExampleOf(string name) => SqlFunctionCatalog.Functions[name].Example!;

    /// <summary>The example a single source of <paramref name="dialect"/> lists (its dialect variant when the catalog has one).</summary>
    public static string ExampleOf(string name, TargetSqlDialect dialect) => SqlFunctionCatalog.Functions[name].For(dialect).Example!;

    public static async Task RunAsync(IParityHost host, string sql)
    {
        var result = await new RobinClient(host).WebSqlAsync(sql);
        result.Ok();
    }
}

/// <summary>Core and PostgreSQL source examples against the PostgreSQL container host.</summary>
[Trait("Category", "Parity")]
[Trait("Dialect", "Container")]
[Collection(ParityPostgresCollection.Name)]
public sealed class FunctionCatalogExamplePostgresParityTests(ParityPostgresHostFixture host) : ParityTestBase
{
    [ParityTheory]
    [MemberData(nameof(FunctionCatalogExamples.CoreNames), MemberType = typeof(FunctionCatalogExamples))]
    public Task CoreExample_RunsOnPostgres(string name) => ParityCell.RunAsync(
        new ParityCellInfo("functioncatalog", "WebSql", "core_example", name, "postgres"),
        () => FunctionCatalogExamples.RunAsync(host, FunctionCatalogExamples.SingleSourceSql(FunctionCatalogExamples.ExampleOf(name))));

    [ParityTheory]
    [MemberData(nameof(FunctionCatalogExamples.PostgresSourceNames), MemberType = typeof(FunctionCatalogExamples))]
    public Task SourceExample_RunsOnPostgres(string name) => ParityCell.RunAsync(
        new ParityCellInfo("functioncatalog", "WebSql", "source_example", name, "postgres"),
        () => FunctionCatalogExamples.RunAsync(host, FunctionCatalogExamples.SingleSourceSql(FunctionCatalogExamples.ExampleOf(name, TargetSqlDialect.PostgreSql))));
}

/// <summary>Core and SQL Server source examples against the SQL Server container host.</summary>
[Trait("Category", "Parity")]
[Trait("Dialect", "Container")]
[Collection(ParitySqlServerCollection.Name)]
public sealed class FunctionCatalogExampleSqlServerParityTests(ParitySqlServerHostFixture host) : ParityTestBase
{
    [ParityTheory]
    [MemberData(nameof(FunctionCatalogExamples.CoreNames), MemberType = typeof(FunctionCatalogExamples))]
    public Task CoreExample_RunsOnSqlServer(string name) => ParityCell.RunAsync(
        new ParityCellInfo("functioncatalog", "WebSql", "core_example", name, "sqlserver"),
        () => FunctionCatalogExamples.RunAsync(host, FunctionCatalogExamples.SingleSourceSql(FunctionCatalogExamples.ExampleOf(name))));

    [ParityTheory]
    [MemberData(nameof(FunctionCatalogExamples.SqlServerSourceNames), MemberType = typeof(FunctionCatalogExamples))]
    public Task SourceExample_RunsOnSqlServer(string name) => ParityCell.RunAsync(
        new ParityCellInfo("functioncatalog", "WebSql", "source_example", name, "sqlserver"),
        () => FunctionCatalogExamples.RunAsync(host, FunctionCatalogExamples.SingleSourceSql(FunctionCatalogExamples.ExampleOf(name, TargetSqlDialect.SqlServer))));

    [ParityFact]
    public Task Log_WithBaseArgument_RunsOnSqlServer() => ParityCell.RunAsync(
        new ParityCellInfo("functioncatalog", "WebSql", "core_example", "log_base_amount", "sqlserver"),
        () => FunctionCatalogExamples.RunAsync(host, FunctionCatalogExamples.SingleSourceSql("log(2, amount)")));
}

/// <summary>Every core example in one federated statement over the sources <c>default</c> and <c>second</c>.</summary>
[Trait("Category", "Parity")]
[Trait("Dialect", "Container")]
[Collection(ParityHostCollection.Name)]
public sealed class FunctionCatalogExampleFederatedParityTests(ParityHostFixture host) : ParityTestBase
{
    [ParityTheory]
    [MemberData(nameof(FunctionCatalogExamples.CoreNames), MemberType = typeof(FunctionCatalogExamples))]
    public Task CoreExample_RunsFederated(string name) => ParityCell.RunAsync(
        new ParityCellInfo("functioncatalog", "WebSql", "core_example_federated", name),
        () => FunctionCatalogExamples.RunAsync(host, FunctionCatalogExamples.FederatedSql(FunctionCatalogExamples.ExampleOf(name))));
}
