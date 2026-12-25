using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Enforcement;
using Autheris.Tests.Parity.Seed;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Autheris.Tests.Parity.Infrastructure;

[CollectionDefinition(Name)]
public sealed class ParityHostCollection : ICollectionFixture<ParityHostFixture>
{
    public const string Name = "ParityHost";
}

/// <summary>
/// One in-process API host per run (D-7): test auth, PostgreSQL governance database, a PostgreSQL data source <c>default</c> seeded by
/// <see cref="ParitySeed"/> and a second source <c>second</c>. The catalog is registered by a first host so the GraphQL schema
/// (built at start-up) contains the tables. Test auth is enabled only here (SEC-PAR-03).
/// </summary>
public sealed class ParityHostFixture : IAsyncLifetime, IParityHost
{
    private string _data = string.Empty;
    private string _second = string.Empty;
    private string _govConnectionString = string.Empty;
    private WebApplicationFactory<Program>? _factory;

    /// <summary>Connection string of the seeded source <c>default</c>, for reference queries that bypass the product.</summary>
    public string DataConnectionString => _data;

    public async Task InitializeAsync()
    {
        ParityRunGuard.EnsureEnabled();
        _govConnectionString = await ParityGovernanceDatabase.CreateAsync();
        _data = await ParitySeed.CreateDatabaseAsync();
        _second = await ParitySeed.CreateDatabaseAsync(ParitySeed.SecondSales);

        using (var seeding = NewHost())
        {
            await RegisterCatalogAsync(seeding);
        }

        _factory = NewHost();
        _ = _factory.Server;
    }

    public Task DisposeAsync()
    {
        _factory?.Dispose();
        return Task.CompletedTask;
    }

    /// <summary>Client with test-auth headers; a timeout is a cell failure, there is no retry (M-5).</summary>
    public HttpClient CreateClient(string roles = "Reader", string tenant = "tenant_parity") =>
        ParityHostSettings.CreateClient(_factory ?? throw new InvalidOperationException("Host not started."), roles, tenant);

    HttpClient IParityHost.CreateClient() => CreateClient();

    private WebApplicationFactory<Program> NewHost() => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
    {
        ParityHostSettings.Apply(b, _govConnectionString);
        ParityHostSettings.AddPostgresSource(b, "default", _data);
        ParityHostSettings.AddPostgresSource(b, "second", _second);
        b.UseSetting("Gateway:WebSql:Enabled", "true");
        b.UseSetting("Gateway:WebSql:AllowDml", "false");
        b.UseSetting("Gateway:WebSql:DefaultDataSourceName", "default");
        // Federated scenarios (Robin #131) join the sources "default" and "second".
        b.UseSetting("Gateway:WebSql:CrossSource:Enabled", "true");
        b.UseSetting("Gateway:DataSources:Allowlist:0", "default");
        b.UseSetting("Gateway:DataSources:Allowlist:1", "second");
    });

    private static readonly (string Name, string Type)[] SalesColumns =
    [
        ("id", "integer"), ("region_id", "integer"), ("region", "varchar"), ("product", "varchar"), ("qty", "integer"),
        ("amount", "decimal"), ("sale_date", "date"), ("sold_at", "timestamp"), ("is_return", "boolean"), ("note", "varchar"),
    ];

    internal static async Task RegisterCatalogAsync(WebApplicationFactory<Program> host)
    {
        using var scope = host.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<ITableMetadataRepository>();
        await repo.UpsertTableMetadataAsync(Metadata(ParitySeed.RegionsTable, "default",
            ("id", "integer"), ("name", "varchar"), ("tz", "varchar")));
        await repo.UpsertTableMetadataAsync(Metadata(ParitySeed.SalesTable, "default", SalesColumns));
        await repo.UpsertTableMetadataAsync(Metadata(ParitySeed.SalesTable, "second", SalesColumns));
        await repo.UpsertTableMetadataAsync(Metadata(ParitySeed.BigTable, "default", ("id", "integer"), ("grp", "varchar")));

        var scoped = Metadata(ParitySeed.ScopedTable, "default", SalesColumns);
        await repo.UpsertTableMetadataAsync(scoped with { Table = scoped.Table with { RequiredFilterColumns = ["region"] } });

        var masked = Metadata(ParitySeed.MaskedTable, "default", SalesColumns);
        await repo.UpsertTableMetadataAsync(masked with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["amount"] = new MaskingRule { RuleType = "NULLIFY" } },
        });

        // WP-R2: the bulk keyset route, keyset connections and the analyze endpoint need a declared key; the bulk route also needs a table the caller sees in the catalog.
        var governance = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        foreach (var table in new[] { ParitySeed.BigTable, ParitySeed.SalesTable })
        {
            var metadata = (await repo.GetTableMetadataAsync(new TableIdentifier("default", "public", table)))!;
            await governance.CreateConsentAsync(EnforcementRecords.New(
                metadata, new Sid("S-1-5-PARITY"), ConsentEffect.Allow, [.. metadata.Columns.Select(c => EnforcementRecords.Rule(c.ColumnName, ColumnAccessLevel.Clear))]));
        }

        foreach (var (source, table) in new[]
        {
            ("default", ParitySeed.SalesTable),
            ("second", ParitySeed.SalesTable),
            ("default", ParitySeed.BigTable),
            ("default", ParitySeed.RegionsTable),
            ("default", ParitySeed.ScopedTable),
            ("default", ParitySeed.MaskedTable),
        })
        {
            var id = new TableIdentifier(source, "public", table);
            await governance.ReplaceTableKeyDefinitionAsync(id, ["id"], []);
        }
    }

    private static TableMetadata Metadata(string table, string source, params (string Name, string Type)[] columns)
    {
        var id = Guid.NewGuid();
        return new TableMetadata
        {
            Table = new Table
            {
                Id = id,
                DisplayName = table,
                TableName = table,
                SchemaName = "public",
                SourceType = "PostgreSql",
                SourceName = source,
                IsActive = true,
            },
            Identifier = new TableIdentifier(source, "public", table),
            Columns = columns.Select(c => new TableColumn { TableId = id, ColumnName = c.Name, DataType = c.Type }).ToList(),
        };
    }
}
