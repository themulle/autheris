using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Domain.Security;
using Autheris.Application.Products;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>Where the rows of a <see cref="FactSource"/> come from; it decides which code of the product enforces the policy.</summary>
public enum SourceKind { Sql, Http, Plugin, Product }

/// <summary>One governed copy of the facts. <paramref name="FoldsText"/>: the database compares text without case and trailing spaces.</summary>
public sealed record FactSource(string Key, SourceKind Kind, string Domain, IReadOnlyList<FactRow> Rows, bool FoldsText = false)
{
    public TableIdentifier Id(string table) => Kind == SourceKind.Product ? ProductSource.ObjectOf(EnforcementHost.ProductSchema, table) : new(Domain, EnforcementHost.Schema, table);

    /// <summary>The name a client writes: the short product name or the three-part table name.</summary>
    public string ClientName(string table) => Kind == SourceKind.Product ? $"{ProductSource.Name}.{EnforcementHost.ProductSchema}.{table}" : $"{Domain}.{EnforcementHost.Schema}.{table}";

    public string GraphQlField(string table) => ClientName(table).Replace('.', '_');
}

/// <summary>The databases a host runs on; every factory returns the connection string of a new empty database.</summary>
public sealed record EnforcementDatabases(Func<Task<string>> Governance, Func<Task<string>> PostgreSql, Func<Task<string>>? SqlServer = null);

/// <summary>
/// One gateway with the same rows in every source it governs: PostgreSQL, SQL Server (optional), a declarative HTTP table, a plugin table and a
/// data product. Policies are written as governance records through the production repositories and services, one new caller per case, so the
/// real decision point decides. Substitutes: the HTTP client of the declarative source and the idempotency store of row writes.
/// </summary>
public sealed class EnforcementHost : IAsyncDisposable
{
    public const string Schema = "main";
    public const string ProductSchema = "shared";
    private const string PluginName = "EnforcementFacts";
    private const string KeySetPolicy = "cats_keyset";
    private static readonly Sid Admin = new("S-1-5-21-900-1");
    private static readonly TableIdentifier WriteId = new("pg", Schema, Facts.WriteTable);
    private static readonly string[] Cats = ["a", "b", "c", "d"];

    private readonly WebApplicationFactory<Program> _factory;
    private readonly TempDirectory _directory;
    private readonly SemaphoreSlim _profiles = new(1);
    private int _callers;

    private EnforcementHost(WebApplicationFactory<Program> factory, TempDirectory directory, IReadOnlyList<FactSource> sources)
    {
        _factory = factory;
        _directory = directory;
        Sources = sources;
    }

    public IReadOnlyList<FactSource> Sources { get; }

    public IServiceProvider Services => _factory.Services;

    public static async Task<EnforcementHost> StartAsync(EnforcementDatabases databases, int seed)
    {
        List<FactSource> sources =
        [
            new("pg", SourceKind.Sql, "pg", Facts.Rows(seed)),
            new("web", SourceKind.Http, "web", Facts.Rows(seed, "web")),
            new("plug", SourceKind.Plugin, "plug", Facts.Rows(seed, "plug")),
            new("prod", SourceKind.Product, ProductSource.Name, Facts.Rows(seed, "prod")),
        ];
        var settings = new Dictionary<string, string>
        {
            ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
            ["Gateway:GovernanceDb:ConnectionString"] = await databases.Governance(),
        };
        AddSource(settings, "pg", "PostgreSql", await CreatePostgresAsync(databases.PostgreSql, sources[0].Rows, sources[3].Rows));
        settings["Gateway:DataSources:Connections:pg:WriteConnectionString"] = settings["Gateway:DataSources:Connections:pg:ConnectionString"];
        AddSource(settings, "side", "PostgreSql", await CreatePostgresAsync(databases.PostgreSql, [], []));
        if (databases.SqlServer is not null)
        {
            sources.Add(new("ms", SourceKind.Sql, "ms", Facts.Rows(seed, "ms"), FoldsText: true));
            AddSource(settings, "ms", "SqlServer", await CreateSqlServerAsync(databases.SqlServer, sources[^1].Rows));
        }

        // One declared SQL endpoint per source: it returns every column the caller may see.
        var directory = new TempDirectory();
        foreach (var source in sources)
        {
            await File.WriteAllTextAsync(
                Path.Combine(directory.Path, $"facts_{source.Key}.sql"),
                $"-- @name facts_{source.Key}\n-- @datasource {source.Domain}\n-- @summary facts\n-- @method GET\n\nSELECT * FROM {source.ClientName(Facts.Table)}");
        }

        settings["Gateway:SqlEndpoints:Enabled"] = "true";
        settings["Gateway:SqlEndpoints:Directory"] = directory.Path;
        settings["Gateway:SqlEndpoints:EnableHotReload"] = "false";
        settings["Gateway:SqlEndpoints:AutoSyncFromDbt"] = "false";

        // The GraphQL schema is built from the catalog at start-up, so a first host writes the catalog and a second one serves it.
        await using (var seeding = NewFactory(settings, sources[1].Rows))
        {
            await SeedCatalogAsync(seeding.Services, sources);
        }

        var factory = NewFactory(settings, sources[1].Rows);
        factory.Services.GetRequiredService<IPluginManager>().RegisterPlugin(new FactsPlugin(sources[2].Rows));
        using (var scope = factory.Services.CreateScope())
        {
            var product = await scope.ServiceProvider.GetRequiredService<DataProductService>().GetAsync(new ProductCaller(Admin, IsDataProductAdmin: true), ProductSchema, Facts.Table);
            await LoadAsync(scope.ServiceProvider, product);
        }

        return new EnforcementHost(factory, directory, sources);
    }

    public async ValueTask DisposeAsync()
    {
        await _factory.DisposeAsync();
        _directory.Dispose();
        _profiles.Dispose();
    }

    /// <summary>The sources a policy can be written for: a policy that reads its keys inside the query exists only for tables of the same database.</summary>
    public IEnumerable<FactSource> SourcesFor(FactPolicy policy) => policy.Hard == HardPolicy.Live || policy.Grants.Any(g => g.Policy) ? Sources.Where(s => s.Key == "pg") : Sources;

    /// <summary>Creates a new caller and writes <paramref name="policy"/> as grants, denies and row policies on every source.</summary>
    public async Task<EnforcementCaller> CreateCallerAsync(FactPolicy policy)
    {
        var sid = new Sid($"S-1-5-21-910-{Interlocked.Increment(ref _callers)}");
        using var scope = Services.CreateScope();
        var repository = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        foreach (var id in SourcesFor(policy).SelectMany(s => Tables(s).Select(s.Id)))
        {
            var metadata = await repository.GetTableMetadataAsync(id) ?? throw new InvalidOperationException($"{id} is not in the catalog.");
            foreach (var grant in policy.Grants)
            {
                await CreateGrantAsync(scope.ServiceProvider, repository, metadata, sid, grant);
            }

            // A classified column that a grant shows in clear needs the separate permission to see it unmasked.
            var released = Facts.Columns.Where(c => c.Protected && policy.Grants.Any(g => g.Level(c.Name) == CellLevel.Clear)).Select(c => c.Name).ToList();
            if (released.Count > 0)
            {
                await repository.CreateConsentAsync(EnforcementRecords.Unmask(metadata, sid, released));
            }

            if (policy.DeniedColumns.Count > 0)
            {
                await repository.CreateConsentAsync(EnforcementRecords.Deny(metadata, sid, policy.DeniedColumns));
            }
        }

        foreach (var parent in new[] { new TableIdentifier("pg", Schema, "cats"), new TableIdentifier("side", Schema, "cats") })
        {
            var metadata = (await repository.GetTableMetadataAsync(parent))!;
            await repository.CreateConsentAsync(EnforcementRecords.New(metadata, sid, ConsentEffect.Allow, [EnforcementRecords.Rule("cat", ColumnAccessLevel.Clear)]));
        }

        if (policy.Hard != HardPolicy.None)
        {
            await SaveProfileAsync(scope.ServiceProvider, new VirtualFilterAccessProfile
            {
                Name = "hard_" + sid.Value.Replace('-', '_').ToLowerInvariant(),
                GranteeType = GranteeType.User,
                GranteeSid = sid,
                Scope = policy.Hard == HardPolicy.Live ? $"pg.{Schema}.*" : "*.*.*",
                Uncovered = UncoveredPolicy.Skip,
                Bindings = [new FilterBinding { FilterName = policy.Hard == HardPolicy.Live ? EnforcementRecords.LivePolicy : KeySetPolicy, TargetPattern = "*.*.*.cat" }],
            });
        }

        return new EnforcementCaller(this, sid);
    }

    /// <summary>A value that does not fit its column is refused today, so such a grant is stored as an earlier version stored it.</summary>
    private static async Task CreateGrantAsync(IServiceProvider services, IGovernanceRepository repository, TableMetadata metadata, Sid sid, FactGrant grant)
    {
        var consent = EnforcementRecords.Grant(metadata, sid, grant);
        var stored = consent.RowFilters.Zip(grant.Scope).Where(x => !x.Second.Fits).Select(x => (x.First.ColumnName, x.First.ValueJson)).ToList();
        if (stored.Count > 0)
        {
            consent.RowFilters = [.. EnforcementRecords.Grant(metadata, sid, grant with { Scope = [.. grant.Scope.Select(a => a.Fits ? a : a with { Numbers = false })] }).RowFilters];
        }

        var created = await repository.CreateConsentAsync(consent);
        foreach (var (column, json) in stored)
        {
            await using var connection = await services.GetRequiredService<Autheris.Infrastructure.Persistence.IGovernanceDbSession>().OpenConnectionAsync(CancellationToken.None);
            await using var command = connection.CreateCommand();
            command.CommandText = "UPDATE CONSENT_ROW_FILTERS SET value_json = @json WHERE consent_id = @id AND column_name = @column";
            foreach (var (name, value) in new[] { ("@json", json), ("@id", created.Id.ToString()), ("@column", column) })
            {
                var parameter = command.CreateParameter();
                (parameter.ParameterName, parameter.Value) = (name, value);
                command.Parameters.Add(parameter);
            }

            await command.ExecuteNonQueryAsync();
        }
    }

    /// <summary>One profile at a time, because a save is refused when another one came first; returns when the gateway serves the profile.</summary>
    private async Task SaveProfileAsync(IServiceProvider services, VirtualFilterAccessProfile profile)
    {
        await _profiles.WaitAsync();
        try
        {
            await services.GetRequiredService<VirtualFilterAdministrationService>().SaveProfileAsync(profile, new VirtualFilterActor(Admin, IsSync: false, IsDataGovernance: true));
            var served = services.GetRequiredService<IVirtualFilterSnapshotProvider>();
            await WaitHelper.WaitUntil(async () => (await served.GetAsync()).Profiles.Any(p => p.Name == profile.Name), WaitHelper.HangGuard, "the profile is not served", TimeSpan.FromMilliseconds(20));
        }
        finally
        {
            _profiles.Release();
        }
    }

    /// <summary>A caller who may change <c>note</c> in the rows of <see cref="Facts.WriteTable"/> that <paramref name="policy"/> shows him.</summary>
    public async Task<EnforcementCaller> CreateWriterAsync(FactPolicy policy)
    {
        var caller = await CreateCallerAsync(policy with { Grants = [] });
        using var scope = Services.CreateScope();
        var repository = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var metadata = (await repository.GetTableMetadataAsync(WriteId))!;
        foreach (var grant in policy.Grants)
        {
            var consent = EnforcementRecords.Grant(metadata, caller.Sid, grant);
            consent.WriteRules = [new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["note"], WriteRowScope.OwnRows)];
            await repository.CreateConsentAsync(consent);
        }

        return caller;
    }

    internal HttpClient CreateClient(Sid caller)
    {
        var client = _factory.CreateClient();
        client.Timeout = TimeSpan.FromSeconds(60);
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", caller.Value);
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
        client.DefaultRequestHeaders.Add("X-Trino-User", caller.Value);
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        return client;
    }

    /// <summary>The principal the test authentication creates for <paramref name="caller"/>, for the paths that have no HTTP request.</summary>
    internal static ClaimsPrincipal Principal(Sid caller, string role = "Reader") => new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, caller.Value),
            new Claim(ClaimTypes.Name, "CORP\\" + caller.Value),
            new Claim(ClaimTypes.NameIdentifier, caller.Value),
            new Claim("objectSid", caller.Value),
            new Claim(ClaimTypes.Role, role),
            GroupResolutionClaims.CreateMarker(),
            GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete),
        ],
        "TestAuth"));

    internal static IEnumerable<string> Tables(FactSource source) => source.Kind == SourceKind.Product ? [Facts.Table] : [Facts.Table, Facts.KeyedTable, Facts.BucketTable];

    /// <summary>The value of a cell as the plugin source and a change event carry it: typed like a database driver returns it.</summary>
    public static object? Typed(FactColumn column, string? text) => text is null ? null : column.Type switch
    {
        FactType.Whole => int.Parse(text, CultureInfo.InvariantCulture),
        FactType.Number => decimal.Parse(text, CultureInfo.InvariantCulture),
        FactType.Date => DateTime.Parse(text, CultureInfo.InvariantCulture),
        FactType.Timestamp => DateTime.Parse(text, CultureInfo.InvariantCulture),
        FactType.Uuid => Guid.Parse(text),
        _ => text,
    };

    private static void AddSource(Dictionary<string, string> settings, string name, string provider, string connectionString)
    {
        settings[$"Gateway:DataSources:Connections:{name}:Provider"] = provider;
        settings[$"Gateway:DataSources:Connections:{name}:DefaultSchema"] = Schema;
        settings[$"Gateway:DataSources:Connections:{name}:ConnectionString"] = connectionString;
    }

    private static WebApplicationFactory<Program> NewFactory(IReadOnlyDictionary<string, string> databases, IReadOnlyList<FactRow> httpRows) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            foreach (var (key, value) in databases.Concat(Settings))
            {
                b.UseSetting(key, value);
            }

            b.ConfigureTestServices(services =>
            {
                services.AddSingleton<IHttpClientFactory>(new FactsHttpClientFactory(httpRows));
                services.AddSingleton<IProductQueryRunner>(sp => new ReportingQueryRunner(new FederationProductQueryRunner(sp.GetRequiredService<IServiceScopeFactory>())));
                services.AddSingleton<IIdempotencyStore, ClusterWideTestIdempotencyStore>();
                foreach (var worker in services.Where(d => d.ServiceType == typeof(IHostedService) && (d.ImplementationType == typeof(ProductScheduleService) || d.ImplementationType == typeof(ProductIdleDropService))).ToList())
                {
                    services.Remove(worker);
                }
            });
        });

    private static readonly IReadOnlyDictionary<string, string> Settings = new Dictionary<string, string>
    {
        ["Logging:LogLevel:Default"] = "Critical",
        ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
        ["Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit"] = "100000",
        ["Gateway:RateLimiting:PostAuthSidRateLimit:TokenBucketCapacity"] = "100000",
        ["Gateway:RateLimiting:PostAuthSidRateLimit:TokensPerSecond"] = "10000",
        ["Gateway:RateLimiting:ClientTiers:TierLimits:Standard:MaxTokensCapacity"] = "100000000",
        ["Gateway:RateLimiting:ClientTiers:TierLimits:Standard:TokenRefillRatePerSecond"] = "1000000",
        ["Gateway:RateLimiting:ClientTiers:TierLimits:Standard:MaxCostPerQuery"] = "10000",
        ["Gateway:GraphQL:MaxAllowedComplexity"] = "10000",
        ["Gateway:DataSources:Allowlist:0"] = "pg",
        ["Gateway:DataSources:Allowlist:1"] = "side",
        ["Gateway:DataSources:Allowlist:2"] = "ms",
        ["Gateway:DataSources:Allowlist:3"] = "web",
        ["Gateway:DataSources:Allowlist:4"] = "plug",
        ["Gateway:WebSql:Enabled"] = "true",
        ["Gateway:WebSql:DefaultDataSourceName"] = "pg",
        ["Gateway:WebSql:AllowDml"] = "true",
        ["Gateway:WebSql:WriteStatementsPerMinute"] = "100000",
        ["Gateway:WebSql:Cost:MaxStatementCost"] = "10000",
        ["Gateway:WebSql:CrossSource:Enabled"] = "true",
        ["Gateway:WebSql:CrossSource:AllowedPlugins:0"] = PluginName,
        ["Gateway:WebSql:CrossSource:AllowedTransports:0"] = "WebSql",
        ["Gateway:WebSql:CrossSource:AllowedTransports:1"] = "Trino",
        ["Gateway:WebSql:CrossSource:AllowedTransports:2"] = "Rest",
        ["Gateway:WebSql:CrossSource:AllowedTransports:3"] = "Olap",
        ["Gateway:WebSql:CrossSource:AllowedTransports:4"] = "Mcp",
        ["Gateway:WebSql:CrossSource:AllowedTransports:5"] = "ArrowExport",
        ["Gateway:WebSql:CrossSource:AllowedTransports:6"] = "AsyncJob",
        ["Gateway:WebSql:CrossSource:AllowedTransports:7"] = "SqlEndpoints",
        ["Gateway:WebSql:CrossSource:AllowedTransports:8"] = "Parquet",
        ["Gateway:DuckDbOlap:Enabled"] = "true",
        ["Gateway:TableCache:Enabled"] = "true",
        ["Gateway:TableCache:DefaultStorageTier"] = "Memory",
        ["Gateway:OData:Enabled"] = "true",
        ["Gateway:Mcp:Enabled"] = "true",
        ["Gateway:Mcp:EndpointPath"] = "/mcp",
    };

    private static async Task SeedCatalogAsync(IServiceProvider services, IReadOnlyList<FactSource> sources)
    {
        using var scope = services.CreateScope();
        var repository = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var relations = scope.ServiceProvider.GetRequiredService<ITableRelationRepository>();
        services.GetRequiredService<IPluginManager>().RegisterPlugin(new FactsPlugin([]));
        foreach (var source in sources.Where(s => s.Kind != SourceKind.Product))
        {
            foreach (var table in Tables(source).Concat(source.Key == "pg" ? [Facts.WriteTable, Facts.ProductBaseTable] : []))
            {
                var id = source.Id(table);
                await repository.UpsertTableMetadataAsync(new TableMetadata
                {
                    Identifier = id,
                    Table = SourceTable(source, id) with { RequiredFilterColumns = table == Facts.KeyedTable ? ["region"] : [] },
                    PrimaryKeyColumns = ["id"],
                    ReplaceKeyDefinition = true,
                    Columns = [.. Facts.Columns.Select(c => new TableColumn { ColumnName = c.Name, DataType = CatalogType(source, c.Type) })],
                }.WithPii(table == Facts.ProductBaseTable ? [] : [.. Facts.Columns.Where(c => c.Protected).Select(c => c.Name)]));
                if (table != Facts.ProductBaseTable)
                {
                    await ProtectAsync(scope.ServiceProvider, repository, id);
                }
            }
        }

        foreach (var (domain, childSources) in new[] { ("pg", sources.Where(s => s.Key == "pg")), ("side", sources.Where(s => s.Kind != SourceKind.Product)) })
        {
            var parent = new TableIdentifier(domain, Schema, "cats");
            await repository.UpsertTableMetadataAsync(new TableMetadata
            {
                Identifier = parent,
                Table = SqlTable(parent, "PostgreSql"),
                Columns = [new TableColumn { ColumnName = "cat", DataType = "varchar" }],
            });
            foreach (var child in childSources)
            {
                await relations.CreateRelationAsync(new TableRelation
                {
                    ParentTableId = (await repository.GetTableMetadataAsync(parent))!.Table.Id,
                    ParentTableIdentifier = parent,
                    ChildTableId = (await repository.GetTableMetadataAsync(child.Id(Facts.Table)))!.Table.Id,
                    ChildTableIdentifier = child.Id(Facts.Table),
                    RelationName = "facts_" + child.Key,
                    JoinKeysParent = ["cat"],
                    JoinKeysChild = ["cat"],
                    Cardinality = RelationCardinality.OneToMany,
                    AllowCrossDataSource = domain != child.Domain,
                });
            }
        }

        await scope.ServiceProvider.GetRequiredService<ITableWritePolicyRepository>().UpsertAsync(new TableWritePolicy(
            (await repository.GetTableMetadataAsync(WriteId))!.Table.Id, TableWriteMode.BoundedSingleTable, [WriteOperation.Update], UpdatedBy: "enforcement", UpdatedAt: DateTimeOffset.UtcNow));
        await SeedPoliciesAsync(scope.ServiceProvider, repository);
        await scope.ServiceProvider.GetRequiredService<ISemanticCatalogService>().RegisterManifestAsync(Metrics(sources.Where(s => s.Kind == SourceKind.Sql)));

        var definition = $"SELECT {string.Join(", ", Facts.Columns.Select(c => $"\"{c.Name}\""))} FROM pg.{Schema}.{Facts.ProductBaseTable}";
        var admin = new ProductCaller(Admin, IsDataProductAdmin: true)
        {
            PrincipalContext = SecurityPrincipalContext.FromPrincipal(Principal(Admin, "GovernanceAdmin")),
        };
        var products = scope.ServiceProvider.GetRequiredService<DataProductService>();
        await products.PutAsync(new ProductPutRequest(
            admin, ProductSchema, Facts.Table, DataProductKind.View, definition, new Sid("S-1-5-21-900-2"), new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromHours(12))));
        foreach (var column in Facts.Columns.Where(c => c.Protected))
        {
            await products.ClassifyColumnAsync(admin, ProductSchema, Facts.Table, column.Name, ProductColumnClass.PiiClearEligible, "Harness: clear only with a grant");
        }

        await LoadAsync(scope.ServiceProvider, await products.GetAsync(admin, ProductSchema, Facts.Table));
        await ProtectAsync(scope.ServiceProvider, repository, ProductSource.ObjectOf(ProductSchema, Facts.Table));
    }

    private static async Task LoadAsync(IServiceProvider services, DataProduct product)
    {
        try
        {
            await services.GetRequiredService<ProductLoadService>().LoadAsync(product);
        }
        catch (ProductLoadException ex)
        {
            throw new InvalidOperationException($"The product cannot be loaded: {ex.Code}.", ((ReportingQueryRunner)services.GetRequiredService<IProductQueryRunner>()).Error ?? ex);
        }
    }

    /// <summary>A semantic model per SQL source with the two aggregates of a grouped request as metrics.</summary>
    private static DbtSemanticManifest Metrics(IEnumerable<FactSource> sources)
    {
        var models = sources.Select(s => (s.Key, Model: new DbtSemanticModel(
            "facts_" + s.Key,
            "Facts",
            s.ClientName(Facts.Table),
            [new DbtEntity("id", "primary")],
            [new DbtMeasure("n_" + s.Key, "count", "id", null), new DbtMeasure("total_" + s.Key, "sum", "amount", null)],
            [.. Facts.Columns.Where(c => c.Type == FactType.Text).Select(c => new DbtDimension(c.Name, "categorical", null))]))).ToList();
        return new DbtSemanticManifest(
            [.. models.Select(m => m.Model)],
            [.. models.SelectMany(m => m.Model.Measures.Select(x => new DbtMetric(x.Name, "simple", null, null, null, null, [.. m.Model.Dimensions.Select(d => d.Name)], [x.Name], new Dictionary<string, string>())))]);
    }

    /// <summary>The key table and the two shared row policies that read it: evaluated in the query, and as a cached key set.</summary>
    private static async Task SeedPoliciesAsync(IServiceProvider services, IGovernanceRepository repository)
    {
        var keys = new TableIdentifier("pg", Schema, "policy_keys");
        await repository.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = keys,
            Table = SqlTable(keys, "PostgreSql"),
            Columns = [new TableColumn { ColumnName = "cat", DataType = "varchar" }],
        });
        var administration = services.GetRequiredService<VirtualFilterAdministrationService>();
        foreach (var (name, mode) in new[] { (EnforcementRecords.LivePolicy, RowPolicyEvaluationMode.Live), (KeySetPolicy, RowPolicyEvaluationMode.KeySet) })
        {
            await administration.SaveFilterAsync(
                new VirtualFilter
                {
                    Name = name,
                    Source = "pg",
                    KeyColumns = ["k.cat"],
                    EvaluationMode = mode,
                    Structured = new StructuredFilterDefinition { From = keys, FromAlias = "k" },
                },
                new VirtualFilterActor(Admin, IsSync: false, IsDataGovernance: true));
        }
    }

    private static Table SqlTable(TableIdentifier id, string provider) =>
        new() { DisplayName = id.TableName, TableName = id.TableName, SchemaName = id.Schema, SourceName = id.Domain, SourceType = provider };

    private static Table SourceTable(FactSource source, TableIdentifier id)
    {
        switch (source.Kind)
        {
            case SourceKind.Http:
                return SqlTable(id, "Http") with
                {
                    DataSourceType = DataSourceType.HttpDeclarative,
                    HttpEndpoint = new HttpEndpointDescriptor { BaseUrl = "https://facts.internal", PathTemplate = "/facts", Method = "GET", CompleteResponse = true },
                };
            case SourceKind.Plugin:
                var spec = new PluginTableSpec(PluginName, [.. Facts.Columns.Select(c => new PluginTableColumnSpec(c.Name, "string"))], [], [], ExpectedRows: 100);
                if (!PluginTableDefinition.TryBuild(spec, _ => true, out var definition, out var error))
                {
                    throw new InvalidOperationException(error);
                }

                return SqlTable(id, "Plugin") with { DataSourceType = DataSourceType.HttpPlugin, PluginName = PluginName, HttpEndpoint = definition!.CallContract };
            default:
                return SqlTable(id, source.FoldsText ? "SqlServer" : "PostgreSql");
        }
    }

    /// <summary>Writes the mask of every protected column as the administration does: one override per column.</summary>
    private static async Task ProtectAsync(IServiceProvider services, IGovernanceRepository repository, TableIdentifier id)
    {
        var classifications = services.GetRequiredService<IClassificationRepository>();
        var metadata = await repository.GetTableMetadataAsync(id) ?? throw new InvalidOperationException($"{id} is not in the catalog.");
        foreach (var column in Facts.ColumnsOf(id.TableName).Where(c => c.Protected))
        {
            await classifications.UpsertColumnMaskOverrideAsync(new ColumnMaskOverride
            {
                Scope = ClassificationScopes.Global,
                TableColumnId = metadata.Columns.Single(c => c.ColumnName == column.Name).Id.ToString(),
                MaskFunction = column.Mask!.Value,
                ParamsJson = column.MaskParameters,
                KeyRef = column.Keyed ? "key-2026-q1" : null,
                UpdatedBy = "enforcement",
                UpdatedAt = DateTimeOffset.UtcNow,
            });
        }
    }

    private static string CatalogType(FactSource source, FactType type) => type switch
    {
        FactType.Whole => source.FoldsText ? "int" : "integer",
        FactType.Text => source.FoldsText ? "nvarchar" : "varchar",
        FactType.Number => "decimal(38,10)",
        FactType.Date => "date",
        FactType.Timestamp => source.FoldsText ? "datetime2" : "timestamp",
        _ => source.FoldsText ? "uniqueidentifier" : "uuid",
    };

    private static async Task<string> CreatePostgresAsync(Func<Task<string>> create, IReadOnlyList<FactRow> rows, IReadOnlyList<FactRow> productRows)
    {
        var connectionString = new NpgsqlConnectionStringBuilder(await create()) { SearchPath = Schema }.ConnectionString;
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = $"CREATE SCHEMA IF NOT EXISTS {Schema}; CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA {Schema};" + Script(rows, productRows, t => t switch
        {
            FactType.Whole => "integer",
            FactType.Text => "text",
            FactType.Number => "numeric(38,10)",
            FactType.Date => "date",
            FactType.Timestamp => "timestamp",
            _ => "uuid",
        });
        await command.ExecuteNonQueryAsync();
        return connectionString;
    }

    private static async Task<string> CreateSqlServerAsync(Func<Task<string>> create, IReadOnlyList<FactRow> rows)
    {
        var connectionString = await create();
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();
        foreach (var batch in new[]
        {
            $"CREATE SCHEMA {Schema}",
            Script(rows, [], t => t switch
            {
                FactType.Whole => "int",
                FactType.Text => "nvarchar(100)",
                FactType.Number => "decimal(38,10)",
                FactType.Date => "date",
                FactType.Timestamp => "datetime2(0)",
                _ => "uniqueidentifier",
            }),
        })
        {
            await using var command = connection.CreateCommand();
            command.CommandText = batch;
            await command.ExecuteNonQueryAsync();
        }

        return connectionString;
    }

    private static string Script(IReadOnlyList<FactRow> rows, IReadOnlyList<FactRow> productRows, Func<FactType, string> sqlType)
    {
        static string Literal(string? value) => value is null ? "NULL" : "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
        var script = new StringBuilder();
        foreach (var table in new[] { Facts.Table, Facts.KeyedTable, Facts.BucketTable, Facts.WriteTable, Facts.ProductBaseTable })
        {
            script.Append(CultureInfo.InvariantCulture, $"CREATE TABLE {Schema}.{table} ({string.Join(", ", Facts.Columns.Select(c => $"\"{c.Name}\" {sqlType(c.Type)}{(c.Name == "id" ? " PRIMARY KEY" : " NULL")}"))});\n");
            foreach (var row in table == Facts.ProductBaseTable ? productRows : rows)
            {
                script.Append(CultureInfo.InvariantCulture, $"INSERT INTO {Schema}.{table} VALUES ({string.Join(", ", Facts.Columns.Select(c => Literal(row[c.Name])))});\n");
            }
        }

        script.Append(CultureInfo.InvariantCulture, $"CREATE TABLE {Schema}.cats (cat {sqlType(FactType.Text)});\nCREATE TABLE {Schema}.policy_keys (cat {sqlType(FactType.Text)});\n");
        script.Append(CultureInfo.InvariantCulture, $"INSERT INTO {Schema}.cats VALUES {string.Join(", ", Cats.Select(c => $"('{c}')"))};\n");
        script.Append(CultureInfo.InvariantCulture, $"INSERT INTO {Schema}.policy_keys VALUES {string.Join(", ", PolicyKeys.Cats.Select(c => $"('{c}')"))};\n");
        return script.ToString();
    }

    /// <summary>The upstream of the declarative HTTP table: every call answers all rows as JSON (numbers as numbers, everything else as text).</summary>
    private sealed class FactsHttpClientFactory(IReadOnlyList<FactRow> rows) : IHttpClientFactory
    {
        private readonly string _body = new JsonArray([.. rows.Select(r => (JsonNode)new JsonObject(Facts.Columns.Select(c => KeyValuePair.Create(
            c.Name,
            r[c.Name] is not { } text ? null : c.Type is FactType.Whole or FactType.Number ? JsonValue.Create(decimal.Parse(text, CultureInfo.InvariantCulture)) : (JsonNode?)JsonValue.Create(text)))))]).ToJsonString();

        public HttpClient CreateClient(string name) => new(new Upstream(_body));

        private sealed class Upstream(string body) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    /// <summary>The query runner of product loads; it keeps the exception, because a failed load reports a code only.</summary>
    private sealed class ReportingQueryRunner(IProductQueryRunner inner) : IProductQueryRunner
    {
        public Exception? Error { get; private set; }

        public async Task<ProductQueryResult> RunAsync(ProductDefiner definer, CancellationToken ct)
        {
            try
            {
                return await inner.RunAsync(definer, ct);
            }
            catch (Exception ex)
            {
                Error = ex;
                throw;
            }
        }
    }

    private sealed class FactsPlugin(IReadOnlyList<FactRow> rows) : IHttpDataSourcePlugin
    {
        public string Name => PluginName;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>([.. rows.Select(r => (IReadOnlyDictionary<string, object?>)Facts.Columns.ToDictionary(c => c.Name, c => Typed(c, r[c.Name])))]);
    }
}

/// <summary>One caller of the host with its own policy.</summary>
public sealed class EnforcementCaller(EnforcementHost host, Sid sid)
{
    public EnforcementHost Host { get; } = host;

    public Sid Sid { get; } = sid;

    public HttpClient CreateClient() => Host.CreateClient(Sid);

    public ClaimsPrincipal Principal => EnforcementHost.Principal(Sid);
}
