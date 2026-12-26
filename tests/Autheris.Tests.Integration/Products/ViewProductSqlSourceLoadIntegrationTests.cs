namespace Autheris.Tests.Integration.Products;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// A view product over a SQL source is loaded by the host as it is wired: the definition runs as the product definer, whose decisions for the
/// declared base objects reach the per-source reads. The caller reads the loaded product through WebSQL with a grant on the product only.
/// </summary>
public sealed class ViewProductSqlSourceLoadIntegrationTests : IClassFixture<ViewProductSqlSourceLoadIntegrationTests.HostFixture>
{
    private readonly HostFixture _host;

    public ViewProductSqlSourceLoadIntegrationTests(HostFixture host) => _host = host;

    [Fact]
    public async Task View_product_over_postgres_loads_and_is_readable_without_a_base_grant()
    {
        var product = await _host.SeedViewAsync("sales_view", "SELECT id, region, amount FROM default.main.sales", grant: true);

        var ids = await _host.ReadIdsAsync(product);

        ids.ShouldBe(["1", "2", "3"]);
        var (status, _) = await _host.SqlAsync("SELECT id FROM default.main.sales");
        status.ShouldNotBe(HttpStatusCode.OK, "the caller holds no grant on the base object; only the product is readable");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task View_product_over_a_table_with_a_protected_column_loads_the_masked_values()
    {
        var product = await _host.SeedViewAsync("customer_view", "SELECT id, iban FROM default.main.customers", grant: true);

        (await _host.ReadIdsAsync(product)).ShouldBe(["1", "2"]);
        var (status, body) = await _host.SqlAsync($"SELECT id, iban FROM {product.ObjectName}");
        using (body)
        {
            status.ShouldBe(HttpStatusCode.OK, body.RootElement.ToString());
            body.RootElement.ToString().ShouldNotContain("DE8937040044053201");
        }
    }

    /// <summary>
    /// The load applies the same column policy as a query, with the mask overrides of the deployment: a column that only such an override masks,
    /// and a column whose rule it makes stricter. The column is declassified so that the reader sees what the load stored.
    /// </summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("staff", "margin", "4711")]
    [InlineData("partners", "iban", "3001")]
    public async Task Load_applies_the_mask_overrides_of_the_deployment(string table, string column, string shown)
    {
        await _host.OverrideMaskAsync(table, column, MaskFunction.Nullify);
        var product = await _host.SeedViewAsync($"{table}_view", $"SELECT id, {column} FROM default.main.{table}", grant: false, load: false);
        product.Created.Columns.Single(c => c.Name == column).Class.ShouldBe(ProductColumnClass.PiiMasked);

        await _host.DeclassifyAsync(product, column);
        var (status, body) = await _host.SqlAsync($"SELECT id, {column} FROM {product.ObjectName}");
        using (body)
        {
            status.ShouldBe(HttpStatusCode.OK, body.RootElement.ToString());
            body.RootElement.ToString().ShouldNotContain(shown);
            FederatedVirtualFilterWebApiFixture.RowsOf(body.RootElement).Select(r => r[column]?.ToString()).ShouldAllBe(v => string.IsNullOrEmpty(v));
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Caller_without_a_product_grant_cannot_read_the_loaded_product()
    {
        var product = await _host.SeedViewAsync("sales_view_ungranted", "SELECT id, region, amount FROM default.main.sales", grant: false);

        var (status, body) = await _host.SqlAsync($"SELECT id FROM {product.ObjectName}");

        using (body)
        {
            status.ShouldNotBe(HttpStatusCode.OK);
            var text = body.RootElement.ToString();
            text.ShouldNotContain("North");
            text.ShouldNotContain("South");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Definer_scope_does_not_authorize_caller_direct_read_of_base_table()
    {
        await _host.SeedViewAsync("sales_view_direct", "SELECT id, region, amount FROM default.main.sales", grant: true);

        var (status, body) = await _host.SqlAsync("SELECT id, region, amount FROM default.main.sales");

        using (body)
        {
            status.ShouldNotBe(HttpStatusCode.OK);
            body.RootElement.ToString().ShouldNotContain("North");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Concurrent_load_and_caller_query_do_not_share_definer_decision()
    {
        var created = await _host.SeedViewAsync("sales_view_concurrent", "SELECT id, region, amount FROM default.main.sales", grant: false, load: false);

        var load = _host.LoadAsync(created);
        var callers = Enumerable.Range(0, 8).Select(_ => _host.SqlAsync("SELECT id FROM default.main.sales")).ToArray();
        await Task.WhenAll(callers.Cast<Task>().Append(load));

        foreach (var caller in callers)
        {
            var (status, body) = await caller;
            using (body)
            {
                status.ShouldNotBe(HttpStatusCode.OK, "a caller never reads the base object, whether or not a load runs at the same time");
            }
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Definition_reading_an_undeclared_table_fails_load_closed()
    {
        var created = await _host.SeedViewAsync("sales_view_tampered", "SELECT id, region, amount FROM default.main.sales", grant: false, load: false);

        // the stored definition now reads a table that is not among the declared base objects of the product
        var ex = await _host.LoadWithDefinitionAsync(created, "SELECT id, secret FROM default.main.secrets");

        ex.Code.ShouldBe(ProductErrorCodes.LoadFailed);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Definition_reading_a_table_declared_only_by_another_product_fails_load_closed()
    {
        await _host.SeedViewAsync("secrets_view_other", "SELECT id, secret FROM default.main.secrets", grant: false, load: false);
        var created = await _host.SeedViewAsync("sales_view_other_tampered", "SELECT id, region, amount FROM default.main.sales", grant: false, load: false);

        var ex = await _host.LoadWithDefinitionAsync(created, "SELECT id, secret FROM default.main.secrets");

        ex.Code.ShouldBe(ProductErrorCodes.LoadFailed);
    }

    public sealed class HostFixture : IAsyncLifetime
    {
        public const string ReaderSid = "S-1-5-21-VP-READER";
        private const string ProductSchema = "vp";

        private static readonly Sid Admin = new("S-1-5-21-1001");
        private static readonly Sid OwnerGroup = new("S-1-5-21-2002");

        // An explicit row limit: without it the load asks for the hard maximum and the cost estimate exceeds the statement cost ceiling (#1646).
        private static readonly ProductLimits RowLimit = new(MaxRows: 100);

        private WebApplicationFactory<Program>? _factory;

        private IServiceProvider Services => _factory!.Services;

        private ProductCaller AdminCaller => new(Admin, IsDataProductAdmin: true);

        public async Task InitializeAsync()
        {
            var source = PostgresDataSource.Create("vpsrc", """
                CREATE TABLE sales (id INTEGER PRIMARY KEY, region TEXT, amount NUMERIC(12,2));
                INSERT INTO sales VALUES (1, 'North', 10.00), (2, 'South', 20.00), (3, 'North', 30.00);
                CREATE TABLE customers (id INTEGER PRIMARY KEY, iban TEXT);
                INSERT INTO customers VALUES (1, 'DE89370400440532013000'), (2, 'DE89370400440532013001');
                CREATE TABLE staff (id INTEGER PRIMARY KEY, margin TEXT);
                INSERT INTO staff VALUES (1, '4711');
                CREATE TABLE partners (id INTEGER PRIMARY KEY, iban TEXT);
                INSERT INTO partners VALUES (1, 'DE89370400440532013001');
                CREATE TABLE secrets (id INTEGER PRIMARY KEY, secret TEXT);
                INSERT INTO secrets VALUES (1, 'hidden');
                """);

            _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
            {
                b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "10000");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("ViewProducts"));
                b.UseSetting("Gateway:DataSources:Connections:default:Provider", "PostgreSql");
                b.UseSetting("Gateway:DataSources:Connections:default:DefaultSchema", "main");
                b.UseSetting("Gateway:DataSources:Connections:default:ConnectionString", source);
                b.UseSetting("Gateway:WebSql:Enabled", "true");
                b.UseSetting("Gateway:WebSql:AllowDml", "false");
                b.UseSetting("Gateway:WebSql:DefaultDataSourceName", "default");
                b.UseSetting("Gateway:WebSql:CrossSource:Enabled", "true");
                b.UseSetting("Gateway:DataSources:Allowlist:0", "default");
                b.UseSetting("Gateway:WebSql:Cost:MaxStatementCost", "10000");
                b.UseSetting("Gateway:TableCache:Enabled", "true");
                b.UseSetting("Gateway:TableCache:DefaultStorageTier", "Memory");
                b.ConfigureTestServices(services =>
                {
                    RegisterTableCacheUntilFixed(services);
                    DropProductWorkers(services);
                });
            });
            _ = _factory.Server;

            await RegisterCatalogAsync("sales", ("id", "integer"), ("region", "varchar"), ("amount", "decimal"));
            await RegisterCatalogAsync("secrets", ("id", "integer"), ("secret", "varchar"));
            await RegisterCatalogAsync("staff", ("id", "integer"), ("margin", "varchar"));
            await RegisterMaskedAsync("partners", new() { ["iban"] = new MaskingRule { RuleType = "PARTIAL_MASK", KeepSuffix = 4 } }, ("id", "integer"), ("iban", "varchar"));
            await RegisterMaskedAsync("customers", new() { ["iban"] = new MaskingRule { RuleType = "PARTIAL_MASK", KeepSuffix = 4 } }, ("id", "integer"), ("iban", "varchar"));
        }

        public Task DisposeAsync()
        {
            _factory?.Dispose();
            NpgsqlConnection.ClearAllPools();
            return Task.CompletedTask;
        }

        /// <summary>
        /// Workaround for #1645: the host does not register the governed table cache and the product loading itself, because the registration looks the
        /// configuration up through <c>ImplementationInstance</c>, which the web application builder never sets. Remove it once #1645 is fixed.
        /// </summary>
        private static void RegisterTableCacheUntilFixed(IServiceCollection services)
        {
            if (services.Any(d => d.ServiceType == typeof(ProductLoadService)))
            {
                return;
            }

            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Gateway:TableCache:Enabled"] = "true",
                    ["Gateway:TableCache:DefaultStorageTier"] = "Memory",
                })
                .Build();
            Autheris.Api.Extensions.DependencyInjection.TableCacheServiceCollectionExtensions.AddGovernedTableCache(services, configuration);
        }

        private static void DropProductWorkers(IServiceCollection services)
        {
            foreach (var descriptor in services
                         .Where(d => d.ServiceType == typeof(IHostedService) &&
                                     (d.ImplementationType == typeof(ProductScheduleService) || d.ImplementationType == typeof(ProductIdleDropService)))
                         .ToList())
            {
                services.Remove(descriptor);
            }
        }

        private Task RegisterCatalogAsync(string table, params (string Name, string Type)[] columns) => RegisterMaskedAsync(table, [], columns);

        private async Task RegisterMaskedAsync(string table, Dictionary<string, MaskingRule> masks, params (string Name, string Type)[] columns)
        {
            using var scope = Services.CreateScope();
            var repo = scope.ServiceProvider.GetRequiredService<ITableMetadataRepository>();
            var id = Guid.NewGuid();
            await repo.UpsertTableMetadataAsync(new TableMetadata
            {
                Table = new Table
                {
                    Id = id,
                    DisplayName = table,
                    TableName = table,
                    SchemaName = "main",
                    SourceType = "PostgreSql",
                    SourceName = "default",
                    IsActive = true,
                },
                Identifier = new TableIdentifier("default", "main", table),
                Columns = columns.Select(c => new TableColumn { TableId = id, ColumnName = c.Name, DataType = c.Type }).ToList(),
                ColumnMaskingRules = masks,
            });
        }

        /// <summary>Creates a view (and optionally loads and grants it to the test caller).</summary>
        public async Task<ProductHandle> SeedViewAsync(string name, string sql, bool grant, bool load = true)
        {
            var service = Services.GetRequiredService<DataProductService>();
            var created = await service.PutAsync(new ProductPutRequest(
                AdminCaller, ProductSchema, name, DataProductKind.View, sql, OwnerGroup, new LoadSettings(LoadMode.OnDemand, TtlMinutes: 5), RowLimit));
            if (load)
            {
                await Services.GetRequiredService<ProductLoadService>().LoadAsync(created);
            }

            var handle = new ProductHandle(created, $"{ProductSource.Name}.{SemanticVirtualTables.DomainSchema()}.{ProductSchema}{ProductSource.Separator}{name}");
            if (grant)
            {
                await GrantAsync(new TableIdentifier(ProductSource.Name, SemanticVirtualTables.DomainSchema(), ProductSchema + ProductSource.Separator + name));
            }

            return handle;
        }

        public async Task OverrideMaskAsync(string table, string column, MaskFunction function)
        {
            var metadata = (await Services.GetRequiredService<ITableMetadataRepository>().GetTableMetadataAsync(new TableIdentifier("default", "main", table)))!;
            await Services.GetRequiredService<IClassificationRepository>().UpsertColumnMaskOverrideAsync(new ColumnMaskOverride
            {
                Scope = ClassificationScopes.Local,
                TableColumnId = metadata.GetColumn(column)!.Id.ToString(),
                MaskFunction = function,
                UpdatedBy = "test",
                UpdatedAt = DateTimeOffset.UtcNow,
            });
        }

        /// <summary>Shows the stored values of a column to every reader of the product, loads it and grants it to the test caller.</summary>
        public async Task DeclassifyAsync(ProductHandle handle, string column)
        {
            var name = handle.Created.Name;
            var declassified = handle.Created with
            {
                Version = handle.Created.Version + 1,
                Columns = [.. handle.Created.Columns.Select(c => c.Name != column ? c : c with { Class = ProductColumnClass.NonPii, DeclassifiedBy = Admin.Value, DeclassificationReason = "Reviewed for this report." })],
            };
            (await Services.GetRequiredService<IDataProductRepository>().ReplaceProductAsync(declassified, handle.Created.Version, definitionRevision: null)).ShouldNotBeNull();
            await Services.GetRequiredService<ProductLoadService>().LoadAsync(declassified);
            await GrantAsync(new TableIdentifier(ProductSource.Name, SemanticVirtualTables.DomainSchema(), ProductSchema + ProductSource.Separator + name));
        }

        public Task LoadAsync(ProductHandle handle) => Services.GetRequiredService<ProductLoadService>().LoadAsync(handle.Created);

        /// <summary>Stores another definition under the same declared base objects and loads it; the load must fail.</summary>
        public async Task<ProductLoadException> LoadWithDefinitionAsync(ProductHandle handle, string definition)
        {
            var repository = Services.GetRequiredService<IDataProductRepository>();
            var tampered = handle.Created with { Definition = definition, DefinitionHash = ProductDefinitions.Hash(definition), Version = handle.Created.Version + 1 };
            (await repository.ReplaceProductAsync(tampered, handle.Created.Version, definitionRevision: null)).ShouldNotBeNull();
            return await Should.ThrowAsync<ProductLoadException>(() => Services.GetRequiredService<ProductLoadService>().LoadAsync(tampered));
        }

        private async Task GrantAsync(TableIdentifier target)
        {
            var meta = await Services.GetRequiredService<ITableMetadataRepository>().GetTableMetadataAsync(target)
                       ?? throw new InvalidOperationException($"The catalog object '{target}' is missing.");
            var consentId = Guid.NewGuid();
            var now = DateTimeOffset.UtcNow;
            await Services.GetRequiredService<IGovernanceRepository>().CreateConsentAsync(new Consent
            {
                Id = consentId,
                TableId = meta.Table.Id,
                TableIdentifier = target,
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(ReaderSid),
                ValidFrom = now.AddDays(-1),
                ValidTo = now.AddDays(30),
                ColumnRules = meta.Columns.Select(c => new ConsentColumnRule
                {
                    Id = Guid.NewGuid(),
                    ConsentId = consentId,
                    TableColumnId = c.Id,
                    ColumnName = c.ColumnName,
                    AccessLevel = ColumnAccessLevel.Clear,
                }).ToList(),
            });
        }

        private HttpClient Client()
        {
            var client = _factory!.CreateClient();
            client.DefaultRequestHeaders.Add("X-Test-User-Sid", ReaderSid);
            client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
            return client;
        }

        public async Task<(HttpStatusCode Status, JsonDocument Body)> SqlAsync(string sql)
        {
            using var client = Client();
            using var response = await client.PostAsJsonAsync("/api/v1/sql", new { sql });
            var text = await response.Content.ReadAsStringAsync();
            return (response.StatusCode, JsonDocument.Parse(text.Length == 0 ? "{}" : text));
        }

        public async Task<List<string>> ReadIdsAsync(ProductHandle product)
        {
            var (status, body) = await SqlAsync($"SELECT id FROM {product.ObjectName} ORDER BY id");
            using (body)
            {
                status.ShouldBe(HttpStatusCode.OK, body.RootElement.ToString());
                return FederatedVirtualFilterWebApiFixture.RowsOf(body.RootElement).Select(r => r["id"]?.ToString() ?? "NULL").ToList();
            }
        }
    }

    public sealed record ProductHandle(DataProduct Created, string ObjectName);
}
