namespace Autheris.Tests.Integration.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// A release that adds a protected column to an existing table, through the real host, catalog and PostgreSQL source: the manifest sync
/// registers the column masked, the governance import decides about it, and no reader of any replica sees its clear value before.
/// </summary>
[Trait("Category", "Security")]
public sealed class DbtNewColumnsPostgreSqlTests : IAsyncLifetime
{
    private const string ReaderSid = "S-1-5-21-2082-1";
    private const string Secret = "call her at home";
    private static readonly TableIdentifier Orders = new("warehouse", "public", "orders");

    private string _source = string.Empty;
    private string _governance = string.Empty;
    private WebApplicationFactory<Program> _host = null!;
    private WebApplicationFactory<Program> _replica = null!;

    public async Task InitializeAsync()
    {
        _source = PostgresDataSource.Create("newcols", """
            CREATE TABLE public.orders (id INTEGER PRIMARY KEY, amount INTEGER);
            INSERT INTO public.orders VALUES (1, 10), (2, 20);
            """);
        _governance = GovernanceTestDatabase.Create("newcols");
        _host = CreateHost();
        (await SyncAsync(Manifest("id", "amount"))).GetProperty("createdTables").GetArrayLength().ShouldBe(1);

        using var scope = _host.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var table = (await repo.GetTableMetadataAsync(Orders))!;
        foreach (var kind in new[] { PermissionGrantKind.Data, PermissionGrantKind.Unmask })
        {
            // A grant without column rules and an unmask grant over the whole table: both cover every ordinary column.
            await repo.CreateConsentAsync(new Consent
            {
                Id = Guid.NewGuid(),
                TableId = table.Table.Id,
                TableIdentifier = Orders,
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(ReaderSid),
                GrantKind = kind,
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(1)
            });
        }

        _replica = CreateHost();
    }

    public Task DisposeAsync()
    {
        _host?.Dispose();
        _replica?.Dispose();
        NpgsqlConnection.ClearAllPools();
        return Task.CompletedTask;
    }

    [RequiresContainerRuntimeFact]
    public async Task New_column_is_masked_from_the_sync_until_the_governance_import_decides()
    {
        foreach (var host in new[] { _host, _replica })
        {
            (await ReadAsync(host, "SELECT id, amount FROM warehouse.public.orders")).ShouldContain("20");
        }

        await ExecuteSourceAsync($"ALTER TABLE public.orders ADD COLUMN customer_note TEXT; UPDATE public.orders SET customer_note = '{Secret}'");
        var manifest = Manifest("id", "amount", "customer_note", "custmer_nte");
        var governance = Governance("customer_note", """{ "masking_rule": "MASK_EMAIL" }""");

        // The dry runs of the pipeline, before anything is written.
        var syncPlan = await SyncAsync(manifest, dryRun: true);
        syncPlan.GetProperty("addedColumns").EnumerateArray().Select(c => c.GetProperty("column").GetString()).ShouldBe(["customer_note"]);
        var skipped = syncPlan.GetProperty("skippedColumns").EnumerateArray().ShouldHaveSingleItem();
        (skipped.GetProperty("column").GetString(), skipped.GetProperty("reason").GetString()).ShouldBe(("custmer_nte", "COLUMN_NOT_IN_SOURCE"));
        (await ColumnsAsync()).ShouldBe(["id", "amount"], ignoreOrder: true);

        var (planStatus, plan) = await GovernAsync(governance, dryRun: true);
        planStatus.ShouldBe(HttpStatusCode.OK, plan.ToString());
        plan.GetProperty("unknownColumns")[0].GetProperty("code").GetString().ShouldBe("COLUMN_AWAITS_SYNC");
        var (typoStatus, typo) = await GovernAsync(Governance("custmer_nte", """{ "masking_rule": "REDACT" }"""), dryRun: true);
        typoStatus.ShouldBe(HttpStatusCode.BadRequest);
        typo.GetProperty("unknownColumns")[0].GetProperty("code").GetString().ShouldBe("COLUMN_UNKNOWN");
        (await GovernAsync(governance)).Status.ShouldBe(HttpStatusCode.BadRequest);

        // The sync registers the column; a second sync changes nothing about its protection.
        for (var run = 0; run < 2; run++)
        {
            (await SyncAsync(manifest)).GetProperty("addedColumnsCount").GetInt32().ShouldBe(run == 0 ? 1 : 0);
            foreach (var host in new[] { _host, _replica })
            {
                foreach (var sql in new[]
                {
                    "SELECT id, customer_note FROM warehouse.public.orders",
                    "SELECT * FROM warehouse.public.orders",
                    "SELECT MAX(customer_note) AS n FROM warehouse.public.orders",
                    $"SELECT id FROM warehouse.public.orders WHERE customer_note = '{Secret}'"
                })
                {
                    (await ReadAsync(host, sql)).ShouldNotContain(Secret, customMessage: sql);
                }
            }

            (await ReadAsync(_host, "SELECT id, customer_note FROM warehouse.public.orders")).ShouldContain("***");
            using var filtered = await Reader(_host).PostAsJsonAsync("/api/v1/sql", new { sql = $"SELECT id FROM warehouse.public.orders WHERE customer_note = '{Secret}'" });
            filtered.IsSuccessStatusCode.ShouldBeFalse("a masked column cannot be filtered on");
            var plan1 = await DryRunAsync("SELECT id, customer_note FROM warehouse.public.orders");
            (plan1.GetProperty("verdict").GetString(), plan1.GetProperty("maskedColumns")[0].GetProperty("column").GetString()).ShouldBe(("ALLOWED", "customer_note"));
            (await DryRunAsync($"SELECT id FROM warehouse.public.orders WHERE customer_note = '{Secret}'")).GetProperty("verdict").GetString().ShouldBe("DENIED");
        }

        (await RuleAsync())!.AwaitingDecision.ShouldBeTrue();

        // The import decides; from then on the unmask grant of the reader counts as for every masked column.
        var (status, body) = await GovernAsync(governance);
        status.ShouldBe(HttpStatusCode.OK, body.ToString());
        var rule = (await RuleAsync()).ShouldNotBeNull();
        (rule.RuleType, rule.AwaitingDecision).ShouldBe(("MASK_EMAIL", false));
        (await ReadAsync(_host, "SELECT id, customer_note FROM warehouse.public.orders")).ShouldContain(Secret);
    }

    [RequiresContainerRuntimeFact]
    public async Task Classification_by_a_steward_decides_and_a_declared_normal_sensitivity_releases()
    {
        await ExecuteSourceAsync($"ALTER TABLE public.orders ADD COLUMN note_a TEXT; ALTER TABLE public.orders ADD COLUMN note_b TEXT; UPDATE public.orders SET note_a = '{Secret}', note_b = '{Secret}'");
        (await SyncAsync(Manifest("id", "amount", "note_a", "note_b"))).GetProperty("addedColumnsCount").GetInt32().ShouldBe(2);

        var patch = await Admin().PatchAsync(
            "/api/v1/catalog/columns/warehouse.public.orders.note_a/classification?scope=global",
            JsonContent.Create(new { codes = new { add = new[] { "PII" } } }));
        patch.StatusCode.ShouldBe(HttpStatusCode.OK, await patch.Content.ReadAsStringAsync());
        (await RuleAsync("note_a")).ShouldNotBeNull().AwaitingDecision.ShouldBeFalse();
        (await RuleAsync("note_b")).ShouldNotBeNull().AwaitingDecision.ShouldBeTrue();

        (await GovernAsync(Governance("note_b", """{ "sensitivity": "NORMAL" }"""))).Status.ShouldBe(HttpStatusCode.OK);
        (await RuleAsync("note_b")).ShouldBeNull();
        (await ReadAsync(_host, "SELECT note_b FROM warehouse.public.orders")).ShouldContain(Secret);
    }

    [RequiresContainerRuntimeFact]
    public async Task Sync_without_adding_columns_reports_them_only()
    {
        await ExecuteSourceAsync("ALTER TABLE public.orders ADD COLUMN customer_note TEXT");
        var manifest = Manifest("id", "amount", "customer_note");

        var result = await SyncAsync(manifest, query: "?addColumns=false");

        result.GetProperty("addedColumnsCount").GetInt32().ShouldBe(0);
        result.GetProperty("skippedColumns").EnumerateArray().ShouldHaveSingleItem().GetProperty("reason").GetString().ShouldBe("NOT_REQUESTED");
        (await ColumnsAsync()).ShouldBe(["id", "amount"], ignoreOrder: true);
    }

    [RequiresContainerRuntimeFact]
    public async Task Governance_import_registers_a_protected_column_of_a_table_granted_in_unity_catalog()
    {
        await ExecuteSourceAsync($"ALTER TABLE public.orders ADD COLUMN customer_note TEXT; UPDATE public.orders SET customer_note = '{Secret}'");
        using var granted = CreateHost(b => b.ConfigureTestServices(services => services.Replace(ServiceDescriptor.Singleton<ISourceColumnProbe>(
            new FakeSourceColumnProbe(SourceColumnProbeStatus.GrantedInUnityCatalog, "customer_note")))));

        (await SyncAsync(Manifest("id", "amount", "customer_note"), host: granted)).GetProperty("skippedColumns")[0].GetProperty("reason").GetString().ShouldBe("UNITY_CATALOG_GRANT");
        var (status, body) = await GovernAsync(Governance("customer_note", """{ "sensitivity": "HIGH", "data_type": "text" }"""), host: granted);

        status.ShouldBe(HttpStatusCode.OK, body.ToString());
        body.GetProperty("unknownColumns")[0].GetProperty("code").GetString().ShouldBe("COLUMN_REGISTERED");
        var table = await TableAsync();
        table.Columns.Single(c => c.ColumnName == "customer_note").DataType.ShouldBe("text");
        table.ColumnMaskingRules["customer_note"].AwaitingDecision.ShouldBeFalse();
        table.ColumnClassifications.ShouldContainKey("customer_note");
    }

    [RequiresContainerRuntimeFact]
    public async Task Source_that_cannot_be_reached_adds_nothing_and_says_so()
    {
        using var unreachable = CreateHost(b => b.UseSetting(
            "Gateway:DataSources:Connections:warehouse:ConnectionString", "Host=127.0.0.1;Port=1;Database=x;Username=x;Password=x;Timeout=1"));

        var result = await SyncAsync(Manifest("id", "amount", "customer_note"), host: unreachable);

        result.GetProperty("addedColumnsCount").GetInt32().ShouldBe(0);
        result.GetProperty("skippedColumns").EnumerateArray().ShouldHaveSingleItem().GetProperty("reason").GetString().ShouldBe("SOURCE_UNAVAILABLE");
        (await ColumnsAsync()).ShouldBe(["id", "amount"], ignoreOrder: true);
    }

    private WebApplicationFactory<Program> CreateHost(Action<IWebHostBuilder>? configure = null) => new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
    {
        builder.UseEnvironment("Development");
        builder.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
        DbtWorkspaceTestSettings.Apply((k, v) => builder.UseSetting(k, v));
        builder.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "1000");
        builder.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
        builder.UseSetting("Gateway:GovernanceDb:ConnectionString", _governance);
        builder.UseSetting("Gateway:DataSources:Connections:warehouse:Provider", "PostgreSql");
        builder.UseSetting("Gateway:DataSources:Allowlist:0", "warehouse");
        builder.UseSetting("Gateway:DataSources:Connections:warehouse:ConnectionString", _source);
        builder.UseSetting("Gateway:DataSources:Connections:warehouse:DefaultSchema", "public");
        builder.UseSetting("Gateway:WebSql:Enabled", "true");
        builder.UseSetting("Gateway:WebSql:DefaultDataSourceName", "warehouse");
        builder.UseSetting("Gateway:Dbt:CreateMissingTables", "true");
        builder.UseSetting("Gateway:Dbt:ActivateNewTables", "true");
        configure?.Invoke(builder);
    });

    private HttpClient Admin(WebApplicationFactory<Program>? host = null)
    {
        var client = (host ?? _host).CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin,GOVERNANCE_ADMIN,GatewayAdmin");
        return client;
    }

    private static HttpClient Reader(WebApplicationFactory<Program> host)
    {
        var client = host.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", ReaderSid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
        return client;
    }

    private async Task<JsonElement> DryRunAsync(string sql)
    {
        var response = await Reader(_host).PostAsJsonAsync("/api/v1/sql", new { sql, dryRun = true });
        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private async Task<JsonElement> SyncAsync(string manifest, bool dryRun = false, WebApplicationFactory<Program>? host = null, string? query = null)
    {
        var response = await Admin(host).PostAsync($"/api/v1/integrations/dbt/sync{query ?? (dryRun ? "?dryRun=true" : string.Empty)}", new StringContent(manifest, Encoding.UTF8, "application/json"));
        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> GovernAsync(string payload, bool dryRun = false, WebApplicationFactory<Program>? host = null)
    {
        var response = await Admin(host).PostAsync($"/api/v1/integrations/dbt/governance{(dryRun ? "?dryRun=true" : string.Empty)}", new StringContent(payload, Encoding.UTF8, "application/json"));
        return (response.StatusCode, await response.Content.ReadFromJsonAsync<JsonElement>());
    }

    private static async Task<string> ReadAsync(WebApplicationFactory<Program> host, string sql) =>
        await (await Reader(host).PostAsJsonAsync("/api/v1/sql", new { sql })).Content.ReadAsStringAsync();

    private async Task<TableMetadata> TableAsync()
    {
        using var scope = _host.Services.CreateScope();
        return (await scope.ServiceProvider.GetRequiredService<ITableMetadataRepository>().GetTableMetadataAsync(Orders))!;
    }

    private async Task<IEnumerable<string>> ColumnsAsync() => (await TableAsync()).Columns.Select(c => c.ColumnName);

    private async Task<MaskingRule?> RuleAsync(string column = "customer_note") => (await TableAsync()).ColumnMaskingRules.GetValueOrDefault(column);

    private async Task ExecuteSourceAsync(string sql)
    {
        await using var connection = new NpgsqlConnection(_source);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }

    private static string Manifest(params string[] columns) =>
        "{ \"metadata\": { \"dbt_version\": \"1.8.0\" }, \"sources\": {}, \"nodes\": { \"model.shop.orders\": { \"name\": \"orders\", \"database\": \"warehouse\", \"schema\": \"public\", "
        + "\"config\": { \"materialized\": \"table\" }, \"tags\": [], \"meta\": {}, \"depends_on\": { \"nodes\": [] }, \"columns\": {"
        + string.Join(",", columns.Select(c => $"\"{c}\": {{ \"name\": \"{c}\", \"data_type\": \"{(c is "id" or "amount" ? "integer" : "text")}\", \"tags\": [], \"meta\": {{}} }}")) + "} } } }";

    private static string Governance(string column, string declaration) =>
        "{ \"classifications\": [ { \"database\": \"warehouse\", \"schema\": \"public\", \"table\": \"orders\", \"columns\": { \"" + column + "\": " + declaration + " } } ] }";
}
