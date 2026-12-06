using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Parity.Dialects;
using Microsoft.Extensions.DependencyInjection;

namespace Autheris.Tests.Parity.Products;

/// <summary>Creation of the products, their loads and the grants of the rows (everything the rows read is made through the production services).</summary>
public sealed partial class ParityProductHostFixture
{
    private const string SingleSourceSql = "SELECT id, region, amount FROM default.public.parity_sales";

    private static readonly Sid Admin = new("S-1-5-21-1001");
    private static readonly Sid OwnerGroup = new("S-1-5-21-2002");
    private static readonly Sid SyncIdentity = new("S-1-5-21-9002");
    private static readonly LoadSettings ScheduleHourly = new(LoadMode.Schedule, Interval: TimeSpan.FromHours(1));

    private ProductCaller AdminCaller => new(Admin, Tenant, IsDataProductAdmin: true);

    private DataProductService ProductService => Services.GetRequiredService<DataProductService>();

    private async Task SeedProductsAsync()
    {
        // P1: view, schedule, single source. P3, P4, P5, P6, P7 and P12 are single source views too, one per row so no row shares state.
        var p1 = await CreateViewAsync("p1", "p1_single_source", SingleSourceSql, ScheduleHourly);
        await LoadAsync(p1);
        await GrantAsync(p1);

        // P2: view over two sources (PostgreSQL databases "default" and "second"); the join keeps the four ids both seeds share.
        var p2 = await CreateViewAsync(
            "p2", "p2_two_sources",
            "SELECT a.id, a.region, b.amount FROM default.public.parity_sales a JOIN second.public.parity_sales b ON a.id = b.id", ScheduleHourly);
        await LoadAsync(p2);
        await GrantAsync(p2);

        // P3: loaded, but no grant at all (default deny).
        var p3 = await CreateViewAsync("p3", "p3_no_grant", SingleSourceSql, ScheduleHourly);
        await LoadAsync(p3);

        // P4: a deny on the base object does not reach the product, the grant on the product opens it.
        var p4 = await CreateViewAsync("p4", "p4_base_denied", "SELECT id, region, amount FROM default.public." + DeniedBaseTable, ScheduleHourly);
        await LoadAsync(p4);
        await GrantAsync(p4);
        await DenyBaseObjectAsync(new TableIdentifier("default", ParityPostgresHostFixture.Schema, DeniedBaseTable));

        // P5: a PiiMasked column stays masked even with a clear rule.
        var p5 = await CreateViewAsync("p5", "p5_pii_masked", SingleSourceSql, ScheduleHourly);
        await ProductService.ClassifyColumnAsync(AdminCaller, p5.Schema, p5.Name, "amount", ProductColumnClass.PiiMasked, reason: null);
        await LoadAsync(p5);
        await GrantAsync(p5);

        // P6: a PiiClearEligible column is clear with a clear rule on the grant.
        var p6 = await CreateViewAsync("p6", "p6_clear_eligible", SingleSourceSql, ScheduleHourly);
        await ProductService.ClassifyColumnAsync(
            AdminCaller, p6.Schema, p6.Name, "amount", ProductColumnClass.PiiClearEligible, "Parity fixture: approved for clear access with a clear rule");
        await LoadAsync(p6);
        await GrantAsync(p6);

        // P7: a row policy on the product grant (region = North).
        var p7 = await CreateViewAsync("p7", "p7_row_policy", SingleSourceSql, ScheduleHourly);
        await LoadAsync(p7);
        await GrantAsync(p7, rowFilters: [("region", "EQ", "string", "\"North\"")]);

        // P8: the result is older than MaxStaleness (5 minutes) and no worker refreshes it.
        var p8 = await CreateViewAsync("p8", "p8_stale", SingleSourceSql, ScheduleHourly with { MaxStalenessMinutes = 5 });
        await LoadAsync(p8);
        await GrantAsync(p8);
        BackdateResult(p8, TimeSpan.FromMinutes(30));

        await SeedProductOverProductAsync(p1);

        // P12: a retired product answers like a product that never existed, although its grant is still there.
        var p12 = await CreateViewAsync("p12", "p12_retired", SingleSourceSql, ScheduleHourly);
        await LoadAsync(p12);
        await GrantAsync(p12);
        await ProductService.RetireAsync(AdminCaller, p12.Schema, p12.Name);

        // P13: onDemand with a one-minute ttl, not loaded: the first read loads it, a back-dated result is reloaded by the next read.
        // One product per channel, so every channel exercises the first-read load.
        foreach (var channel in DataProductChannels.ReadChannels)
        {
            var key = P13Key(channel);
            await CreateViewAsync(key, key + "_on_demand", SingleSourceSql, new LoadSettings(LoadMode.OnDemand, TtlMinutes: 1));
            await GrantAsync(this[key]);
        }

        // Control of the non-routing channels (GraphQL, OData): the caller may read this base table, so a rejection of a product there is no auth artefact.
        await GrantAsync(BaseTable);

        await SeedProceduresAsync();
    }

    /// <summary>P9: a definition that reads another product. The load must fail, so every channel rejects the product (fail closed).</summary>
    private async Task SeedProductOverProductAsync(ParityProduct inner)
    {
        var name = "p9_product_over_product";
        _products["p9"] = Describe(name);
        DataProduct created;
        try
        {
            created = await ProductService.PutAsync(new ProductPutRequest(
                AdminCaller, ProductSchema, name, DataProductKind.View,
                $"SELECT id, region, amount FROM {inner.ObjectName}", OwnerGroup, ScheduleHourly));
        }
        catch (ProductException ex)
        {
            P9Outcome = "definition refused at creation: " + ex.Code;
            return;
        }

        try
        {
            await Services.GetRequiredService<ProductLoadService>().LoadAsync(created);
            P9Outcome = "created and loaded (unexpected: the load of a product over a product must fail)";
        }
        catch (ProductLoadException ex)
        {
            P9Outcome = "created, load refused: " + ex.Code;
        }

        await GrantAsync(_products["p9"]);
    }

    /// <summary>P10 and P11: procedure products over PostgreSQL objects, created through the git sync path (it registers the procedure at runtime).</summary>
    private async Task SeedProceduresAsync()
    {
        const string readName = "p10_sales_by_region";
        const string writeName = "p11_touch_sale";
        var files = new[]
        {
            new ProductSyncFile($"{ProductSchema}/{readName}.proc.yaml", ReadProcedureYaml(readName)),
            new ProductSyncFile($"{ProductSchema}/{writeName}.proc.yaml", WriteProcedureYaml(writeName)),
        };
        var caller = new ProductCaller(SyncIdentity, Tenant, IsDataProductAdmin: false, ViaSyncPath: true);
        await Services.GetRequiredService<ProductSyncService>().ApplyAsync(new ProductSyncRequest(caller, "0123456789abcdef", files));
        _products["p10"] = Describe(readName);
        _products["p11"] = Describe(writeName);
        await GrantAsync(_products["p10"]);
        await GrantAsync(_products["p11"], columns: false, writeRules: [new WriteRule(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.AllRows)]);
    }

    private static string ReadProcedureYaml(string name) =>
        $"name: {name}\n" +
        $"schema: {ProductSchema}\n" +
        $"owner_group_sid: {OwnerGroup.Value}\n" +
        "data_source: default\n" +
        "procedure: public.fn_parity_sales_by_region\n" +
        "kind: tvf\n" +
        "mode: read\n" +
        "rls: session-context\n" +
        "parameters:\n" +
        "  - name: p_region\n" +
        "    type: nvarchar(64)\n" +
        "    required: true\n" +
        "result_table: public.parity_sales\n" +
        "referenced_tables:\n" +
        "  - public.parity_sales\n" +
        "outputs:\n" +
        "  - name: id\n" +
        "    type: int\n" +
        "  - name: region\n" +
        "    type: nvarchar(64)\n" +
        "  - name: qty\n" +
        "    type: int\n" +
        "cleared_columns:\n" +
        "  - id\n" +
        "  - region\n" +
        "  - qty\n" +
        "cleared_reason: Parity fixture approves the declared outputs for product consumers\n";

    private static string WriteProcedureYaml(string name) =>
        $"name: {name}\n" +
        $"schema: {ProductSchema}\n" +
        $"owner_group_sid: {OwnerGroup.Value}\n" +
        "data_source: default\n" +
        "procedure: public.sp_parity_touch_sale\n" +
        "kind: procedure\n" +
        "mode: write\n" +
        "rls: session-context\n" +
        "parameters:\n" +
        "  - name: p_id\n" +
        "    type: int\n" +
        "    required: true\n" +
        "result_table: public.parity_sales\n" +
        "referenced_tables:\n" +
        "  - public.parity_sales\n" +
        "outputs:\n" +
        "  - name: id\n" +
        "    type: int\n" +
        "cleared_columns:\n" +
        "  - id\n" +
        "cleared_reason: Parity fixture approves the declared outputs for product consumers\n";

    private async Task<ParityProduct> CreateViewAsync(string key, string name, string sql, LoadSettings load)
    {
        await ProductService.PutAsync(new ProductPutRequest(AdminCaller, ProductSchema, name, DataProductKind.View, sql, OwnerGroup, load));
        return _products[key] = Describe(name);
    }

    private async Task LoadAsync(ParityProduct product)
    {
        var current = await ProductService.GetAsync(AdminCaller, product.Schema, product.Name);
        await Services.GetRequiredService<ProductLoadService>().LoadAsync(current);
    }

    /// <summary>A grant of the test caller on the product object: clear rules on every column (<paramref name="columns"/>), optional row policy and write rules.</summary>
    private Task GrantAsync(
        ParityProduct product,
        bool columns = true,
        IReadOnlyList<(string Column, string Operator, string ValueType, string ValueJson)>? rowFilters = null,
        IReadOnlyList<WriteRule>? writeRules = null) => GrantAsync(product.Identifier, columns, rowFilters, writeRules);

    /// <summary>The key of the P13 product of a channel.</summary>
    public static string P13Key(string channel) => "p13_" + channel.ToLowerInvariant();

    /// <summary>The base table the control reads of the non-routing channels use.</summary>
    public static TableIdentifier BaseTable { get; } = new("default", ParityPostgresHostFixture.Schema, Seed.ParitySeed.SalesTable);

    private async Task GrantAsync(
        TableIdentifier target,
        bool columns = true,
        IReadOnlyList<(string Column, string Operator, string ValueType, string ValueJson)>? rowFilters = null,
        IReadOnlyList<WriteRule>? writeRules = null)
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
            TenantId = Tenant,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(ReaderSid),
            ValidFrom = now.AddDays(-1),
            ValidTo = now.AddDays(30),
            ColumnRules = columns
                ? meta.Columns.Select(c => new ConsentColumnRule
                {
                    Id = Guid.NewGuid(),
                    ConsentId = consentId,
                    TableColumnId = c.Id,
                    ColumnName = c.ColumnName,
                    AccessLevel = ColumnAccessLevel.Clear,
                }).ToList()
                : [],
            RowFilters = (rowFilters ?? []).Select(f => new ConsentRowFilter
            {
                ConsentId = consentId,
                TableColumnId = meta.Columns.Single(c => string.Equals(c.ColumnName, f.Column, StringComparison.OrdinalIgnoreCase)).Id,
                ColumnName = f.Column,
                Operator = f.Operator,
                ValueType = f.ValueType,
                ValueJson = f.ValueJson,
            }).ToList(),
            WriteRules = writeRules ?? [],
        });
    }

    /// <summary>An explicit deny of the test caller on a base object (no column rules: the object is denied as a whole).</summary>
    private async Task DenyBaseObjectAsync(TableIdentifier table)
    {
        var meta = await Services.GetRequiredService<ITableMetadataRepository>().GetTableMetadataAsync(table)
                   ?? throw new InvalidOperationException($"The catalog object '{table}' is missing.");
        var now = DateTimeOffset.UtcNow;
        await Services.GetRequiredService<IGovernanceRepository>().CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableId = meta.Table.Id,
            TableIdentifier = table,
            TenantId = Tenant,
            Effect = ConsentEffect.Deny,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(ReaderSid),
            ValidFrom = now.AddDays(-1),
            ValidTo = now.AddDays(30),
        });
    }
}
