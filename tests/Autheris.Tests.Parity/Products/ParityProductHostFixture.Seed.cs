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

    /// <summary>
    /// Explicit row limit of every fixture view. Without a limit the stage-1 load asks for the hard maximum of 1,000,000 rows and the cost estimate
    /// (0.5 per row) exceeds <c>WebSql:Cost:MaxStatementCost</c> (10000) of the parity host (#1646). The estimate of a <c>MaxRows + 1</c> statement is
    /// base 1 + ceil(0.5 * 101) = 51 + unbounded-scan penalty 50 = 102 (single table), plus 25 for the join of P2 = 127: far below the ceiling; the seeds
    /// hold at most 18 rows.
    /// </summary>
    private static readonly ProductLimits RowLimit = new(MaxRows: 100);

    private async Task SeedProductsAsync()
    {
        // P1: view, schedule, single source. P3, P4, P5, P6, P7 and P12 are single source views too, one per row so no row shares state.
        await SeedViewAsync("p1", "p1_single_source", SingleSourceSql, ScheduleHourly);

        // P2: view over two sources (PostgreSQL databases "default" and "second"); the join keeps the four ids both seeds share.
        await SeedViewAsync(
            "p2", "p2_two_sources",
            "SELECT a.id, a.region, b.amount FROM default.public.parity_sales a JOIN second.public.parity_sales b ON a.id = b.id", ScheduleHourly);

        // P3: loaded, but no grant at all (default deny).
        await SeedViewAsync("p3", "p3_no_grant", SingleSourceSql, ScheduleHourly, grant: false);

        // P4: a deny on the base object does not reach the product, the grant on the product opens it.
        await SeedViewAsync(
            "p4", "p4_base_denied", "SELECT id, region, amount FROM default.public." + DeniedBaseTable, ScheduleHourly,
            after: _ => DenyBaseObjectAsync(new TableIdentifier("default", ParityPostgresHostFixture.Schema, DeniedBaseTable)));

        // P5: a PiiMasked column stays masked even with a clear rule.
        await SeedViewAsync(
            "p5", "p5_pii_masked", SingleSourceSql, ScheduleHourly,
            beforeLoad: p => ProductService.ClassifyColumnAsync(AdminCaller, p.Schema, p.Name, "amount", ProductColumnClass.PiiMasked, reason: null));

        // P6: a PiiClearEligible column is clear with a clear rule on the grant.
        await SeedViewAsync(
            "p6", "p6_clear_eligible", SingleSourceSql, ScheduleHourly,
            beforeLoad: p => ProductService.ClassifyColumnAsync(
                AdminCaller, p.Schema, p.Name, "amount", ProductColumnClass.PiiClearEligible, "Parity fixture: approved for clear access with a clear rule"));

        // P7: a row policy on the product grant (region = North).
        await SeedViewAsync("p7", "p7_row_policy", SingleSourceSql, ScheduleHourly, rowFilters: [("region", "EQ", "string", "\"North\"")]);

        // P8: the result is older than MaxStaleness (5 minutes) and no worker refreshes it.
        await SeedViewAsync("p8", "p8_stale", SingleSourceSql, ScheduleHourly with { MaxStalenessMinutes = 5 }, after: p => { BackdateResult(p, TimeSpan.FromMinutes(30)); return Task.CompletedTask; });

        await SeedProductOverProductAsync(_products["p1"]);

        // P12: a retired product answers like a product that never existed, although its grant is still there.
        await SeedViewAsync("p12", "p12_retired", SingleSourceSql, ScheduleHourly, after: p => ProductService.RetireAsync(AdminCaller, p.Schema, p.Name));

        // P13: onDemand with a one-minute ttl, not loaded: the first read loads it, a back-dated result is reloaded by the next read.
        // One product per channel, so every channel exercises the first-read load.
        foreach (var channel in DataProductChannels.ReadChannels)
        {
            var key = P13Key(channel);
            await SeedViewAsync(key, key + "_on_demand", SingleSourceSql, new LoadSettings(LoadMode.OnDemand, TtlMinutes: 1), loadResult: false);
        }

        // Control of the non-routing channels (GraphQL, OData): the caller may read this base table, so a rejection of a product there is no auth artefact.
        await Step("control", "grant", () => GrantAsync(BaseTable));

        await SeedDefaultLimitsProductAsync();
        await SeedDefinerWithoutGrantProductAsync();
        await SeedProceduresAsync();
    }

    /// <summary>
    /// P0 (#1653): a product loaded without a grant of its definer principal on the base objects. Its load is expected to fail today; the outcome is
    /// recorded, never thrown.
    /// </summary>
    private async Task SeedDefinerWithoutGrantProductAsync()
    {
        try
        {
            var created = await ProductService.PutAsync(new ProductPutRequest(
                AdminCaller, ProductSchema, "p0_definer", DataProductKind.View, SingleSourceSql, OwnerGroup, ScheduleHourly, RowLimit));
            await Services.GetRequiredService<ProductLoadService>().LoadAsync(created);
            DefinerLoadsWithoutBaseGrant = true;
            DefinerOutcome = "loaded";
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            DefinerLoadsWithoutBaseGrant = false;
            DefinerOutcome = $"{Describe(ex)}; stage-1 error: {LoadError("p0_definer") ?? "none captured"}";
        }
    }

    /// <summary>Whether a product loads without a grant of its definer principal on the base objects (it does not today, #1653).</summary>
    public bool DefinerLoadsWithoutBaseGrant { get; private set; }

    /// <summary>The recorded outcome of the load of <c>p0_definer</c>.</summary>
    public string DefinerOutcome { get; private set; } = "not attempted";

    /// <summary>
    /// Workaround for #1653: an Allow consent of the definer principal (<c>product:&lt;id&gt;</c>, the primary SID claim of <see cref="ProductDefiner"/>)
    /// on every base object, clear on all columns. Keyed to the product principal only, so the caller's grants and denies are untouched.
    /// </summary>
    private async Task GrantDefinerAsync(ParityProduct product)
    {
        var current = await ProductService.GetAsync(AdminCaller, product.Schema, product.Name);
        var definerSid = new Sid("product:" + current.Id.ToString("N"));
        var repository = Services.GetRequiredService<ITableMetadataRepository>();
        var governance = Services.GetRequiredService<IGovernanceRepository>();
        foreach (var baseObject in current.BaseObjects)
        {
            var meta = await repository.GetTableMetadataAsync(baseObject)
                       ?? throw new InvalidOperationException($"The catalog object '{baseObject}' is missing.");
            var consentId = Guid.NewGuid();
            var now = DateTimeOffset.UtcNow;
            await governance.CreateConsentAsync(new Consent
            {
                Id = consentId,
                TableId = meta.Table.Id,
                TableIdentifier = baseObject,
                TenantId = Tenant,
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = definerSid,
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
    }

    /// <summary>P0 (#1646): a product without explicit limits. Its load is expected to fail today; the outcome is recorded, never thrown.</summary>
    private async Task SeedDefaultLimitsProductAsync()
    {
        try
        {
            var created = await ProductService.PutAsync(new ProductPutRequest(
                AdminCaller, ProductSchema, "p0_default_limits", DataProductKind.View, "SELECT id FROM default.public.parity_sales", OwnerGroup, ScheduleHourly));
            await Services.GetRequiredService<ProductLoadService>().LoadAsync(created);
            DefaultLimitsProductLoads = true;
            DefaultLimitsOutcome = "loaded";
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            DefaultLimitsProductLoads = false;
            DefaultLimitsOutcome = Describe(ex);
        }
    }

    /// <summary>Whether a product without explicit limits can be loaded (it cannot today, #1646: the default load limit exceeds the statement cost ceiling).</summary>
    public bool DefaultLimitsProductLoads { get; private set; }

    /// <summary>The recorded outcome of the load of the product without limits.</summary>
    public string DefaultLimitsOutcome { get; private set; } = "not attempted";

    private static string Describe(Exception ex) => ex switch
    {
        ProductLoadException load => $"{load.GetType().Name} {load.Code}{(load.InnerException is null ? string.Empty : " (" + load.InnerException.GetType().Name + ": " + Truncate(load.InnerException.Message) + ")")}",
        ProductException product => $"{product.GetType().Name} {product.Code}",
        Autheris.Application.Products.Sync.ProductSyncRejectedException rejected => $"{rejected.GetType().Name} reason {rejected.Reason}, file {rejected.FileIndex}, product code {rejected.ProductCode}",
        _ => ex.GetType().Name + (ex.InnerException is null ? string.Empty : " (" + ex.InnerException.GetType().Name + ")") + ": " + ex.Message,
    };

    private static string Truncate(string text) => text.Length <= 200 ? text : text[..200] + "...";

    /// <summary>One seeding step of a product: a failure is recorded under the product's key (the rows of that product then fail with it) and seeding continues.</summary>
    private async Task<bool> Step(string key, string step, Func<Task> action)
    {
        try
        {
            await action();
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var text = $"{step} failed: {Describe(ex)}";
            _failures[key] = _failures.TryGetValue(key, out var earlier) ? earlier + "; " + text : text;
            return false;
        }
    }

    /// <summary>Creates a view and runs its steps in order; the first failing step is recorded and the later steps of that product are skipped.</summary>
    private async Task SeedViewAsync(
        string key,
        string name,
        string sql,
        LoadSettings load,
        bool grant = true,
        bool loadResult = true,
        IReadOnlyList<(string Column, string Operator, string ValueType, string ValueJson)>? rowFilters = null,
        Func<ParityProduct, Task>? beforeLoad = null,
        Func<ParityProduct, Task>? after = null)
    {
        var product = _products[key] = Describe(name);
        if (!await Step(key, "create", () => ProductService.PutAsync(new ProductPutRequest(
                AdminCaller, ProductSchema, name, DataProductKind.View, sql, OwnerGroup, load, RowLimit))))
        {
            return;
        }

        // workaround until #1653: the stage-1 read re-decides the base objects for the definer principal instead of reusing the definer decision
        if (!await Step(key, "definer grant", () => GrantDefinerAsync(product)))
        {
            return;
        }

        if (beforeLoad is not null && !await Step(key, "prepare", () => beforeLoad(product)))
        {
            return;
        }

        if (loadResult && !await Step(key, "load", () => LoadAsync(product)))
        {
            return;
        }

        if (grant && !await Step(key, "grant", () => GrantAsync(product, rowFilters: rowFilters)))
        {
            return;
        }

        if (after is not null)
        {
            await Step(key, "after", () => after(product));
        }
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
                $"SELECT id, region, amount FROM {inner.ObjectName}", OwnerGroup, ScheduleHourly, RowLimit));
        }
        catch (ProductException ex)
        {
            P9Outcome = "definition refused at creation: " + ex.Code;
            return;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _failures["p9"] = "create failed: " + Describe(ex);
            return;
        }

        try
        {
            await Services.GetRequiredService<ProductLoadService>().LoadAsync(created);
            P9Outcome = "created and loaded (unexpected: the load of a product over a product must fail)";
        }
        catch (ProductLoadException ex)
        {
            P9Outcome = "created, load refused: " + Describe(ex);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _failures["p9"] = "load failed unexpectedly: " + Describe(ex);
            return;
        }

        await Step("p9", "grant", () => GrantAsync(_products["p9"]));
    }

    /// <summary>P10 and P11: procedure products over PostgreSQL objects, created through the git sync path (it registers the procedure at runtime).</summary>
    private async Task SeedProceduresAsync()
    {
        const string readName = "p10_sales_by_region";
        const string writeName = "p11_touch_sale";
        var readFile = new ProductSyncFile($"{ProductSchema}/{readName}.proc.yaml", ReadProcedureYaml(readName));
        var writeFile = new ProductSyncFile($"{ProductSchema}/{writeName}.proc.yaml", WriteProcedureYaml(writeName));
        var caller = new ProductCaller(SyncIdentity, Tenant, IsDataProductAdmin: false, ViaSyncPath: true);
        var sync = Services.GetRequiredService<ProductSyncService>();
        _products["p10"] = Describe(readName);
        _products["p11"] = Describe(writeName);

        // Two commits, so a refused write procedure (below) cannot take the read procedure with it: a commit is all or nothing.
        await Step("p10", "procedure sync", () => sync.ApplyAsync(new ProductSyncRequest(caller, "0123456789abcdef", [readFile])));
        await Step("p10", "grant", () => GrantAsync(_products["p10"]));

        // A write procedure is refused on PostgreSQL: the procedure endpoints admit table-valued functions only there
        // (ProcedureConnectionProvider.CheckAdmission) and a write procedure must be a stored procedure (ProcedureInvoker.ExecuteWriteAsync).
        // The outcome is recorded; P11 carries PARITY-GAP-075.
        if (await Step("p11", "procedure sync", () => sync.ApplyAsync(new ProductSyncRequest(caller, "0123456789abcdee", [readFile, writeFile]))))
        {
            await Step("p11", "grant", () => GrantAsync(_products["p11"], columns: false, writeRules: [new WriteRule(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.AllRows)]));
        }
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
        "cleared_reason: Parity fixture approves the declared outputs for product consumers\n" +
        "integrity:\n" +
        "  ddl_hash: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";

    private static string WriteProcedureYaml(string name) =>
        $"name: {name}\n" +
        $"schema: {ProductSchema}\n" +
        $"owner_group_sid: {OwnerGroup.Value}\n" +
        "data_source: default\n" +
        "procedure: public.proc_parity_touch_sale\n" +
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
        "cleared_reason: Parity fixture approves the declared outputs for product consumers\n" +
        "integrity:\n" +
        "  ddl_hash: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";

    private async Task LoadAsync(ParityProduct product)
    {
        var current = await ProductService.GetAsync(AdminCaller, product.Schema, product.Name);
        try
        {
            await Services.GetRequiredService<ProductLoadService>().LoadAsync(current);
        }
        catch (ProductLoadException ex)
        {
            // the load error carries a code only: add what the definer authorisation compares (the product's base objects and their catalog entries)
            throw new InvalidOperationException($"{Describe(ex)}; stage-1 error: {LoadError(product.Name) ?? "none captured"}; {await BaseObjectDiagnosticsAsync(current)}", ex);
        }
    }

    private async Task<string> BaseObjectDiagnosticsAsync(DataProduct product)
    {
        var repository = Services.GetRequiredService<ITableMetadataRepository>();
        var parts = new List<string>();
        foreach (var baseObject in product.BaseObjects)
        {
            var meta = await repository.GetTableMetadataAsync(baseObject);
            parts.Add(meta is null
                ? $"base object {baseObject} has no catalog entry"
                : $"base object {baseObject} -> catalog {meta.Identifier}, source '{meta.Table.SourceName}', owner tenant '{meta.OwnerTenantId}', active {meta.Table.IsActive}");
        }

        return string.Join("; ", parts);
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
