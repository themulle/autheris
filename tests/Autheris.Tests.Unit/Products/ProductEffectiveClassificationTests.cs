using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Products;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.State;
using Autheris.Application.State.Caching.TableCache;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.VirtualFilters.Federation;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.VirtualFilters.Federation.FederatedVfPipelineHarness;

namespace Autheris.Tests.Unit.Products;

/// <summary>
/// Product column classes, the definer load and every load of a product use the effective classifications of the base columns (global and
/// local scope), and treat hidden or unresolvable columns as protected.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProductEffectiveClassificationTests
{
    private static readonly TableIdentifier Staff = new("hr", "dbo", "staff");

    private static TableMetadata StaffTable(bool hiddenSalary = false) => new()
    {
        Identifier = Staff,
        Table = new Table { TableName = "staff", SchemaName = "dbo", SourceName = "hr", IsActive = true },
        Columns =
        [
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "id", DataType = "bigint" },
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "salary", DataType = "decimal", DiscoveryHidden = hiddenSalary }
        ]
    };

    private static FakeClassificationRepository RepoWith(TableMetadata table, string column, string code)
    {
        var id = table.Columns.Single(c => c.ColumnName == column).Id.ToString();
        return new FakeClassificationRepository(new Dictionary<string, IReadOnlyList<ColumnClassification>>
        {
            [id] = [new ColumnClassification { TableColumnId = id, Scope = ClassificationScopes.Local, Code = code, Source = ClassificationSource.Owner }]
        });
    }

    private static ITableMetadataRepository Metadata(TableMetadata table) => new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(table);

    private sealed class FakeClassificationRepository(IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>? rows = null, Exception? failure = null) : IClassificationRepository
    {
        public List<ColumnMaskOverride> Overrides { get; } = [];

        public int BatchReads { get; private set; }

        public Task<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>> GetColumnClassificationsBatchAsync(
            IReadOnlyCollection<string> tableColumnIds, string? tenantScope = null, CancellationToken ct = default)
        {
            BatchReads++;
            return failure is not null
                ? Task.FromException<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>>(failure)
                : Task.FromResult(rows ?? new Dictionary<string, IReadOnlyList<ColumnClassification>>());
        }

        public Task<IReadOnlyList<DataClassification>> GetClassificationsAsync(string? tenantScope, bool includeInactive = false, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataClassification>>([.. ClassificationAccessResolver.BuiltInCatalog().Definitions.Values]);
        public Task<DataClassification?> GetClassificationAsync(string scope, string code, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DataClassification> UpsertClassificationAsync(DataClassification classification, int? expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ClassificationMaskRule>> GetClassificationMaskRulesAsync(string? tenantScope, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ClassificationMaskRule>>([.. ClassificationAccessResolver.BuiltInCatalog().MaskRules.Values]);
        public Task<ClassificationMaskRule?> GetClassificationMaskRuleAsync(string scope, string code, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ClassificationMaskRule> UpsertClassificationMaskRuleAsync(ClassificationMaskRule rule, int? expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ColumnClassification>> GetColumnClassificationsAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ColumnMaskOverride>> GetColumnMaskOverridesAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ColumnMaskOverride>>([.. Overrides.Where(o => o.TableColumnId == tableColumnId)]);
        public Task<ColumnMaskOverride> UpsertColumnMaskOverrideAsync(ColumnMaskOverride maskOverride, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeleteColumnMaskOverrideAsync(string scope, string tableColumnId, string? code, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> IsClassificationReferencedAsync(string scope, string code, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class FixedColumns(IReadOnlyList<CatalogColumnInfo> columns) : IProductCatalogColumns
    {
        public Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<CatalogColumnInfo>?>(columns);
    }

    [Theory]
    [InlineData("FINANCIAL")]
    [InlineData("PII")]
    [InlineData("CREDENTIALS")]
    [InlineData("SOME_CUSTOM_CODE")]
    public async Task Local_classification_of_a_base_column_makes_the_product_column_pii(string code)
    {
        var table = StaffTable();
        var columns = await new ProductCatalogColumns(Metadata(table), new EffectiveColumnClassificationReader(RepoWith(table, "salary", code))).GetColumnsAsync(Staff);

        columns!.Single(c => c.Name == "salary").IsPii.ShouldBeTrue();
        columns!.Single(c => c.Name == "id").IsPii.ShouldBeFalse();
    }

    [Fact]
    public async Task Public_local_classification_is_not_pii()
    {
        var table = StaffTable();
        var columns = await new ProductCatalogColumns(Metadata(table), new EffectiveColumnClassificationReader(RepoWith(table, "salary", ClassificationScopes.PublicCode))).GetColumnsAsync(Staff);

        columns!.Single(c => c.Name == "salary").IsPii.ShouldBeFalse();
    }

    [Fact]
    public async Task Public_column_with_a_masking_rule_is_pii()
    {
        var table = StaffTable() with { ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["salary"] = new MaskingRule { RuleType = "REDACT" } } };
        var columns = await new ProductCatalogColumns(Metadata(table), new EffectiveColumnClassificationReader(RepoWith(table, "salary", ClassificationScopes.PublicCode))).GetColumnsAsync(Staff);

        columns!.Single(c => c.Name == "salary").IsPii.ShouldBeTrue();
    }

    private static ColumnMaskOverride Local(TableMetadata table, MaskFunction function, string? parameters = null) => new()
    {
        Scope = ClassificationScopes.Local, TableColumnId = table.Columns.Single(c => c.ColumnName == "salary").Id.ToString(), MaskFunction = function, ParamsJson = parameters
    };

    [Fact]
    public async Task Column_with_a_local_mask_override_is_pii()
    {
        var table = StaffTable();
        var repository = new FakeClassificationRepository { Overrides = { Local(table, MaskFunction.Nullify) } };

        var columns = await new ProductCatalogColumns(Metadata(table), new EffectiveColumnClassificationReader(repository)).GetColumnsAsync(Staff);

        columns!.Single(c => c.Name == "salary").IsPii.ShouldBeTrue();
        columns!.Single(c => c.Name == "id").Protection.ShouldBeNull();
    }

    /// <summary>The state a stored result belongs to follows the masks of the source columns, for a declassified column too: it holds masked values.</summary>
    [Fact]
    public async Task Another_mask_of_a_source_column_changes_the_binding_of_the_product()
    {
        var table = StaffTable() with { ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["salary"] = new MaskingRule { RuleType = "PARTIAL_MASK", KeepSuffix = 2 } } };
        var repository = new FakeClassificationRepository();
        var escalator = new ProductColumnClassEscalator(new ProductCatalogColumns(Metadata(table), new EffectiveColumnClassificationReader(repository)));
        DataProductColumn[] columns =
        [
            new("id", "bigint", ProductColumnClass.NonPii, [new ColumnLineage(Staff, "id")], null, null),
            new("pay", "decimal", ProductColumnClass.NonPii, [new ColumnLineage(Staff, "salary")], "S-1", "approved")
        ];
        DataProduct With(IReadOnlyList<DataProductColumn> state) => ProductHarnessProduct() with { Columns = state };

        var loaded = await escalator.EscalateAsync(columns, default);
        (await escalator.EscalateAsync(loaded, default)).ShouldBeSameAs(loaded);
        loaded[0].ShouldBeSameAs(columns[0]);
        loaded[1].SourceProtection.ShouldNotBeNull();

        repository.Overrides.Add(Local(table, MaskFunction.Nullify));
        var changed = await escalator.EscalateAsync(loaded, default);
        changed[1].Class.ShouldBe(ProductColumnClass.NonPii);
        ProductResultBinding.Matches(With(changed), ProductResultBinding.Of(With(loaded))).ShouldBeFalse();
        ProductResultBinding.Matches(With(loaded), ProductResultBinding.Of(With(loaded))).ShouldBeTrue();
    }

    private static DataProduct ProductHarnessProduct() => new(
        Guid.NewGuid(), "sales", "staff_view", DataProductKind.View, "SELECT 1", ProductDefinitions.Hash("SELECT 1"), [Staff], [],
        new Sid("S-1-5-21-1"), ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active, null,
        new LoadSettings(LoadMode.OnDemand, TtlMinutes: 5), ProductLimits.Default, null, new Sid("S-1-5-21-2"));

    [Fact]
    public async Task Hidden_base_column_is_pii()
    {
        var table = StaffTable(hiddenSalary: true);
        var columns = await new ProductCatalogColumns(Metadata(table), new EffectiveColumnClassificationReader(new FakeClassificationRepository())).GetColumnsAsync(Staff);

        columns!.Single(c => c.Name == "salary").IsPii.ShouldBeTrue();
    }

    [Fact]
    public async Task Classifications_of_all_base_tables_are_read_at_once_and_stay_with_their_table()
    {
        var staff = StaffTable();
        var payroll = StaffTable() with { Identifier = new TableIdentifier("hr", "dbo", "payroll") };
        var unknown = new TableIdentifier("hr", "dbo", "unknown");
        var repo = RepoWith(payroll, "salary", "FINANCIAL");
        var metadata = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(staff, payroll);

        var columns = await new ProductCatalogColumns(metadata, new EffectiveColumnClassificationReader(repo)).GetColumnsBatchAsync([Staff, unknown, payroll.Identifier]);

        repo.BatchReads.ShouldBe(1);
        columns[Staff]!.Single(c => c.Name == "salary").IsPii.ShouldBeFalse();
        columns[payroll.Identifier]!.Single(c => c.Name == "salary").IsPii.ShouldBeTrue();
        columns[unknown].ShouldBeNull();
    }

    [Fact]
    public async Task Unreadable_classifications_fail_the_read()
    {
        var table = StaffTable();
        var repo = new FakeClassificationRepository(failure: new InvalidOperationException("store down"));

        await Should.ThrowAsync<InvalidOperationException>(() => new ProductCatalogColumns(Metadata(table), new EffectiveColumnClassificationReader(repo)).GetColumnsAsync(Staff));
    }

    [Fact]
    public async Task Definer_load_masks_a_column_with_a_local_classification()
    {
        var customers = StaffTable();
        var orders = SqlTable("erp", "public", "orders", "id", "total");
        const string Sql = "SELECT s.id, s.salary FROM hr.dbo.staff s";
        var pipeline = FederatedServiceHarness.Build(
            [(customers, new StubTableConnector("hr", [Row(("id", "1"), ("salary", "9000"))])), (orders, new StubTableConnector("erp", [Row(("id", "1"), ("total", "1"))]))],
            consents: null,
            classificationRepository: RepoWith(customers, "salary", "FINANCIAL"));
        var product = new DataProduct(
            Guid.NewGuid(), "sales", "staff_view", DataProductKind.View, Sql, ProductDefinitions.Hash(Sql), [Staff], [],
            new Sid("S-1-5-21-1"), ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active, null,
            new LoadSettings(LoadMode.OnDemand, TtlMinutes: 5), ProductLimits.Default, null, new Sid("S-1-5-21-2"));

        var result = await ((IProductDefinerExecutor)pipeline.Service).ExecuteAsync(
            new ProductDefiner(product, ProductLimits.Default), new GovernedSqlQueryRequest(Sql, Transport: SqlTransports.ProductLoad), default);

        result.Rows.Single()["id"]?.ToString().ShouldBe("1");
        result.Rows.Single()["salary"]?.ToString().ShouldNotBe("9000");
    }

    [Fact]
    public void Escalate_masks_undeclassified_columns_deriving_from_protected_columns_and_keeps_declassifications()
    {
        var lineage = new[] { new ColumnLineage(Staff, "salary") };
        DataProductColumn Col(string name, ProductColumnClass cls, string? by = null) => new(name, "varchar", cls, lineage, by, by is null ? null : "approved");
        var columns = new[] { Col("a", ProductColumnClass.NonPii), Col("b", ProductColumnClass.NonPii, "S-1"), Col("c", ProductColumnClass.PiiMasked) };

        var result = ProductColumnClassifier.Escalate(columns, static _ => true);

        result.Select(c => c.Class).ShouldBe([ProductColumnClass.PiiMasked, ProductColumnClass.NonPii, ProductColumnClass.PiiMasked]);
        ProductColumnClassifier.Escalate(columns, static _ => false).ShouldBeSameAs(columns);
    }

    [Fact]
    public async Task Load_stores_a_column_as_pii_once_its_base_column_is_classified()
    {
        var h = new ProductHarness();
        var admin = h.Caller(ProductHarness.Admin, admin: true);
        var product = await h.Service.PutAsync(new ProductPutRequest(admin, "sales", "orders_view", DataProductKind.View, "SELECT id, segment FROM crm.public.customers", ProductHarness.Bob));
        product.Columns.Single(c => c.Name == "segment").Class.ShouldBe(ProductColumnClass.NonPii);

        var catalog = new FixedColumns([new("id", "bigint", false), new("email", "varchar", true), new("segment", "varchar", true)]);
        var service = new ProductLoadService(
            h.Store, new ScriptedRunner(), new RecordingCacheStore(), new TableCacheCatalog(), ProductHarness.LeasingCluster(), h.Audit,
            new FakeTimeProvider(DateTimeOffset.UtcNow), escalator: new ProductColumnClassEscalator(catalog));

        await service.LoadAsync(product);

        var stored = (await h.Store.GetProductAsync("sales", "orders_view"))!;
        stored.Columns.Single(c => c.Name == "segment").Class.ShouldBe(ProductColumnClass.PiiMasked);
        stored.Columns.Single(c => c.Name == "id").Class.ShouldBe(ProductColumnClass.NonPii);
    }
}
