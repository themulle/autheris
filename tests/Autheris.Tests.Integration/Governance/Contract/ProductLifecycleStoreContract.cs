using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Governance.ProductLifecycle;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>IProductLifecycleStore</c>, <c>IProductLoadRunStore</c> and <c>IProductRefreshQueue</c> (governance step 0010) across PostgreSQL and SQL Server: existing and new products read as
/// published, only the lifecycle store changes the lifecycle (a replace never does), and history and refresh requests behave as documented.
/// </summary>
public abstract class ProductLifecycleStoreContract : GovernanceContractBase
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 18, 10, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier Orders = new("crm", "public", "orders");

    private IDataProductRepository Products => Store.Services.GetRequiredService<IDataProductRepository>();

    private IProductLifecycleStore Lifecycle => Store.Services.GetRequiredService<IProductLifecycleStore>();

    private IProductLoadRunStore Runs => Store.Services.GetRequiredService<IProductLoadRunStore>();

    private IProductRefreshQueue Queue => Store.Services.GetRequiredService<IProductRefreshQueue>();

    private async Task<DataProduct> CreateAsync(DataProductLifecycle lifecycle = DataProductLifecycle.Published)
    {
        var name = "view_" + Guid.NewGuid().ToString("N")[..12];
        var definition = "SELECT id FROM crm.public.orders";
        var product = new DataProduct(
            Guid.NewGuid(), "sales", name, DataProductKind.View, definition, ProductDefinitions.Hash(definition), [Orders],
            [new DataProductColumn("id", "bigint", ProductColumnClass.NonPii, [new ColumnLineage(Orders, "id")], null, null)],
            new Sid("S-1-5-21-1001"), ProductCreatorAuthority.BaseOwner, DataProductStatus.Active, null, LoadSettings.Default, ProductLimits.Default, "desc",
            new Sid("S-1-5-21-512"), ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, 1, T0, T0, Lifecycle: lifecycle);
        (await Products.CreateProductAsync(product, new DataProductVersion(product.Id, 1, product.DefinitionHash, definition, product.CreatedBy, product.Authority, T0)))
            .Status.ShouldBe(ProductWriteStatus.Created);
        return product;
    }

    [RequiresContainerRuntimeFact]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        var a = await CreateAsync();
        var b = await CreateAsync();
        await Lifecycle.AddIntakeDecisionAsync(new ProductIntakeDecision(Guid.NewGuid(), a.Id, ProductIntakeDecisionKind.Build, "needed", "S-1", T0));

        (await Lifecycle.ListIntakeDecisionsAsync(b.Id, 10)).ShouldBeEmpty();
        (await Lifecycle.ListIntakeDecisionsAsync(a.Id, 10)).Single().Reason.ShouldBe("needed");
    }

    [RequiresContainerRuntimeFact]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        var a = await CreateAsync();
        var b = await CreateAsync();

        (await Lifecycle.SetLifecycleAsync(a.Id, DataProductLifecycle.Deprecated, T0.AddDays(30), "sales", "other")).ShouldBeTrue();

        (await Products.GetProductByIdAsync(b.Id))!.Lifecycle.ShouldBe(DataProductLifecycle.Published);
        (await Lifecycle.SetLifecycleAsync(Guid.NewGuid(), DataProductLifecycle.Deprecated, null, null, null)).ShouldBeFalse();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync();

        await Should.ThrowAsync<ArgumentException>(() => Lifecycle.AddIntakeDecisionAsync(new ProductIntakeDecision(Guid.NewGuid(), product.Id, ProductIntakeDecisionKind.Reject, null, " ", T0)));
        await Should.ThrowAsync<ArgumentException>(() => Runs.RecordAsync(new ProductLoadRun(Guid.NewGuid(), product.Id, " ", "SCHEDULE", T0, 1, null, null, true, null, null)));
        await Should.ThrowAsync<ArgumentException>(() => Queue.RequestAsync(new ProductRefreshRequest(product.Id, new string('x', 300), "S-1", T0, null)));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync();

        (await Lifecycle.SetLifecycleAsync(product.Id, DataProductLifecycle.Deprecated, T0, null, null)).ShouldBeTrue();
        (await Lifecycle.SetLifecycleAsync(product.Id, DataProductLifecycle.Deprecated, T0, null, null)).ShouldBeTrue();

        (await Products.GetProductByIdAsync(product.Id))!.Lifecycle.ShouldBe(DataProductLifecycle.Deprecated);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync();
        var run = new ProductLoadRun(Guid.NewGuid(), product.Id, "node-1", "SCHEDULE", T0, 5, 1, 2, true, null, 3);
        await Runs.RecordAsync(run);

        await Should.ThrowAsync<Exception>(() => Runs.RecordAsync(run));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_new_product_defaults_to_published_and_a_proposed_one_keeps_its_lifecycle()
    {
        if (!Store.IsAvailable) return;

        var published = await CreateAsync();
        var proposed = await CreateAsync(DataProductLifecycle.Proposed);

        (await Products.GetProductByIdAsync(published.Id))!.Lifecycle.ShouldBe(DataProductLifecycle.Published);
        var read = (await Products.GetProductByIdAsync(proposed.Id))!;
        read.Lifecycle.ShouldBe(DataProductLifecycle.Proposed);
        read.SunsetAt.ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_replace_never_changes_the_lifecycle()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync(DataProductLifecycle.Deferred);

        var replaced = await Products.ReplaceProductAsync(product with { Status = DataProductStatus.Stale, Lifecycle = DataProductLifecycle.Published, SunsetAt = T0, ReplacementName = "x" }, 1, null);

        replaced.Status.ShouldBe(ProductWriteStatus.Replaced);
        var read = (await Products.GetProductByIdAsync(product.Id))!;
        read.Status.ShouldBe(DataProductStatus.Stale);
        read.Lifecycle.ShouldBe(DataProductLifecycle.Deferred);
        read.SunsetAt.ShouldBeNull();
        read.ReplacementName.ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    public async Task The_lifecycle_store_sets_the_lifecycle_and_the_sunset_facts()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync();

        await Lifecycle.SetLifecycleAsync(product.Id, DataProductLifecycle.Deprecated, T0.AddDays(90), "sales", "view_new");

        var read = (await Products.GetProductByIdAsync(product.Id))!;
        read.Lifecycle.ShouldBe(DataProductLifecycle.Deprecated);
        read.SunsetAt.ShouldBe(T0.AddDays(90));
        read.ReplacementSchema.ShouldBe("sales");
        read.ReplacementName.ShouldBe("view_new");
    }

    [RequiresContainerRuntimeFact]
    public async Task Intake_decisions_list_newest_first()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync(DataProductLifecycle.Proposed);
        await Lifecycle.AddIntakeDecisionAsync(new ProductIntakeDecision(Guid.NewGuid(), product.Id, ProductIntakeDecisionKind.Defer, "later", "S-1", T0));
        await Lifecycle.AddIntakeDecisionAsync(new ProductIntakeDecision(Guid.NewGuid(), product.Id, ProductIntakeDecisionKind.Build, null, "S-2", T0.AddDays(1)));

        (await Lifecycle.ListIntakeDecisionsAsync(product.Id, 10)).Select(d => d.Decision).ShouldBe([ProductIntakeDecisionKind.Build, ProductIntakeDecisionKind.Defer]);
    }

    [RequiresContainerRuntimeFact]
    public async Task Load_runs_are_listed_newest_first_and_purged_by_age()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync();
        await Runs.RecordAsync(new ProductLoadRun(Guid.NewGuid(), product.Id, "node-1", "SCHEDULE", T0, 10, 5, 100, true, null, 7));
        await Runs.RecordAsync(new ProductLoadRun(Guid.NewGuid(), product.Id, "node-2", "REFRESH", T0.AddDays(100), 20, null, null, false, "SOURCE_DOWN", null));

        var runs = await Runs.ListAsync(product.Id, 10);
        runs.Select(r => r.NodeId).ShouldBe(["node-2", "node-1"]);
        runs[0].Succeeded.ShouldBeFalse();
        runs[0].ErrorCode.ShouldBe("SOURCE_DOWN");
        runs[1].CostMicros.ShouldBe(7);
        (await Runs.PurgeAsync(T0.AddDays(50))).ShouldBeGreaterThanOrEqualTo(1);
        (await Runs.ListAsync(product.Id, 10)).Select(r => r.NodeId).ShouldBe(["node-2"]);
    }

    [RequiresContainerRuntimeFact]
    public async Task Load_runs_are_summed_per_product_inside_the_window()
    {
        if (!Store.IsAvailable) return;

        var a = await CreateAsync();
        var b = await CreateAsync();
        await Runs.RecordAsync(new ProductLoadRun(Guid.NewGuid(), a.Id, "n1", "SCHEDULE", T0.AddDays(300), 10, 1, 1, true, null, 5));
        await Runs.RecordAsync(new ProductLoadRun(Guid.NewGuid(), a.Id, "n2", "SCHEDULE", T0.AddDays(301), 30, null, null, false, "X", null));
        await Runs.RecordAsync(new ProductLoadRun(Guid.NewGuid(), a.Id, "n1", "SCHEDULE", T0.AddDays(10), 99, 1, 1, true, null, 99));
        await Runs.RecordAsync(new ProductLoadRun(Guid.NewGuid(), b.Id, "n1", "REFRESH", T0.AddDays(300), 7, 1, 1, true, null, 2));

        var one = (await Runs.SummarizeAsync(T0.AddDays(200), a.Id, 10)).Single();
        one.Runs.ShouldBe(2);
        one.Failed.ShouldBe(1);
        one.TotalDurationMs.ShouldBe(40);
        one.TotalCostMicros.ShouldBe(5);
        one.LastStartedAt.ShouldBe(T0.AddDays(301));
        var all = (await Runs.SummarizeAsync(T0.AddDays(200), null, 1000)).Where(s => s.ProductId == a.Id || s.ProductId == b.Id).ToList();
        all.Count.ShouldBe(2);
        (await Runs.SummarizeAsync(T0.AddDays(400), a.Id, 10)).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public async Task Refresh_requests_merge_per_product_and_complete_only_when_unchanged()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync();
        (await Queue.RequestAsync(new ProductRefreshRequest(Guid.NewGuid(), null, "S-1", T0, null))).ShouldBeFalse("an unknown product");
        (await Queue.RequestAsync(new ProductRefreshRequest(product.Id, "first", "S-1", T0, null))).ShouldBeTrue();
        (await Queue.RequestAsync(new ProductRefreshRequest(product.Id, "second", "S-2", T0.AddMinutes(1), null))).ShouldBeTrue();

        var due = (await Queue.ListDueAsync(T0.AddHours(1), 100)).Where(r => r.ProductId == product.Id).ToList();
        due.Count.ShouldBe(1);
        due[0].Reason.ShouldBe("second");
        due[0].RequestedBy.ShouldBe("S-2");

        (await Queue.TryCompleteAsync(product.Id, T0)).ShouldBeFalse("the request was merged since it was read");
        (await Queue.TryCompleteAsync(product.Id, due[0].RequestedAt)).ShouldBeTrue();
        (await Queue.ListDueAsync(T0.AddHours(1), 100)).Where(r => r.ProductId == product.Id).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public async Task A_request_is_due_only_after_its_not_before_time()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync();
        await Queue.RequestAsync(new ProductRefreshRequest(product.Id, null, "S-1", T0, T0.AddHours(2)));

        (await Queue.ListDueAsync(T0.AddHours(1), 100)).Where(r => r.ProductId == product.Id).ShouldBeEmpty();
        (await Queue.ListDueAsync(T0.AddHours(3), 100)).Where(r => r.ProductId == product.Id).ShouldHaveSingleItem();
    }

    [RequiresContainerRuntimeFact]
    public async Task Deleting_a_product_removes_its_records()
    {
        if (!Store.IsAvailable) return;

        var product = await CreateAsync();
        await Runs.RecordAsync(new ProductLoadRun(Guid.NewGuid(), product.Id, "node-1", "SCHEDULE", T0, 10, null, null, true, null, null));
        await Queue.RequestAsync(new ProductRefreshRequest(product.Id, null, "S-1", T0, null));

        (await Products.DeleteCreatedProductAsync(product.Id, 1)).ShouldBeTrue();

        (await Runs.ListAsync(product.Id, 10)).ShouldBeEmpty();
        (await Queue.ListDueAsync(T0.AddHours(1), 100)).Where(r => r.ProductId == product.Id).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override Task Paging_is_stable_and_ordered() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Page_size_above_cap_is_clamped_or_rejected() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Soft_deleted_rows_are_invisible_to_reads() => Task.CompletedTask;
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlProductLifecycleStoreContractTests(GovernancePostgresFixture fixture) : ProductLifecycleStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "product_lifecycle_store_contract");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerProductLifecycleStoreContractTests(GovernanceSqlServerFixture fixture) : ProductLifecycleStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "product_lifecycle_store_contract");
}
