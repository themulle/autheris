namespace Autheris.Tests.Unit.Products;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed partial class ProductSyncProcedureTests
{
    private static ProductSyncFile ProcedureFile(string schema) =>
        new($"{schema}/orders_proc.proc.yaml", ValidProcYaml.Replace("schema: sales\n", $"schema: {schema}\n", StringComparison.Ordinal));

    [Fact]
    [Trait("Category", "Security")]
    public async Task Procedure_name_of_another_product_is_refused_and_its_product_stays_callable()
    {
        await _sync.ApplyAsync(Request("abcdef1", ProcedureFile("sales")) with { Repository = "org/repo-a" });

        var refused = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request("abcdef2", ProcedureFile("hr")) with { Repository = "org/repo-b" }));

        refused.Reason.ShouldBe(ProductSyncReasons.ProcedureNameTaken);
        refused.FileIndex.ShouldBe(0);
        refused.Detail!.ShouldContain("'hr.orders_proc'");
        refused.Detail!.ShouldContain("'sales.orders_proc'");
        await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.ApplyAsync(Request("abcdef2", ProcedureFile("hr")) with { Repository = "org/repo-b" }));
        (await _procRepo.GetAsync("orders_proc"))!.ProductSchema.ShouldBe("sales");
        (await _h.Store.GetProductAsync("hr", "orders_proc")).ShouldBeNull();

        // the owner of the name goes on as before
        (await _sync.ApplyAsync(Request("abcdef3", ProcedureFile("sales")) with { Repository = "org/repo-a" })).Applied.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Two_products_of_one_commit_cannot_declare_the_same_procedure_name()
    {
        var refused = await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef1", ProcedureFile("sales"), ProcedureFile("hr"))));

        refused.Reason.ShouldBe(ProductSyncReasons.ProcedureNameTaken);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Moving_a_procedure_to_another_schema_in_one_commit_keeps_it_registered()
    {
        await _sync.ApplyAsync(Request("abcdef1", ProcedureFile("sales")) with { Repository = "org/repo-a" });

        var move = Request("abcdef2", ProcedureFile("hr")) with { Repository = "org/repo-a" };
        var plan = await _sync.PlanAsync(move);
        plan.Items.Select(i => i.Action).ShouldBe([ProductSyncAction.Create, ProductSyncAction.Retire]);
        await _sync.ApplyAsync(move with { PlanHash = plan.PlanHash });

        _registry.TryGet("orders_proc", out var registered).ShouldBeTrue();
        registered!.Definition.ProductSchema.ShouldBe("hr");
        var stored = (await _procRepo.GetAsync("orders_proc"))!;
        (stored.ProductSchema, stored.State).ShouldBe(("hr", SyncedProcedureStates.Active));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Procedure_name_is_free_again_after_its_product_was_retired()
    {
        await _sync.ApplyAsync(Request("abcdef1", ProcedureFile("sales")));
        var retire = Request("abcdef2") with { Retire = ["sales.orders_proc"] };
        await _sync.ApplyAsync(retire with { PlanHash = (await _sync.PlanAsync(retire)).PlanHash });

        (await _sync.ApplyAsync(Request("abcdef3", ProcedureFile("hr")))).Applied.ShouldBeTrue();
        _registry.TryGet("orders_proc", out _).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Procedure_name_of_a_directory_file_without_a_product_is_refused()
    {
        await File.WriteAllTextAsync(
            Path.Combine(_emptyProcDir, "orders_proc.proc.yaml"),
            ValidProcYaml.Replace("schema: sales\n", string.Empty, StringComparison.Ordinal).Replace("product_owner: S-1-5-21-1001\n", string.Empty, StringComparison.Ordinal));
        _loader.LoadFromDirectory().ShouldBe(1);

        (await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef1", ProcedureFile("sales")))))
            .Reason.ShouldBe(ProductSyncReasons.ProcedureNameTaken);
    }
}
