using Autheris.Application.Products.Sync;
using Autheris.Domain.Audit;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

public sealed class ProductSyncEmptyYamlTests
{
    private const string ValidViewFile =
        "schema: sales\nname: orders_view\nkind: view\nproduct_owner: S-1-5-21-1001\ndefinition: |\n  SELECT o.id, o.total FROM crm.public.orders o\n";

    private readonly ProductHarness _h = new();
    private readonly ProductSyncService _sync;

    public ProductSyncEmptyYamlTests() => _sync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);

    private ProductSyncRequest Request(params ProductSyncFile[] files) =>
        new(_h.Caller(ProductHarness.SyncIdentity, viaSync: true), "0123456789abcdef", files);

    [Theory]
    [InlineData("")]
    [InlineData("   \n  ")]
    [InlineData("~")]
    [InlineData("null")]
    [InlineData("# comment only\n# second line\n")]
    [InlineData("---\n")]
    public void Parse_EmptyNullOrCommentOnlyProductYaml_ThrowsFieldInvalid(string content)
    {
        var ex = Should.Throw<ProductSyncRejectedException>(() =>
            ProductSyncFileParser.Parse([new ProductSyncFile("sales/empty.product.yaml", content)]));

        ex.Reason.ShouldBe(ProductSyncReasons.FieldInvalid);
        ex.FileIndex.ShouldBe(0);
    }

    [Theory]
    [InlineData("")]
    [InlineData("~")]
    [InlineData("# comment only\n")]
    public async Task PlanAndApply_EmptyNullOrCommentOnlyProductYaml_ThrowsFieldInvalidAndAuditsRejection(string content)
    {
        var emptyFile = new ProductSyncFile("sales/empty.product.yaml", content);
        var planEx = await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request(emptyFile)));
        planEx.Reason.ShouldBe(ProductSyncReasons.FieldInvalid);
        planEx.FileIndex.ShouldBe(0);

        var applyRequest = Request(
            new ProductSyncFile("sales/good.product.yaml", ValidViewFile),
            emptyFile);
        var applyEx = await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.ApplyAsync(applyRequest));
        applyEx.Reason.ShouldBe(ProductSyncReasons.FieldInvalid);
        applyEx.FileIndex.ShouldBe(1);

        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();
        _h.Audit.Entries.Count(e =>
            e.EventType == AuditEventTypes.ProductSyncRejected &&
            e.Decision == "DENY" &&
            e.DetailsJson.Contains(ProductSyncReasons.FieldInvalid, System.StringComparison.Ordinal)).ShouldBe(2);
        _h.Audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.ProductSyncApplied);
    }
}
