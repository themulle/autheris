namespace Autheris.Tests.Unit.Products;

using Autheris.Application.Governance.Classification;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Unit.Governance.Classification;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Governance.Classification.ColumnClassificationFixture;

/// <summary>The product sync writes OWNER rows through the column classification service and never takes over or removes an administrator's row.</summary>
[Trait("Category", "Security")]
public sealed class ProductColumnClassificationPrecedenceTests
{
    private static readonly Sid Creator = new("S-1-5-21-1001-1");

    private static DataProduct ProductWith(ProductColumnClass columnClass) =>
        new(
            Guid.NewGuid(), TenantA, "sales", "orders_view", DataProductKind.View, "SELECT 1", "hash", [], 
            [new DataProductColumn("email", "varchar", columnClass, [], null, null)],
            Creator, ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active, null, LoadSettings.Default, ProductLimits.Default, null,
            OwnerGroupSid: OwnerGroupSid);

    private static async Task<ColumnClassificationWrite> SyncAsync(ProductColumnClass columnClass)
    {
        var f = Create();
        var stored = (await f.Tables.GetTableMetadataAsync(Orders))!;

        await ProductColumnClassifications.SyncAsync(f.Service, ProductWith(columnClass), stored, CancellationToken.None);

        return f.Store.Writes.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task NonPii_DoesNotRemoveAdminPii()
    {
        var write = await SyncAsync(ProductColumnClass.NonPii);

        write.RemoveCodes.ShouldBe([ClassificationScopes.PiiCode]);
        write.AddCodes.ShouldBeEmpty();
        write.OwnSourceRemovalsOnly.ShouldBeTrue();
        write.Source.ShouldBe(ClassificationSource.Owner);

        // The delete statement itself filters on the writer's own source, so an ADMIN row of the same rank survives.
        GovernanceDomainStore.ColumnClassificationSql.DeleteCodeSql.ShouldContain("(@ownOnly = 0 OR source = @source)");
    }

    [Fact]
    public async Task Product_WritesOwnerSource()
    {
        var write = await SyncAsync(ProductColumnClass.PiiMasked);

        write.Source.ShouldBe(ClassificationSource.Owner);
        write.Scope.ShouldBe(ClassificationScopes.Global);
        write.AddCodes.ShouldBe([ClassificationScopes.PiiCode]);
        write.Actor.ShouldBe(OwnerGroupSid.Value);
    }

    [Fact]
    public async Task ProductSync_DoesNotRelabelAdminRow()
    {
        var write = await SyncAsync(ProductColumnClass.PiiClearEligible);

        // An automated writer replaces only a lower-ranked row or its own row: an ADMIN row of equal rank keeps its source.
        write.OwnSourceRemovalsOnly.ShouldBeTrue();
        GovernanceDomainStore.ColumnClassificationSql.UpsertCodePgSql.ShouldContain(GovernanceDomainStore.ColumnClassificationSql.OwnSourceKeep("COLUMN_CLASSIFICATIONS"));
        GovernanceDomainStore.ColumnClassificationSql.UpsertCodeSsSql.ShouldContain(GovernanceDomainStore.ColumnClassificationSql.OwnSourceKeep("t"));
        GovernanceDomainStore.ColumnClassificationSql.OwnSourceKeep("t").ShouldBe("(@ownOnly = 0 OR " + GovernanceDomainStore.ColumnClassificationSql.RankOf("t") + " < @rank OR t.source = @source)");
    }
}
