namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using Autheris.Infrastructure.Persistence.Catalog;
using Shouldly;
using Xunit;

public sealed class CatalogBatchUpsertMetaClearingTests
{
    [Fact]
    public void ResolveColumnMetaJson_ReturnsEmptyJsonObject_WhenExistingColumnHadMetaAndIncomingMetaIsEmpty()
    {
        var empty = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        CatalogBatchUpsertHelper.ResolveColumnMetaJson(empty, replaceKeyDefinition: false, existingHadMeta: true)
            .ShouldBe("{}");
        CatalogBatchUpsertHelper.ResolveColumnMetaJson(empty, replaceKeyDefinition: false, existingHadMeta: false)
            .ShouldBeNull();
        CatalogBatchUpsertHelper.ResolveColumnMetaJson(empty, replaceKeyDefinition: true, existingHadMeta: false)
            .ShouldBe("{}");
        CatalogBatchUpsertHelper.ResolveColumnMetaJson(
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["schutzklasse"] = "2_internal" },
                replaceKeyDefinition: false,
                existingHadMeta: true)
            .ShouldBe("{\"schutzklasse\":\"2_internal\"}");
    }
}
