using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Classification;

[Trait("Category", "Security")]
public sealed class IngestionClassificationRemovalTests
{
    private static (TestInMemoryClassificationStore Store, Guid Column) StoreWith(params string[] codes)
    {
        var store = new TestInMemoryClassificationStore();
        var column = Guid.NewGuid();
        foreach (var code in codes)
        {
            store.ColumnClassifications.Add(new ColumnClassification
            {
                TableColumnId = column.ToString(),
                Scope = ClassificationScopes.Global,
                Code = code,
                Source = IngestionClassificationMapper.IngestionSource,
                AssignedBy = "sync",
                AssignedAt = DateTimeOffset.UnixEpoch
            });
        }

        return (store, column);
    }

    [Fact]
    public async Task A_sync_without_relaxation_keeps_a_stored_category_it_no_longer_names()
    {
        var (store, column) = StoreWith("PII", "FINANCIAL");
        var suppressed = new List<string>();

        var edit = await IngestionClassificationMapper.BuildColumnEditAsync(
            store, "dbt column", "orders.amount", column, ["PII"], [], [], NullLogger.Instance, default,
            allowRelaxation: false, suppressedCodes: suppressed);

        (edit?.RemoveCodes ?? []).ShouldBeEmpty();
        suppressed.ShouldContain("FINANCIAL");
    }

    [Fact]
    public async Task An_administrator_sync_can_remove_a_stored_category()
    {
        var (store, column) = StoreWith("PII", "FINANCIAL");

        var edit = await IngestionClassificationMapper.BuildColumnEditAsync(
            store, "dbt column", "orders.amount", column, ["PII"], [], [], NullLogger.Instance, default,
            allowRelaxation: true);

        edit.ShouldNotBeNull().RemoveCodes.ShouldNotBeNull().ShouldContain("FINANCIAL");
    }
}
