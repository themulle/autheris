namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class CatalogKeyDefinitionImportTests
{
    private static TableMetadata OrdersTable(params string[] columns) => new()
    {
        Identifier = new TableIdentifier("db", "dbo", "orders"),
        Table = new Table { SourceName = "db", SchemaName = "dbo", TableName = "orders", SourceType = "PostgreSQL", IsActive = true },
        Columns = System.Linq.Enumerable.ToList(System.Linq.Enumerable.Select(columns, c => new TableColumn { ColumnName = c }))
    };

    [Fact]
    public void TryAddUnique_InvalidColumns_SkipsOnlyThatDeclaration_AndPreservesPrimaryKeyAndValidUnique()
    {
        var collector = new CatalogKeyDefinitionImport.Collector();
        collector.AddPrimaryKey(["id"]);

        collector.TryAddUnique(null, null, out var missingRule).ShouldBeFalse();
        missingRule.ShouldBe("INVALID_INDEX_COLUMNS");

        collector.TryAddUnique(["email", "EMAIL"], null, out var duplicateColRule).ShouldBeFalse();
        duplicateColRule.ShouldBe("INVALID_INDEX_COLUMNS");

        collector.TryAddUnique(["code"], null, out var validRule).ShouldBeTrue();
        validRule.ShouldBeNull();

        collector.Invalid.ShouldBeFalse();
        collector.PrimaryKey.ShouldBe(["id"]);
        collector.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["code"]);

        var applied = CatalogKeyDefinitionImport.Apply(OrdersTable("id", "email", "code"), collector, NullLogger.Instance, "dbt");
        applied.ReplaceKeyDefinition.ShouldBeTrue();
        applied.PrimaryKeyColumns.ShouldBe(["id"]);
        applied.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["code"]);
    }

    [Fact]
    public void TryAddUnique_InvalidDirections_SkipsOnlyThatDeclaration()
    {
        var collector = new CatalogKeyDefinitionImport.Collector();
        collector.AddPrimaryKey(["id"]);

        collector.TryAddUnique(["a", "b"], [KeyColumnDirection.Descending], out var mismatchRule).ShouldBeFalse();
        mismatchRule.ShouldBe("INVALID_INDEX_DIRECTIONS");

        collector.TryAddUnique(["a"], [(KeyColumnDirection)99], out var enumRule).ShouldBeFalse();
        enumRule.ShouldBe("INVALID_INDEX_DIRECTIONS");

        collector.Invalid.ShouldBeFalse();
        collector.PrimaryKey.ShouldBe(["id"]);
        collector.Indexes.ShouldBeEmpty();
    }

    [Fact]
    public void TryAddUnique_ExceedingMaxIndexes_SkipsExcessWithoutInvalidatingCollector()
    {
        var collector = new CatalogKeyDefinitionImport.Collector();
        collector.AddPrimaryKey(["pk"]);

        for (var i = 0; i < TableKeyDefinitionValidator.MaxIndexesPerTable; i++)
        {
            collector.TryAddUnique([$"c{i}"], null, out var rule).ShouldBeTrue();
            rule.ShouldBeNull();
        }

        collector.TryAddUnique(["overflow_col"], null, out var overflowRule).ShouldBeFalse();
        overflowRule.ShouldBe("INDEXES_TOO_MANY");
        collector.Invalid.ShouldBeFalse();
        collector.PrimaryKey.ShouldBe(["pk"]);
        collector.Indexes!.Count.ShouldBe(TableKeyDefinitionValidator.MaxIndexesPerTable);
    }

    [Fact]
    public void TryAddUnique_DeduplicatesIdenticalToPrimaryKeyOrExistingUnique()
    {
        var collector = new CatalogKeyDefinitionImport.Collector();
        collector.AddPrimaryKey(["id"]);

        collector.TryAddUnique(["ID"], null, out var pkDupRule).ShouldBeTrue();
        pkDupRule.ShouldBeNull();
        collector.IndexCount.ShouldBe(0);

        collector.TryAddUnique(["email"], null, out _).ShouldBeTrue();
        collector.TryAddUnique(["EMAIL"], null, out var uqDupRule).ShouldBeTrue();
        uqDupRule.ShouldBeNull();
        collector.IndexCount.ShouldBe(1);
    }

    [Fact]
    public void AddPrimaryKey_Invalid_StillMarksCollectorInvalid()
    {
        var collector = new CatalogKeyDefinitionImport.Collector();
        collector.AddPrimaryKey(["id"]);
        collector.AddPrimaryKey(["tenant_id"]);

        collector.Invalid.ShouldBeTrue();
        collector.InvalidRule.ShouldBe("DUPLICATE_PRIMARY_KEY");
        collector.TryAddUnique(["email"], null, out var rule).ShouldBeFalse();
        rule.ShouldBe("DUPLICATE_PRIMARY_KEY");
    }
}
