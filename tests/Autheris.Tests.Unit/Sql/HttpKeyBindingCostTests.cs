namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using Autheris.Application.Sql.Cost;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using Xunit;

/// <summary>#1924 (WP-7, SEC-1924-J-8): the request bound of a join that binds keys to an HTTP operation argument, and its price.</summary>
public sealed class HttpKeyBindingCostTests
{
    private const string JoinSql = "SELECT c.serial_number, s.licconversion FROM md.main.crane c JOIN dom.api.lookup s ON s.devices = c.serial_number";

    private static SqlQueryMetadata Analyze(string sql) => FastSqlEngine.Default.AnalyzeAsync(sql.AsMemory()).GetAwaiter().GetResult();

    private static TableMetadata Crane(long? expectedRows = null) => new()
    {
        Identifier = new TableIdentifier("md", "main", "crane"),
        Table = new Table { TableName = "crane", SchemaName = "main", DataSourceType = DataSourceType.Sql, SourceName = "md", IsActive = true },
        ExpectedRows = expectedRows,
        Columns = [new TableColumn { ColumnName = "serial_number", DataType = "varchar" }]
    };

    private static TableMetadata Lookup(bool devicesIsColumn, bool repeatable) => new()
    {
        Identifier = new TableIdentifier("dom", "api", "lookup"),
        Table = new Table
        {
            TableName = "lookup",
            SchemaName = "api",
            DataSourceType = DataSourceType.HttpDeclarative,
            SourceName = "dom",
            IsActive = true,
            HttpEndpoint = new HttpEndpointDescriptor
            {
                BaseUrl = "https://legacy.example.com",
                PathTemplate = "/api.php",
                CompleteResponse = true,
                Parameters = [new HttpEndpointParameter("devices", HttpParameterLocation.Query, Required: true, WireName: repeatable ? "devices[]" : null)]
            }
        },
        Columns = devicesIsColumn
            ? [new TableColumn { ColumnName = "licconversion", DataType = "varchar" }, new TableColumn { ColumnName = "devices", DataType = "varchar" }]
            : [new TableColumn { ColumnName = "licconversion", DataType = "varchar" }]
    };

    [Fact]
    public void WithoutADrivingRowHint_NoRequestTermIsAdded()
    {
        HttpKeyBindingCost.RequestBound(Analyze(JoinSql), [Crane(), Lookup(false, true)], new DynamicKeySetOptions()).ShouldBe(0);
    }

    [Fact]
    public void PerKeyBinding_IsCappedByMaxKeySetKeys()
    {
        HttpKeyBindingCost.RequestBound(Analyze(JoinSql), [Crane(expectedRows: 5000), Lookup(false, true)], new DynamicKeySetOptions { MaxKeySetKeys = 2000 })
            .ShouldBe(2000);
    }

    [Fact]
    public void PerKeyBinding_UsesTheDrivingRowHint()
    {
        HttpKeyBindingCost.RequestBound(Analyze(JoinSql), [Crane(expectedRows: 40), Lookup(false, true)], new DynamicKeySetOptions())
            .ShouldBe(40);
    }

    [Fact]
    public void BatchedBinding_CountsBatches_CappedByMaxKeySetBatches()
    {
        var tables = new List<TableMetadata> { Crane(expectedRows: 250), Lookup(true, true) };

        HttpKeyBindingCost.RequestBound(Analyze(JoinSql), tables, new DynamicKeySetOptions()).ShouldBe(3);
        HttpKeyBindingCost.RequestBound(Analyze(JoinSql), tables, new DynamicKeySetOptions { MaxKeySetBatches = 2 }).ShouldBe(2);
    }

    [Fact]
    public void NoJoinOnAnArgument_HasNoRequestTerm()
    {
        var sql = "SELECT c.serial_number, s.licconversion FROM md.main.crane c JOIN dom.api.lookup s ON s.licconversion = c.serial_number";
        HttpKeyBindingCost.RequestBound(Analyze(sql), [Crane(expectedRows: 40), Lookup(false, true)], new DynamicKeySetOptions()).ShouldBe(0);
        HttpKeyBindingCost.RequestBound(Analyze("SELECT licconversion FROM dom.api.lookup WHERE devices = 'x'"), [Lookup(false, true)], new DynamicKeySetOptions()).ShouldBe(0);
    }

    [Fact]
    public void LiteralFilterOnTheArgument_HasNoRequestTerm()
    {
        HttpKeyBindingCost.RequestBound(Analyze(JoinSql + " WHERE s.devices = 'SN1'"), [Crane(expectedRows: 40), Lookup(false, true)], new DynamicKeySetOptions())
            .ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void FilterOnADrivingTableColumnWithTheArgumentName_DoesNotRemoveTheRequestTerm()
    {
        HttpKeyBindingCost.RequestBound(Analyze(JoinSql + " WHERE c.devices > 0"), [Crane(expectedRows: 40), Lookup(false, true)], new DynamicKeySetOptions())
            .ShouldBe(40);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RequestTerm_OnlyAddsCost_AndSaturates()
    {
        HttpKeyBindingCost.Apply(100, 0, new QueryCostOptions()).ShouldBe(100);
        HttpKeyBindingCost.Apply(100, 40, new QueryCostOptions { CostPerSingleRowLookup = 2 }).ShouldBe(180);
        HttpKeyBindingCost.Apply(int.MaxValue - 1, long.MaxValue, new QueryCostOptions()).ShouldBe(int.MaxValue);
    }
}
