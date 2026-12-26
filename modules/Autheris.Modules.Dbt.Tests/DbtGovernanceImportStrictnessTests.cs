namespace Autheris.Modules.Dbt.Tests;

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>The governance import applies exactly what the payload declares: names match case-insensitively and an unknown operator is refused.</summary>
public sealed class DbtGovernanceImportStrictnessTests
{
    private static readonly DbtGovernanceImportCaller Caller =
        new(new VirtualFilterActor(new Sid("S-1-5-21-LWE-GOVADMIN"), IsSync: false));

    private static readonly TableIdentifier Customers = new("postgres", "analytics", "customers");

    private static (DbtMetadataIngestionService Service, InMemoryTableMetadataRepository Repo) Create()
    {
        var table = new TableMetadata
        {
            Identifier = Customers,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "postgres", SchemaName = "analytics", TableName = "customers" },
            Columns = [new TableColumn { ColumnName = "EMAIL", DataType = "varchar" }]
        };
        var repo = new InMemoryTableMetadataRepository(table);
        return (new DbtMetadataIngestionService(new InMemoryDbtProposalRepository(), repo, new InMemoryLineageGraphStore(), NullLogger<DbtMetadataIngestionService>.Instance), repo);
    }

    private static Stream Json(string json) => new MemoryStream(Encoding.UTF8.GetBytes(json));

    [Fact]
    [Trait("Category", "Security")]
    public async Task ColumnOfAnotherCase_ReceivesTheDeclaredMaskingRule()
    {
        var (service, repo) = Create();
        using var stream = Json("""{ "classifications": [ { "database": "postgres", "schema": "analytics", "table": "customers", "columns": { "email": { "masking_rule": "REDACT" } } } ] }""");

        var result = await service.IngestGovernanceStreamAsync(stream, Caller, dryRun: false);

        result.Success.ShouldBeTrue();
        (await repo.GetTableMetadataAsync(Customers))!.ColumnMaskingRules.ShouldContainKey("EMAIL");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnknownColumnWithMaskingRule_RejectsTheImport()
    {
        var (service, repo) = Create();
        using var stream = Json("""{ "classifications": [ { "database": "postgres", "schema": "analytics", "table": "customers", "columns": { "e_mail": { "masking_rule": "REDACT" } } } ] }""");

        var result = await service.IngestGovernanceStreamAsync(stream, Caller, dryRun: false);

        result.Success.ShouldBeFalse();
        (await repo.GetTableMetadataAsync(Customers))!.ColumnMaskingRules.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FilterThatCannotBeSaved_IsNotCountedAndFailsTheImport()
    {
        var (service, _) = Create();
        using var stream = Json("""{ "virtual_filters": { "eu_only": { "source": "postgres", "from": { "table": "analytics.customers", "alias": "c" }, "where": [ { "column": "region", "op": "eq", "value": "EU" } ] } } }""");

        var result = await service.IngestGovernanceStreamAsync(stream, Caller, dryRun: false);

        result.Success.ShouldBeFalse();
        result.VirtualFiltersCount.ShouldBe(0);
        result.Warnings.ShouldNotBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("=")]
    [InlineData("in")]
    [InlineData("ne")]
    public async Task FilterWithUnknownOperator_IsRefused(string op)
    {
        var (service, _) = Create();
        var json = """{ "virtual_filters": { "eu_only": { "source": "postgres", "from": { "table": "analytics.customers", "alias": "c" }, "where": [ { "column": "region", "op": "__OP__", "value": "EU" } ] } } }"""
            .Replace("__OP__", op, StringComparison.Ordinal);
        using var stream = Json(json);

        var ex = await Should.ThrowAsync<ArgumentException>(() => service.IngestGovernanceStreamAsync(stream, Caller, dryRun: true));

        ex.Message.ShouldContain("unknown condition operator");
    }

    [Theory]
    [InlineData("""["region", "tenant"]""", "region,tenant")]
    [InlineData("\"region, tenant\"", "region,tenant")]
    [InlineData("""[["region"], ["tenant"]]""", "region|tenant")]
    [InlineData("[]", "")]
    public async Task RequiredFilterColumnGroups_AreReadLikeTheOnesOfTheManifest(string declared, string expected)
    {
        var (service, repo) = Create();
        using var stream = Json("""{ "classifications": [ { "database": "postgres", "schema": "analytics", "table": "customers", "required_filter_column_groups": __GROUPS__ } ] }"""
            .Replace("__GROUPS__", declared, StringComparison.Ordinal));

        (await service.IngestGovernanceStreamAsync(stream, Caller, dryRun: false)).Success.ShouldBeTrue();

        string.Join('|', (await repo.GetTableMetadataAsync(Customers))!.RequiredFilterColumnGroups.Select(g => string.Join(',', g))).ShouldBe(expected);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("""{ "region": true }""")]
    [InlineData("5")]
    [InlineData("""["region", 5]""")]
    [InlineData("""[["region", null]]""")]
    [InlineData("\"[region\"")]
    public async Task RequiredFilterColumnGroups_ThatCannotBeRead_RejectTheImport(string declared)
    {
        var (service, repo) = Create();
        using var stream = Json("""{ "classifications": [ { "database": "postgres", "schema": "analytics", "table": "customers", "required_filter_column_groups": __GROUPS__ } ] }"""
            .Replace("__GROUPS__", declared, StringComparison.Ordinal));

        (await service.IngestGovernanceStreamAsync(stream, Caller, dryRun: false)).Success.ShouldBeFalse();

        repo.UpsertCalls.ShouldBe(0);
    }
}
