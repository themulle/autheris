using System.Linq;
using System.Text.Json;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Mcp;

/// <summary>
/// Issue #1629: the catalog tools are <c>search_catalog</c>, <c>describe_dataset</c> (also <c>format: "compact"</c>) and
/// <c>describe_my_access</c>. The former tools are gone without aliases, and the merged modes keep the access targets of the tools they replace.
/// </summary>
public sealed class McpCatalogToolMergeTests
{
    private static readonly string[] RemovedTools = ["list_datasets", "find_relevant_tables", "get_table_schema", "get_my_permissions", "query_data_catalog"];

    [Fact]
    [Trait("Category", "Security")]
    public void RemovedTools_AreNoBuiltInToolAndNoDefinition()
    {
        var names = McpDatasetTools.Definitions().Select(static d => d.Name).ToList();
        foreach (var removed in RemovedTools)
        {
            names.ShouldNotContain(removed);
            McpToolGroups.IsKnownBuiltIn(removed).ShouldBeFalse(removed);
            McpDatasetTools.IsDatasetTool(removed).ShouldBeFalse(removed);
            McpToolAnnotations.IsClassified(removed).ShouldBeFalse(removed);
        }
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("""{}""", true)]
    [InlineData("""{"query":""}""", true)]
    [InlineData("""{"query":"   "}""", true)]
    [InlineData("""{"offset":50,"format":"compact"}""", true)]
    [InlineData("""{"query":"orders"}""", false)]
    [InlineData("""{"query":"orders","includeJoins":true}""", false)]
    public void SearchCatalog_WithoutQuery_Browses(string? args, bool browse)
    {
        McpDatasetTools.IsCatalogBrowse(McpDatasetTools.SearchCatalog, args).ShouldBe(browse);
        McpDatasetTools.IsCatalogBrowse(McpDatasetTools.DescribeDataset, args).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("""{"query":"orders"}""")]
    [InlineData("""{}""")]
    public void SearchCatalog_IsAlwaysACatalogTarget(string args)
    {
        McpDatasetTools.TargetTable(McpDatasetTools.SearchCatalog, args).ShouldBe(McpDatasetTools.CatalogTable);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("""{"format":"compact","dataset":"sales.public.orders"}""", true)]
    [InlineData("""{"format":"COMPACT","dataset":"sales.public.orders"}""", true)]
    [InlineData("""{"format":"full","dataset":"sales.public.orders"}""", false)]
    [InlineData("""{"dataset":"sales.public.orders"}""", false)]
    [InlineData("""{"format":"compact","FORMAT":"full","dataset":"sales.public.orders"}""", false)]
    public void CompactDescribe_IsRecognisedOnlyUnambiguously(string args, bool compact)
    {
        McpDatasetTools.IsCompactDescribe(McpDatasetTools.DescribeDataset, args).ShouldBe(compact);
        McpDatasetTools.IsCompactDescribe(McpDatasetTools.SearchCatalog, args).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CompactDescribe_Batch_IsNoSingleTarget_AndEveryEntryIsChecked()
    {
        const string args = """{"format":"compact","datasets":["sales.public.orders","hr.public.payroll"]}""";

        // One table cannot describe a batch: the single-target answer fails closed and the guardrail resolves every entry instead.
        McpDatasetTools.TargetTable(McpDatasetTools.DescribeDataset, args).ShouldBeNull();
        McpDatasetTools.TableSchemaTargets(args)!.ShouldBe(
            [new TableIdentifier("sales", "public", "orders"), new TableIdentifier("hr", "public", "payroll")]);
    }

    [Fact]
    public void Definitions_DescribeTheMergedArguments()
    {
        var search = McpDatasetTools.Definitions().Single(static d => d.Name == McpDatasetTools.SearchCatalog);
        using var searchSchema = JsonDocument.Parse(search.InputJsonSchema);
        searchSchema.RootElement.TryGetProperty("required", out _).ShouldBeFalse("query is optional: without it the catalog is listed");
        var searchProps = searchSchema.RootElement.GetProperty("properties");
        foreach (var name in new[] { "query", "includeJoins", "offset", "overview", "format", "graphQlField", "accessStatus" })
        {
            searchProps.TryGetProperty(name, out _).ShouldBeTrue(name);
        }

        var describe = McpDatasetTools.Definitions().Single(static d => d.Name == McpDatasetTools.DescribeDataset);
        using var describeSchema = JsonDocument.Parse(describe.InputJsonSchema);
        var describeProps = describeSchema.RootElement.GetProperty("properties");
        describeProps.GetProperty("format").GetProperty("enum").EnumerateArray().Select(static e => e.GetString()).ShouldBe(["full", "compact"]);
        describeProps.GetProperty("datasets").GetProperty("maxItems").GetInt32().ShouldBe(McpDatasetTools.MaxTableSchemaDatasets);

        foreach (var definition in McpDatasetTools.Definitions())
        {
            foreach (var removed in RemovedTools)
            {
                definition.Description.ShouldNotContain(removed);
                definition.InputJsonSchema.ShouldNotContain(removed);
            }
        }
    }
}
