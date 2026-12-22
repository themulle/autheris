using System;
using System.Collections.Immutable;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

[Trait("Category", "Security")]
public sealed class RequiredFilterColumnGroupsRatchetTests
{
    private static TableMetadata TableWithGroups(
        TableIdentifier id,
        params string[][] groups) => new()
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                DisplayName = id.TableName,
                IsActive = true,
                DataSourceType = DataSourceType.HttpDeclarative,
                RequiredFilterColumnGroups = groups.Select(ImmutableArray.Create).ToImmutableArray(),
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://api.example.com",
                    PathTemplate = "/items",
                    Method = "GET"
                }
            },
            Columns =
            [
                new TableColumn { ColumnName = "a", DataType = "varchar" },
                new TableColumn { ColumnName = "b", DataType = "varchar" },
                new TableColumn { ColumnName = "c", DataType = "varchar" },
                new TableColumn { ColumnName = "d", DataType = "varchar" }
            ]
        };

    [Fact]
    public void UnionRequiredFilterColumnGroups_SuppressesWeakerSubsetGroup_AndReportsRelaxation()
    {
        var stored = ImmutableArray.Create(ImmutableArray.Create("a", "b"));
        var incoming = ImmutableArray.Create(ImmutableArray.Create("a"));

        var merged = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(stored, incoming, out var suppressed);

        merged.Length.ShouldBe(1);
        merged[0].ShouldBe(["a", "b"]);
        suppressed.ShouldBe(["a"]);
    }

    [Fact]
    public void UnionRequiredFilterColumnGroups_SuppressesWeakerGroupAlongsideExisting_AndKeepsOnlyStored()
    {
        var stored = ImmutableArray.Create(ImmutableArray.Create("a", "b"));
        var incoming = ImmutableArray.Create(
            ImmutableArray.Create("a", "b"),
            ImmutableArray.Create("a"));

        var merged = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(stored, incoming, out var suppressed);

        merged.Length.ShouldBe(1);
        merged[0].ShouldBe(["a", "b"]);
        suppressed.ShouldBe(["a"]);
    }

    [Fact]
    public void UnionRequiredFilterColumnGroups_SuppressesUnanchoredAlternativeGroup()
    {
        var stored = ImmutableArray.Create(ImmutableArray.Create("a", "b"));
        var incoming = ImmutableArray.Create(ImmutableArray.Create("c", "d"));

        var merged = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(stored, incoming, out var suppressed);

        merged.Length.ShouldBe(1);
        merged[0].ShouldBe(["a", "b"]);
        suppressed.ShouldBe(["c, d"]);
    }

    [Fact]
    public void UnionRequiredFilterColumnGroups_AllowsSupersetAndEqualGroups_WithoutSuppression()
    {
        var stored = ImmutableArray.Create(ImmutableArray.Create("a", "b"));

        var withSuperset = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(
            stored,
            ImmutableArray.Create(ImmutableArray.Create("a", "b", "c")),
            out var suppressedSuperset);

        suppressedSuperset.ShouldBeEmpty();
        withSuperset.Length.ShouldBe(2);
        withSuperset[0].ShouldBe(["a", "b"]);
        withSuperset[1].ShouldBe(["a", "b", "c"]);

        var withEqual = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(
            stored,
            ImmutableArray.Create(ImmutableArray.Create("B", "A")),
            out var suppressedEqual);

        suppressedEqual.ShouldBeEmpty();
        withEqual.Length.ShouldBe(1);
        withEqual[0].ShouldBe(["a", "b"]);
    }

    [Fact]
    public void UnionRequiredFilterColumnGroups_WithMixedSupersetAndWeakerGroup_KeepsSupersetAndSuppressesWeaker()
    {
        var stored = ImmutableArray.Create(ImmutableArray.Create("a", "b"));
        var incoming = ImmutableArray.Create(
            ImmutableArray.Create("a", "b", "c"),
            ImmutableArray.Create("a"));

        var merged = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(stored, incoming, out var suppressed);

        merged.Length.ShouldBe(2);
        merged[0].ShouldBe(["a", "b"]);
        merged[1].ShouldBe(["a", "b", "c"]);
        suppressed.ShouldBe(["a"]);
    }

    [Fact]
    public void UnionRequiredFilterColumnGroups_EmptyStoredOrEmptyIncoming_BehavesFailClosedWithoutFalseWarnings()
    {
        var groupAb = ImmutableArray.Create(ImmutableArray.Create("a", "b"));

        var fromEmptyStored = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(
            ImmutableArray<ImmutableArray<string>>.Empty,
            groupAb,
            out var suppressedNew);

        suppressedNew.ShouldBeEmpty();
        fromEmptyStored.Length.ShouldBe(1);
        fromEmptyStored[0].ShouldBe(["a", "b"]);

        var fromEmptyIncoming = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(
            groupAb,
            ImmutableArray<ImmutableArray<string>>.Empty,
            out var suppressedOmitted);

        suppressedOmitted.ShouldBeEmpty();
        fromEmptyIncoming.Length.ShouldBe(1);
        fromEmptyIncoming[0].ShouldBe(["a", "b"]);

        var fromEmptyInnerGroup = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(
            groupAb,
            ImmutableArray.Create(ImmutableArray<string>.Empty),
            out var suppressedInnerEmpty);

        suppressedInnerEmpty.ShouldBe([string.Empty]);
        fromEmptyInnerGroup.Length.ShouldBe(1);
        fromEmptyInnerGroup[0].ShouldBe(["a", "b"]);
    }

    [Fact]
    public void Merge_AndFindRelaxations_ShareExactWeakerGroupDetectionRule()
    {
        var id = new TableIdentifier("d", "s", "t");
        var stored = TableWithGroups(id, ["a", "b"]);
        var cases = new[]
        {
            (Incoming: new[] { new[] { "a" } }, ExpectedWeaker: new[] { "a" }, ExpectedCount: 1),
            (Incoming: new[] { new[] { "a", "b" }, new[] { "a" } }, ExpectedWeaker: new[] { "a" }, ExpectedCount: 1),
            (Incoming: new[] { new[] { "c" } }, ExpectedWeaker: new[] { "c" }, ExpectedCount: 1),
            (Incoming: new[] { new[] { "a", "b", "c" } }, ExpectedWeaker: Array.Empty<string>(), ExpectedCount: 2),
            (Incoming: new[] { new[] { "a", "b" } }, ExpectedWeaker: Array.Empty<string>(), ExpectedCount: 1)
        };

        foreach (var (incomingGroups, expectedWeaker, expectedCount) in cases)
        {
            var incoming = TableWithGroups(id, incomingGroups);
            var merged = CatalogGovernanceRatchet.Merge(incoming, stored, out var suppressed);
            var relaxations = CatalogGovernanceRatchet.FindRequiredFilterColumnGroupRelaxations(
                stored.RequiredFilterColumnGroups,
                incoming.RequiredFilterColumnGroups);

            merged.RequiredFilterColumnGroups.Length.ShouldBe(expectedCount);
            suppressed.ShouldBe(expectedWeaker);
            var weakerMessages = relaxations
                .Where(r => r.StartsWith("adding the weaker required filter column group [", StringComparison.Ordinal))
                .ToArray();
            weakerMessages.Length.ShouldBe(expectedWeaker.Length);
            foreach (var w in expectedWeaker)
            {
                weakerMessages.ShouldContain($"adding the weaker required filter column group [{w}]");
            }
        }
    }

    [Fact]
    public async Task OpenApiIngestion_PreservesStoredRequiredFilterColumnGroups()
    {
        const string openApi = """
        {
          "openapi": "3.1.0",
          "info": { "title": "Orders API", "version": "1.0.0" },
          "servers": [ { "url": "https://orders.example.com" } ],
          "paths": { "/orders": { "get": { "summary": "List orders" } } },
          "components": {
            "schemas": {
              "Order": {
                "type": "object",
                "description": "Updated order description.",
                "properties": {
                  "a": { "type": "string" },
                  "b": { "type": "string" }
                }
              }
            }
          }
        }
        """;

        var id = new TableIdentifier("orders", "api", "order");
        var existing = TableWithGroups(id, ["a", "b"]) with
        {
            Table = TableWithGroups(id, ["a", "b"]).Table with
            {
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://orders.example.com",
                    PathTemplate = "/orders",
                    Method = "GET"
                }
            }
        };

        var repo = new InMemoryTableMetadataRepository(existing);
        var service = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);

        var result = await service.IngestOpenApiJsonAsync(openApi, domain: "orders");

        result.Success.ShouldBeTrue();
        result.Warnings.ShouldBeEmpty();
        // The ingestion writes the declared state; the repository merges it with the stored state inside its write transaction.
        var saved = CatalogGovernanceRatchet.Merge(repo.UpsertedTables.ShouldHaveSingleItem(), existing);
        saved.RequiredFilterColumnGroups.Length.ShouldBe(1);
        saved.RequiredFilterColumnGroups[0].ShouldBe(["a", "b"]);
    }
}
