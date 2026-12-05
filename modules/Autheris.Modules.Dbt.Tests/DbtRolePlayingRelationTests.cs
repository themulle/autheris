namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Domain.Model;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1501: role-playing foreign keys (multiple relationships tests to the same parent),
/// nested <c>arguments</c> kwargs format (dbt &gt;= 1.10), and explicit warnings for missing target/child column.
/// </summary>
public sealed class DbtRolePlayingRelationTests
{
    private static Dictionary<string, object> ModelNode(string name, params string[] columns) => new()
    {
        ["name"] = name,
        ["package_name"] = "shop",
        ["database"] = "postgres",
        ["schema"] = "analytics",
        ["columns"] = columns.ToDictionary(
            c => c,
            c => (object)new Dictionary<string, object> { ["name"] = c, ["data_type"] = "integer" })
    };

    private static Dictionary<string, object> ParentNode(string name, string[] pkColumns, params string[] extraColumns)
    {
        var node = ModelNode(name, [.. pkColumns, .. extraColumns]);
        node["constraints"] = new object[]
        {
            new Dictionary<string, object>
            {
                ["type"] = "primary_key",
                ["columns"] = pkColumns
            }
        };
        return node;
    }

    private static Dictionary<string, object> RelTestNode(
        string testName,
        Dictionary<string, object>? kwargs,
        string[] dependsOn,
        string? attachedNode = null,
        string? ns = null)
    {
        var meta = new Dictionary<string, object> { ["name"] = testName };
        if (kwargs is not null)
        {
            meta["kwargs"] = kwargs;
        }

        if (ns is not null)
        {
            meta["namespace"] = ns;
        }

        var node = new Dictionary<string, object>
        {
            ["resource_type"] = "test",
            ["package_name"] = "shop",
            ["test_metadata"] = meta,
            ["depends_on"] = new Dictionary<string, object> { ["nodes"] = dependsOn }
        };
        if (attachedNode is not null)
        {
            node["attached_node"] = attachedNode;
        }

        return node;
    }

    private static MemoryStream BuildManifest(Dictionary<string, object> nodes)
    {
        var root = new Dictionary<string, object>
        {
            ["metadata"] = new Dictionary<string, object> { ["dbt_version"] = "1.12.0", ["project_name"] = "shop" },
            ["nodes"] = nodes
        };
        return new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(root));
    }

    private static (DbtMetadataIngestionService Service, InMemoryTableRelationRepository Relations) CreateService()
    {
        var relations = new InMemoryTableRelationRepository();
        var service = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            new InMemoryTableMetadataRepository(),
            new InMemoryLineageGraphStore(),
            relations,
            NullLogger<DbtMetadataIngestionService>.Instance);
        return (service, relations);
    }

    [Fact]
    public async Task Ingest_TwoUnnamedRelationshipsSameParent_DifferentColumns_ImportsBothWithDistinctNames()
    {
        var (service, relations) = CreateService();
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = ParentNode("customers", ["id"]),
            ["model.shop.orders"] = ModelNode("orders", "id", "billing_customer_id", "shipping_customer_id"),
            ["test.shop.rel_billing"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = "billing_customer_id", ["to"] = "ref('customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.rel_shipping"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = "shipping_customer_id", ["to"] = "ref('customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        result.Success.ShouldBeTrue();
        result.ImportedRelationsCount.ShouldBe(2);
        result.Warnings.ShouldBeEmpty();

        var written = relations.CreateCalls;
        written.Count.ShouldBe(2);
        written.ShouldContain(r =>
            r.RelationName == "customers_by_billing_customer_id" &&
            r.JoinKeysParent.SequenceEqual(new[] { "id" }) &&
            r.JoinKeysChild.SequenceEqual(new[] { "billing_customer_id" }));
        written.ShouldContain(r =>
            r.RelationName == "customers_by_shipping_customer_id" &&
            r.JoinKeysParent.SequenceEqual(new[] { "id" }) &&
            r.JoinKeysChild.SequenceEqual(new[] { "shipping_customer_id" }));
    }

    [Fact]
    public async Task Ingest_TwoUnnamedRelationshipsToStagingParent_StripsStgPrefixAndIsOrderIndependent()
    {
        Dictionary<string, object> BuildNodes(bool reversed)
        {
            var nodes = new Dictionary<string, object>
            {
                ["model.shop.stg_customers"] = ModelNode("stg_customers", "id"),
                ["model.shop.orders"] = ModelNode("orders", "id", "billing_customer_id", "shipping_customer_id")
            };
            var first = ("test.shop.rel_a", RelTestNode(
                "relationships",
                new() { ["column_name"] = "billing_customer_id", ["to"] = "ref('stg_customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.stg_customers"],
                attachedNode: "model.shop.orders"));
            var second = ("test.shop.rel_b", RelTestNode(
                "relationships",
                new() { ["column_name"] = "shipping_customer_id", ["to"] = "ref('stg_customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.stg_customers"],
                attachedNode: "model.shop.orders"));

            if (reversed)
            {
                nodes[second.Item1] = second.Item2;
                nodes[first.Item1] = first.Item2;
            }
            else
            {
                nodes[first.Item1] = first.Item2;
                nodes[second.Item1] = second.Item2;
            }

            return nodes;
        }

        var (svc1, rels1) = CreateService();
        using var s1 = BuildManifest(BuildNodes(reversed: false));
        var r1 = await svc1.IngestManifestStreamAsClusterAdminAsync(s1);

        var (svc2, rels2) = CreateService();
        using var s2 = BuildManifest(BuildNodes(reversed: true));
        var r2 = await svc2.IngestManifestStreamAsClusterAdminAsync(s2);

        r1.ImportedRelationsCount.ShouldBe(2);
        r2.ImportedRelationsCount.ShouldBe(2);
        rels1.CreateCalls.Select(x => x.RelationName).ShouldBe(rels2.CreateCalls.Select(x => x.RelationName));
        rels1.CreateCalls.Select(x => x.RelationName).ShouldBe(["customers_by_billing_customer_id", "customers_by_shipping_customer_id"]);
    }

    [Fact]
    public async Task Ingest_SingleUnnamedRelationshipToParent_KeepsExistingDefaultName()
    {
        var (service, relations) = CreateService();
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.stg_customers"] = ParentNode("stg_customers", ["id"]),
            ["model.shop.orders"] = ModelNode("orders", "id", "customer_id"),
            ["test.shop.rel"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = "customer_id", ["to"] = "ref('stg_customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.stg_customers"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        result.ImportedRelationsCount.ShouldBe(1);
        result.Warnings.ShouldBeEmpty();
        var rel = relations.CreateCalls.ShouldHaveSingleItem();
        rel.RelationName.ShouldBe(RelationNameDefaults.ForParent("stg_customers"));
        rel.RelationName.ShouldBe("customers");
    }

    [Fact]
    public async Task Ingest_IdenticalDuplicateUnnamedRelationships_DeduplicatesIdempotentlyKeepingDefaultName()
    {
        var (service, relations) = CreateService();
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = ModelNode("customers", "id"),
            ["model.shop.orders"] = ModelNode("orders", "id", "customer_id"),
            ["test.shop.rel_1"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = "customer_id", ["to"] = "ref('customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.rel_2"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = "CUSTOMER_ID", ["to"] = "ref('customers')", ["field"] = "ID" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        result.ImportedRelationsCount.ShouldBe(1);
        result.Warnings.ShouldNotContain(w => w.Contains("DUPLICATE_RELATION", StringComparison.Ordinal));
        var rel = relations.CreateCalls.ShouldHaveSingleItem();
        rel.RelationName.ShouldBe("customers");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Ingest_SameExplicitRelationName_ConflictingColumns_SkipsAsDuplicateRelation()
    {
        var (service, relations) = CreateService();
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = ParentNode("customers", ["id"]),
            ["model.shop.orders"] = ModelNode("orders", "id", "billing_customer_id", "shipping_customer_id"),
            ["test.shop.rel_1"] = RelTestNode(
                "relationships_combination",
                new()
                {
                    ["to"] = "ref('customers')",
                    ["columns"] = new[] { "billing_customer_id" },
                    ["fields"] = new[] { "id" },
                    ["relation_name"] = "orders_customer"
                },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.rel_2"] = RelTestNode(
                "relationships_combination",
                new()
                {
                    ["to"] = "ref('customers')",
                    ["columns"] = new[] { "shipping_customer_id" },
                    ["fields"] = new[] { "id" },
                    ["relation_name"] = "orders_customer"
                },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        relations.CreateCalls.ShouldBeEmpty();
        result.ImportedRelationsCount.ShouldBe(0);
        result.Warnings.ShouldHaveSingleItem().ShouldEndWith("skipped: DUPLICATE_RELATION");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Ingest_SameChildColumnConflictingParentColumns_SkipsConflictWithoutDroppingValidRole()
    {
        var (service, relations) = CreateService();
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = ModelNode("customers", "id", "alt_id"),
            ["model.shop.orders"] = ModelNode("orders", "id", "billing_customer_id", "shipping_customer_id"),
            ["test.shop.rel_billing"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = "billing_customer_id", ["to"] = "ref('customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.rel_shipping_1"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = "shipping_customer_id", ["to"] = "ref('customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.rel_shipping_2"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = "shipping_customer_id", ["to"] = "ref('customers')", ["field"] = "alt_id" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        result.ImportedRelationsCount.ShouldBe(1);
        relations.CreateCalls.ShouldHaveSingleItem().RelationName.ShouldBe("customers_by_billing_customer_id");
        result.Warnings.ShouldContain(w => w.Contains("customers_by_shipping_customer_id") && w.EndsWith("skipped: DUPLICATE_RELATION", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Ingest_TwoUnnamedRelationshipsCombinationSameParent_ImportsBothCompositeKeys()
    {
        var (service, relations) = CreateService();
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = ParentNode("customers", ["tenant_id", "id"]),
            ["model.shop.orders"] = ModelNode("orders", "billing_tenant_id", "billing_customer_id", "shipping_tenant_id", "shipping_customer_id"),
            ["test.shop.combo_billing"] = RelTestNode(
                "relationships_combination",
                new()
                {
                    ["to"] = "ref('customers')",
                    ["columns"] = new[] { "billing_tenant_id", "billing_customer_id" },
                    ["fields"] = new[] { "tenant_id", "id" }
                },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.combo_shipping"] = RelTestNode(
                "relationships_combination",
                new()
                {
                    ["to"] = "ref('customers')",
                    ["columns"] = new[] { "shipping_tenant_id", "shipping_customer_id" },
                    ["fields"] = new[] { "tenant_id", "id" }
                },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        result.ImportedRelationsCount.ShouldBe(2);
        result.Warnings.ShouldBeEmpty();
        relations.CreateCalls.ShouldContain(r => r.RelationName == "customers_by_billing_tenant_id_billing_customer_id");
        relations.CreateCalls.ShouldContain(r => r.RelationName == "customers_by_shipping_tenant_id_shipping_customer_id");
    }

    [Fact]
    public async Task Ingest_RelationshipsAndCombinationWithNestedArguments_ImportsBoth()
    {
        var (service, relations) = CreateService();
        var customers = ParentNode("customers", ["tenant_id", "id"]);
        customers["constraints"] = new object[]
        {
            new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "tenant_id", "id" } },
            new Dictionary<string, object> { ["type"] = "unique", ["columns"] = new[] { "id" } }
        };

        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = customers,
            ["model.shop.orders"] = ModelNode("orders", "billing_customer_id", "shipping_customer_id", "tenant_id"),
            ["test.shop.rel_nested_all"] = RelTestNode(
                "relationships",
                new()
                {
                    ["arguments"] = new Dictionary<string, object>
                    {
                        ["to"] = "ref('customers')",
                        ["field"] = "id",
                        ["column_name"] = "billing_customer_id"
                    }
                },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.rel_nested_mixed"] = RelTestNode(
                "relationships",
                new()
                {
                    ["column_name"] = "shipping_customer_id",
                    ["arguments"] = new Dictionary<string, object>
                    {
                        ["to"] = "ref('customers')",
                        ["field"] = "id"
                    }
                },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.combo_nested"] = RelTestNode(
                "relationships_combination",
                new()
                {
                    ["arguments"] = new Dictionary<string, object>
                    {
                        ["to"] = "ref('customers')",
                        ["columns"] = new[] { "tenant_id", "shipping_customer_id" },
                        ["fields"] = new[] { "tenant_id", "id" },
                        ["relation_name"] = "orders_shipping_tenant_customer"
                    }
                },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        result.ImportedRelationsCount.ShouldBe(3);
        result.Warnings.ShouldBeEmpty();
        relations.CreateCalls.ShouldContain(r => r.RelationName == "customers_by_billing_customer_id" && r.JoinKeysChild.SequenceEqual(new[] { "billing_customer_id" }));
        relations.CreateCalls.ShouldContain(r => r.RelationName == "customers_by_shipping_customer_id" && r.JoinKeysChild.SequenceEqual(new[] { "shipping_customer_id" }));
        relations.CreateCalls.ShouldContain(r => r.RelationName == "orders_shipping_tenant_customer" && r.JoinKeysChild.SequenceEqual(new[] { "tenant_id", "shipping_customer_id" }));
    }

    [Fact]
    public async Task Ingest_Relationships_TopLevelKwargsTakePrecedenceOverNestedArguments()
    {
        var (service, relations) = CreateService();
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = ModelNode("customers", "id"),
            ["model.shop.orders"] = ModelNode("orders", "top_customer_id", "arg_customer_id"),
            ["test.shop.rel"] = RelTestNode(
                "relationships",
                new()
                {
                    ["column_name"] = "top_customer_id",
                    ["arguments"] = new Dictionary<string, object>
                    {
                        ["column_name"] = "arg_customer_id",
                        ["to"] = "ref('customers')",
                        ["field"] = "id"
                    }
                },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        result.ImportedRelationsCount.ShouldBe(1);
        var rel = relations.CreateCalls.ShouldHaveSingleItem();
        rel.JoinKeysChild.ShouldBe(["top_customer_id"]);
    }

    [Fact]
    public async Task Ingest_UniqueTestWithNestedArguments_DeclaresKey()
    {
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = ModelNode("customers", "id"),
            ["test.shop.u_nested"] = RelTestNode(
                "unique",
                new()
                {
                    ["arguments"] = new Dictionary<string, object> { ["column_name"] = "id" }
                },
                ["model.shop.customers"],
                attachedNode: "model.shop.customers")
        });

        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);
        var customers = parsed.Models.ShouldHaveSingleItem();
        customers.DeclaredKeys.ShouldNotBeNull();
        customers.DeclaredKeys!.UniqueConstraints.ShouldHaveSingleItem().ShouldBe(["id"]);
    }

    [Fact]
    public async Task Ingest_Relationships_MissingToOrChildColumn_ProducesReasonCodedWarning()
    {
        var (service, relations) = CreateService();
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = ModelNode("customers", "id"),
            ["model.shop.orders"] = ModelNode("orders", "customer_id"),
            ["test.shop.missing_to"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = "customer_id", ["field"] = "id" },
                ["model.shop.orders"],
                attachedNode: "model.shop.orders"),
            ["test.shop.missing_col"] = RelTestNode(
                "relationships",
                new() { ["to"] = "ref('customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.combo_missing_to"] = RelTestNode(
                "relationships_combination",
                new()
                {
                    ["arguments"] = new Dictionary<string, object>
                    {
                        ["columns"] = new[] { "customer_id" },
                        ["fields"] = new[] { "id" }
                    }
                },
                ["model.shop.orders"],
                attachedNode: "model.shop.orders"),
            ["test.shop.no_kwargs"] = RelTestNode(
                "relationships",
                null,
                ["model.shop.orders"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        relations.CreateCalls.ShouldBeEmpty();
        result.ImportedRelationsCount.ShouldBe(0);
        result.Warnings.Count.ShouldBe(4);
        result.Warnings.Count(w => w.EndsWith("skipped: MISSING_TARGET", StringComparison.Ordinal)).ShouldBe(2);
        result.Warnings.Count(w => w.EndsWith("skipped: MISSING_CHILD_COLUMN", StringComparison.Ordinal)).ShouldBe(1);
        result.Warnings.Count(w => w.EndsWith("skipped: UNSUPPORTED_FORM", StringComparison.Ordinal)).ShouldBe(1);
    }

    [Fact]
    public async Task Ingest_OverlongRolePlayingColumnNames_BoundsDerivedRelationNameAndImportsBoth()
    {
        var prefix = new string('c', 240);
        var colA = prefix + "_billing";
        var colB = prefix + "_shipping";
        var (service, relations) = CreateService();
        using var stream = BuildManifest(new Dictionary<string, object>
        {
            ["model.shop.customers"] = ParentNode("customers", ["id"]),
            ["model.shop.orders"] = ModelNode("orders", colA, colB),
            ["test.shop.rel_a"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = colA, ["to"] = "ref('customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders"),
            ["test.shop.rel_b"] = RelTestNode(
                "relationships",
                new() { ["column_name"] = colB, ["to"] = "ref('customers')", ["field"] = "id" },
                ["model.shop.orders", "model.shop.customers"],
                attachedNode: "model.shop.orders")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream);

        result.ImportedRelationsCount.ShouldBe(2);
        result.Warnings.ShouldBeEmpty();
        relations.CreateCalls.Count.ShouldBe(2);
        relations.CreateCalls.ShouldAllBe(r => r.RelationName.Length <= DbtIdentifierSanitizer.MaxIdentifierLength);
        relations.CreateCalls.Select(r => r.RelationName).Distinct().Count().ShouldBe(2);
    }
}
