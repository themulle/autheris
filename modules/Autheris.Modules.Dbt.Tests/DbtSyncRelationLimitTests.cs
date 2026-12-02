namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Configuration;
using Autheris.Api.Hosting;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance;
using Autheris.Application.Lineage;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Modules.Abstractions;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class DbtSyncRelationLimitTests
{
    [Fact]
    public void DbtModuleOptions_Defaults_Preserve10000And500000Limits()
    {
        var defaults = new DbtModuleOptions();
        defaults.MaxRelationsPerManifest.ShouldBe(10_000);
        defaults.MaxPendingDependsOn.ShouldBe(500_000);

        var bound = DbtModuleOptions.BindAndValidate(new ConfigurationBuilder().Build());
        bound.MaxRelationsPerManifest.ShouldBe(10_000);
        bound.MaxPendingDependsOn.ShouldBe(500_000);
    }

    [Fact]
    public async Task Sync_RaisingConfiguredLimits_ImportsMoreThan10000RelationsCleanly()
    {
        const int relationCount = 10_250;
        const int configuredRelationsLimit = 15_000;
        const int configuredDependsOnLimit = 1_000_000;

        var harness = BuildDiHarness(new Dictionary<string, string?>
        {
            ["Gateway:Dbt:MaxRelationsPerManifest"] = configuredRelationsLimit.ToString(),
            ["Gateway:Dbt:MaxPendingDependsOn"] = configuredDependsOnLimit.ToString()
        });

        var manifest = BuildCombinationManifest(relationCount);

        await using (var dryStream = new MemoryStream(Encoding.UTF8.GetBytes(manifest)))
        {
            var dryResult = await harness.Service.IngestManifestStreamAsClusterAdminAsync(dryStream, dryRun: true);
            dryResult.Success.ShouldBeTrue();
            dryResult.ImportedRelationsCount.ShouldBe(relationCount);
            dryResult.SkippedRelationsTotal.ShouldBe(0);
            dryResult.SkippedRelations.ShouldBeEmpty();
            dryResult.SkippedRelationsTruncated.ShouldBeFalse();
            dryResult.MaxRelationsPerManifest.ShouldBe(configuredRelationsLimit);
            dryResult.MaxPendingDependsOn.ShouldBe(configuredDependsOnLimit);
            dryResult.Warnings.ShouldNotContain(w => w.Contains("TOO_MANY_RELATIONS", StringComparison.Ordinal));
            harness.Relations.CreateCalls.ShouldBeEmpty();
        }

        await using (var realStream = new MemoryStream(Encoding.UTF8.GetBytes(manifest)))
        {
            var realResult = await harness.Service.IngestManifestStreamAsClusterAdminAsync(realStream, dryRun: false);
            realResult.Success.ShouldBeTrue();
            realResult.ImportedRelationsCount.ShouldBe(relationCount);
            realResult.SkippedRelationsTotal.ShouldBe(0);
            realResult.SkippedRelations.ShouldBeEmpty();
            realResult.SkippedRelationsTruncated.ShouldBeFalse();
            realResult.MaxRelationsPerManifest.ShouldBeNull();
            realResult.MaxPendingDependsOn.ShouldBeNull();
            realResult.Warnings.ShouldNotContain(w => w.Contains("TOO_MANY_RELATIONS", StringComparison.Ordinal));
            harness.Relations.CreateCalls.Count.ShouldBe(relationCount);
        }
    }

    [Fact]
    public async Task Sync_ExceedingRelationLimit_ReportsExactCountAndCappedSampleInDryRunAndRealSync()
    {
        const int totalRelations = 525;
        const int configuredLimit = 10;
        const int expectedSkipped = totalRelations - configuredLimit;

        var harness = BuildDiHarness(new Dictionary<string, string?>
        {
            ["Gateway:Dbt:MaxRelationsPerManifest"] = configuredLimit.ToString()
        });

        var manifest = BuildCombinationManifest(totalRelations);

        await using var dryStream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var dryResult = await harness.Service.IngestManifestStreamAsClusterAdminAsync(dryStream, dryRun: true);

        dryResult.Success.ShouldBeTrue();
        dryResult.ImportedRelationsCount.ShouldBe(configuredLimit);
        dryResult.SkippedRelationsTotal.ShouldBe(expectedSkipped);
        dryResult.SkippedRelations.Count.ShouldBe(RelationCollector.MaxSkippedRelationsReported);
        dryResult.SkippedRelationsTruncated.ShouldBeTrue();
        dryResult.MaxRelationsPerManifest.ShouldBe(configuredLimit);
        dryResult.MaxPendingDependsOn.ShouldBe(DbtModuleOptions.DefaultMaxPendingDependsOn);
        var dryWarning = dryResult.Warnings.ShouldHaveSingleItem();
        dryWarning.ShouldContain("TOO_MANY_RELATIONS");
        dryWarning.ShouldContain(expectedSkipped.ToString());
        harness.Relations.CreateCalls.ShouldBeEmpty();

        await using var realStream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var realResult = await harness.Service.IngestManifestStreamAsClusterAdminAsync(realStream, dryRun: false);

        realResult.Success.ShouldBeTrue();
        realResult.ImportedRelationsCount.ShouldBe(configuredLimit);
        realResult.SkippedRelationsTotal.ShouldBe(expectedSkipped);
        realResult.SkippedRelations.ShouldBe(dryResult.SkippedRelations);
        realResult.SkippedRelationsTruncated.ShouldBeTrue();
        realResult.MaxRelationsPerManifest.ShouldBeNull();
        realResult.MaxPendingDependsOn.ShouldBeNull();
        realResult.Warnings.ShouldHaveSingleItem().ShouldBe(dryWarning);
        harness.Relations.CreateCalls.Count.ShouldBe(configuredLimit);
    }

    [Fact]
    public async Task Sync_ExceedingPendingDependsOnBudget_SkipsCleanlyAndReportsSkippedRelations()
    {
        // Each relation has 2 eligible depends_on entries (child + parent).
        // With MaxPendingDependsOn = 6, only 3 relations fit out of 7.
        var harness = BuildDiHarness(new Dictionary<string, string?>
        {
            ["Gateway:Dbt:MaxRelationsPerManifest"] = "100",
            ["Gateway:Dbt:MaxPendingDependsOn"] = "6"
        });

        var manifest = BuildCombinationManifest(7);

        await using var dryStream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var dryResult = await harness.Service.IngestManifestStreamAsClusterAdminAsync(dryStream, dryRun: true);

        dryResult.Success.ShouldBeTrue();
        dryResult.ImportedRelationsCount.ShouldBe(3);
        dryResult.SkippedRelationsTotal.ShouldBe(4);
        dryResult.SkippedRelationsTruncated.ShouldBeFalse();
        dryResult.SkippedRelations.ShouldBe([
            "test.proj.rel_00003",
            "test.proj.rel_00004",
            "test.proj.rel_00005",
            "test.proj.rel_00006"
        ]);
        var warning = dryResult.Warnings.ShouldHaveSingleItem();
        warning.ShouldContain("TOO_MANY_RELATIONS");
        warning.ShouldContain("depends_on");
        warning.ShouldContain("4");
    }

    [Fact]
    public async Task Sync_CutoffIsDeterministicRegardlessOfManifestKeyOrder()
    {
        var harnessA = BuildDiHarness(new Dictionary<string, string?>
        {
            ["Gateway:Dbt:MaxRelationsPerManifest"] = "8"
        });
        var harnessB = BuildDiHarness(new Dictionary<string, string?>
        {
            ["Gateway:Dbt:MaxRelationsPerManifest"] = "8"
        });

        var forwardManifest = BuildMixedRelationManifest(reverseOrder: false);
        var reversedManifest = BuildMixedRelationManifest(reverseOrder: true);

        await using var streamA = new MemoryStream(Encoding.UTF8.GetBytes(forwardManifest));
        var resultA = await harnessA.Service.IngestManifestStreamAsClusterAdminAsync(streamA, dryRun: false);

        await using var streamB = new MemoryStream(Encoding.UTF8.GetBytes(reversedManifest));
        var resultB = await harnessB.Service.IngestManifestStreamAsClusterAdminAsync(streamB, dryRun: false);

        resultA.ImportedRelationsCount.ShouldBe(8);
        resultB.ImportedRelationsCount.ShouldBe(8);
        resultA.SkippedRelationsTotal.ShouldBe(resultB.SkippedRelationsTotal);
        resultA.SkippedRelations.ShouldBe(resultB.SkippedRelations);
        resultA.Warnings.ShouldBe(resultB.Warnings);

        var namesA = harnessA.Relations.CreateCalls.Select(r => r.RelationName).ToArray();
        var namesB = harnessB.Relations.CreateCalls.Select(r => r.RelationName).ToArray();
        namesA.ShouldBe(namesB);
    }

    [Fact]
    public async Task Sync_PendingDependsOnCutoffIsDeterministicRegardlessOfManifestKeyOrder()
    {
        var forwardManifest = BuildCombinationManifest(8, reverseOrder: false);
        var reversedManifest = BuildCombinationManifest(8, reverseOrder: true);

        await using var streamA = new MemoryStream(Encoding.UTF8.GetBytes(forwardManifest));
        var parsedA = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(streamA, maxRelations: 100, maxPendingDependsOn: 6);

        await using var streamB = new MemoryStream(Encoding.UTF8.GetBytes(reversedManifest));
        var parsedB = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(streamB, maxRelations: 100, maxPendingDependsOn: 6);

        parsedA.Relationships.Select(r => r.Name).ShouldBe(["fk_00000", "fk_00001", "fk_00002"]);
        parsedB.Relationships.Select(r => r.Name).ShouldBe(["fk_00000", "fk_00001", "fk_00002"]);
        parsedA.SkippedRelationsTotal.ShouldBe(5);
        parsedB.SkippedRelationsTotal.ShouldBe(5);
        parsedA.SkippedRelations.ShouldBe(parsedB.SkippedRelations);
    }

    [Fact]
    public async Task Endpoint_DryRunAndRealSync_SurfaceSkippedRelationsAndLimits()
    {
        var harness = BuildDiHarness(new Dictionary<string, string?>
        {
            ["Gateway:Dbt:MaxRelationsPerManifest"] = "4",
            ["Gateway:Dbt:MaxPendingDependsOn"] = "1000"
        });
        var manifestBytes = Encoding.UTF8.GetBytes(BuildCombinationManifest(7));

        var dryCtx = CreateEndpointAdminContext(manifestBytes, harness.Options);
        dryCtx.Request.QueryString = new QueryString("?dryRun=true");
        var dryResponse = await DbtEndpoints.HandleSyncAsync(dryCtx, new ModuleRequestContext(), harness.Service);
        await dryResponse.ExecuteAsync(dryCtx);

        dryCtx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        dryCtx.Response.Body.Position = 0;
        using (var dryDoc = await JsonDocument.ParseAsync(dryCtx.Response.Body))
        {
            dryDoc.RootElement.GetProperty("skippedRelationsTotal").GetInt32().ShouldBe(3);
            dryDoc.RootElement.GetProperty("skippedRelationsTruncated").GetBoolean().ShouldBeFalse();
            dryDoc.RootElement.GetProperty("skippedRelations").EnumerateArray().Select(e => e.GetString()).ShouldBe([
                "test.proj.rel_00004",
                "test.proj.rel_00005",
                "test.proj.rel_00006"
            ]);
            dryDoc.RootElement.GetProperty("maxRelationsPerManifest").GetInt32().ShouldBe(4);
            dryDoc.RootElement.GetProperty("maxPendingDependsOn").GetInt32().ShouldBe(1000);
        }

        dryCtx.Features.Get<AuditContext>()!.AdditionalDetails["skipped_relations_total"].ShouldBe(3);

        var realCtx = CreateEndpointAdminContext(manifestBytes, harness.Options);
        var realResponse = await DbtEndpoints.HandleSyncAsync(realCtx, new ModuleRequestContext(), harness.Service);
        await realResponse.ExecuteAsync(realCtx);

        realCtx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        realCtx.Response.Body.Position = 0;
        using (var realDoc = await JsonDocument.ParseAsync(realCtx.Response.Body))
        {
            realDoc.RootElement.GetProperty("skippedRelationsTotal").GetInt32().ShouldBe(3);
            realDoc.RootElement.GetProperty("skippedRelationsTruncated").GetBoolean().ShouldBeFalse();
            realDoc.RootElement.TryGetProperty("maxRelationsPerManifest", out _).ShouldBeFalse();
            realDoc.RootElement.TryGetProperty("maxPendingDependsOn", out _).ShouldBeFalse();
        }
    }

    [Fact]
    public async Task Parse_SkippedRelationNames_SanitizeControlCharsAndLength()
    {
        var longBadId = "test.proj.z_" + new string('x', 200) + "\r\n\u0007evil";
        var manifest = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["nodes"] = new Dictionary<string, object>
            {
                ["model.proj.parent"] = ModelNode("parent", ["id"]),
                ["model.proj.child"] = ModelNode("child", ["pid"]),
                ["test.proj.a_kept"] = RelTest("ref('parent')", "pid", "id", ["model.proj.child", "model.proj.parent"]),
                [longBadId] = RelTest("ref('parent')", "pid", "id", ["model.proj.child", "model.proj.parent"])
            }
        });

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream, maxRelations: 1, maxPendingDependsOn: 100);

        parsed.SkippedRelationsTotal.ShouldBe(1);
        var reported = parsed.SkippedRelations.ShouldHaveSingleItem();
        reported.Length.ShouldBeLessThanOrEqualTo(DbtIdentifierSanitizer.MaxLogLength);
        reported.Any(char.IsControl).ShouldBeFalse();
        parsed.Warnings.ShouldAllBe(w => !w.Any(char.IsControl));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("not-a-number")]
    [InlineData("")]
    [InlineData("1000001")]
    [Trait("Category", "Security")]
    public void DbtModule_InvalidMaxRelationsPerManifest_FailsClosedOnStartup(string rawValue)
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Dbt:MaxRelationsPerManifest"] = rawValue
            })
            .Build();

        var module = new DbtModule();
        Should.Throw<InvalidOperationException>(() =>
            module.ConfigureServices(new ServiceCollection(), config, new FakeModuleHostContext()));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("not-a-number")]
    [InlineData("")]
    [InlineData("50000001")]
    [Trait("Category", "Security")]
    public void DbtModule_InvalidMaxPendingDependsOn_FailsClosedOnStartup(string rawValue)
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Dbt:MaxPendingDependsOn"] = rawValue
            })
            .Build();

        var module = new DbtModule();
        Should.Throw<InvalidOperationException>(() =>
            module.ConfigureServices(new ServiceCollection(), config, new FakeModuleHostContext()));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void DbtModuleOptionsValidator_OutOfRangeValues_FailValidation()
    {
        var validator = new DbtModuleOptionsValidator();

        validator.Validate(null, new DbtModuleOptions { MaxRelationsPerManifest = 0 }).Failed.ShouldBeTrue();
        validator.Validate(null, new DbtModuleOptions { MaxRelationsPerManifest = DbtModuleOptions.MaxAllowedRelationsPerManifest + 1 }).Failed.ShouldBeTrue();
        validator.Validate(null, new DbtModuleOptions { MaxPendingDependsOn = 0 }).Failed.ShouldBeTrue();
        validator.Validate(null, new DbtModuleOptions { MaxPendingDependsOn = DbtModuleOptions.MaxAllowedPendingDependsOn + 1 }).Failed.ShouldBeTrue();
        validator.Validate(null, new DbtModuleOptions()).Succeeded.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void UnknownGatewayKeyGuard_AcceptsRelationLimitKeysWhenDbtLoaded_RejectsWhenAbsent()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Dbt:MaxRelationsPerManifest"] = "25000",
                ["Gateway:Dbt:MaxPendingDependsOn"] = "1250000"
            })
            .Build();

        Should.NotThrow(() => UnknownGatewayKeyGuard.Validate(
            config,
            loadedModuleIds: ["dbt"],
            claimedModuleSections: ["Gateway:Dbt"]));

        var ex = Should.Throw<InvalidOperationException>(() => UnknownGatewayKeyGuard.Validate(
            config,
            loadedModuleIds: Array.Empty<string>(),
            claimedModuleSections: Array.Empty<string>()));
        ex.Message.ShouldContain("dbt");
    }

    private static DiHarness BuildDiHarness(Dictionary<string, string?> configValues)
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(configValues)
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(Options.Create(new GatewayOptions
        {
            Tenancy = new TenancyOptions { DefaultTenantId = TestTenants.Default.Value }
        }));

        var proposals = new InMemoryDbtProposalRepository();
        var metadata = new InMemoryTableMetadataRepository();
        var lineage = new InMemoryLineageGraphStore();
        var relations = new InMemoryTableRelationRepository();
        var auditLog = new InMemoryAuditLogRepository();

        services.AddSingleton<IDbtProposalRepository>(proposals);
        services.AddSingleton<ITableMetadataRepository>(metadata);
        services.AddSingleton<ILineageGraphStore>(lineage);
        services.AddSingleton<ITableRelationRepository>(relations);
        services.AddSingleton<IAuditLogRepository>(auditLog);
        services.AddSingleton<ILogger<DbtMetadataIngestionService>>(NullLogger<DbtMetadataIngestionService>.Instance);

        var module = new DbtModule();
        module.ConfigureServices(services, config, new FakeModuleHostContext());

        var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<DbtModuleOptions>>();
        var service = new DbtMetadataIngestionService(
            proposals,
            metadata,
            lineage,
            epochRepository: null,
            gatewayOptions: provider.GetRequiredService<IOptions<GatewayOptions>>(),
            sqlEndpointLoader: null,
            relationRepository: relations,
            virtualFilterAdmin: null,
            tagImport: null,
            artifactStore: null,
            testTargetMap: provider.GetRequiredService<IDbtTestTargetMap>(),
            logger: NullLogger<DbtMetadataIngestionService>.Instance,
            auditLog: auditLog,
            dbtOptions: options);
        return new DiHarness(service, relations, options);
    }

    private static DefaultHttpContext CreateEndpointAdminContext(byte[] bodyBytes, IOptions<DbtModuleOptions> dbtOptions)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(dbtOptions);

        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "u-dbt-admin"),
            new(ClaimTypes.Role, "DbtAdmin"),
            new(ClaimTypes.Role, "ClusterAdmin"),
            new(ClaimTypes.PrimarySid, "S-1-5-21-dbt"),
            new("tenant_id", TestTenants.Default.Value)
        };

        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")),
            RequestServices = services.BuildServiceProvider()
        };
        ctx.Response.Body = new MemoryStream();
        ctx.Request.Body = new MemoryStream(bodyBytes);
        ctx.Request.ContentLength = bodyBytes.Length;
        ctx.Features.Set(new AuditContext());
        return ctx;
    }

    private static string BuildCombinationManifest(int relationCount, bool reverseOrder = false)
    {
        var nodes = new Dictionary<string, object>
        {
            ["model.proj.parent"] = ModelNode("parent", ["id"], uniqueColumns: ["id"]),
            ["model.proj.child"] = ModelNode("child", ["pid"])
        };

        var indices = Enumerable.Range(0, relationCount);
        if (reverseOrder)
        {
            indices = indices.Reverse();
        }

        foreach (var i in indices)
        {
            nodes[$"test.proj.rel_{i:D5}"] = ComboRelTest(
                "ref('parent')",
                ["pid"],
                ["id"],
                $"fk_{i:D5}",
                ["model.proj.child", "model.proj.parent"]);
        }

        return JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["metadata"] = new Dictionary<string, object> { ["project_name"] = "proj" },
            ["nodes"] = nodes
        });
    }

    private static string BuildMixedRelationManifest(bool reverseOrder)
    {
        var nodes = new List<KeyValuePair<string, object>>
        {
            new("model.proj.parent", ModelNode("parent", ["id"], uniqueColumns: ["id"])),
            new("model.proj.parent_0", ModelNode("parent_0", ["id"], uniqueColumns: ["id"])),
            new("model.proj.parent_1", ModelNode("parent_1", ["id"], uniqueColumns: ["id"])),
            new("model.proj.parent_2", ModelNode("parent_2", ["id"], uniqueColumns: ["id"])),
            new("model.proj.parent_3", ModelNode("parent_3", ["id"], uniqueColumns: ["id"])),
            new("model.proj.child_fk", ModelNodeWithConstraints("child_fk",
                reverseOrder
                    ? ["c3", "c2", "c1", "c0"]
                    : ["c0", "c1", "c2", "c3"])),
            new("model.proj.child_test", ModelNode("child_test", ["pid"]))
        };

        for (var i = 0; i < 8; i++)
        {
            nodes.Add(new($"test.proj.combo_{i:D2}", ComboRelTest(
                "ref('parent')",
                ["pid"],
                ["id"],
                $"fk_combo_{i:D2}",
                ["model.proj.child_test", "model.proj.parent"])));
        }

        for (var i = 0; i < 4; i++)
        {
            nodes.Add(new($"test.proj.single_{i:D2}", RelTest(
                "ref('parent')",
                "pid",
                "id",
                ["model.proj.child_test", "model.proj.parent"])));
        }

        if (reverseOrder)
        {
            nodes.Reverse();
        }

        var ordered = new Dictionary<string, object>();
        foreach (var kv in nodes)
        {
            ordered[kv.Key] = kv.Value;
        }

        return JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["metadata"] = new Dictionary<string, object> { ["project_name"] = "proj" },
            ["nodes"] = ordered
        });
    }

    private static Dictionary<string, object> ModelNode(string name, string[] columns, string[]? uniqueColumns = null)
    {
        var cols = new Dictionary<string, object>();
        foreach (var c in columns)
        {
            var colObj = new Dictionary<string, object> { ["name"] = c, ["data_type"] = "bigint" };
            if (uniqueColumns is not null && uniqueColumns.Contains(c))
            {
                colObj["constraints"] = new object[] { new Dictionary<string, object> { ["type"] = "unique" } };
            }

            cols[c] = colObj;
        }

        return new Dictionary<string, object>
        {
            ["name"] = name,
            ["database"] = "db",
            ["schema"] = "s",
            ["package_name"] = "proj",
            ["config"] = new Dictionary<string, object> { ["materialized"] = "table" },
            ["columns"] = cols
        };
    }

    private static Dictionary<string, object> ModelNodeWithConstraints(string name, string[] fkColumnsOrder)
    {
        var cols = new Dictionary<string, object>();
        foreach (var c in fkColumnsOrder)
        {
            var parentSuffix = c[1..];
            cols[c] = new Dictionary<string, object>
            {
                ["name"] = c,
                ["data_type"] = "bigint",
                ["constraints"] = new object[]
                {
                    new Dictionary<string, object>
                    {
                        ["type"] = "foreign_key",
                        ["to"] = $"ref('parent_{parentSuffix}')",
                        ["to_columns"] = new[] { "id" }
                    }
                }
            };
        }

        return new Dictionary<string, object>
        {
            ["name"] = name,
            ["database"] = "db",
            ["schema"] = "s",
            ["package_name"] = "proj",
            ["config"] = new Dictionary<string, object> { ["materialized"] = "table" },
            ["columns"] = cols
        };
    }

    private static Dictionary<string, object> RelTest(string to, string columnName, string field, string[] dependsOn) =>
        new()
        {
            ["package_name"] = "proj",
            ["depends_on"] = new Dictionary<string, object> { ["nodes"] = dependsOn },
            ["test_metadata"] = new Dictionary<string, object>
            {
                ["name"] = "relationships",
                ["kwargs"] = new Dictionary<string, object>
                {
                    ["to"] = to,
                    ["column_name"] = columnName,
                    ["field"] = field
                }
            }
        };

    private static Dictionary<string, object> ComboRelTest(
        string to,
        string[] columns,
        string[] fields,
        string relationName,
        string[] dependsOn) =>
        new()
        {
            ["package_name"] = "proj",
            ["depends_on"] = new Dictionary<string, object> { ["nodes"] = dependsOn },
            ["test_metadata"] = new Dictionary<string, object>
            {
                ["name"] = "relationships_combination",
                ["kwargs"] = new Dictionary<string, object>
                {
                    ["to"] = to,
                    ["columns"] = columns,
                    ["fields"] = fields,
                    ["relation_name"] = relationName
                }
            }
        };

    private sealed record DiHarness(
        IDbtMetadataIngestionService Service,
        InMemoryTableRelationRepository Relations,
        IOptions<DbtModuleOptions> Options);

    private sealed class FakeModuleHostContext : IModuleHostContext
    {
        public TimeProvider Time => TimeProvider.System;
        public string HostVersion => "test";
    }
}
