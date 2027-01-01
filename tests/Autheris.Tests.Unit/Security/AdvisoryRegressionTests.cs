namespace Autheris.Tests.Unit.Security;

using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Common.Fakes;
using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.Federation.Services;
using Autheris.Application.Governance.Services;
using Autheris.Application.Olap;
using Autheris.Application.Security.Totp.Services;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Connectors;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>
/// Regression cases for the P0 advisories of the security lane (sub-package 1): one case per fix-list bullet.
/// The bullets that need per-member column decisions inside the cross-source planner are tracked by WP-SIMPL-21 / the Sql lane.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class AdvisoryRegressionTests
{
    private const string Spec = """{"openapi":"3.0.0","info":{"title":"T","version":"1"},"paths":{"/a":{"get":{"summary":"x"}}},"components":{"schemas":{"A":{"type":"object","properties":{"id":{"type":"string"}}}}}}""";

    private static readonly ICatalogSearchEngine UnusedSearch = Substitute.For<ICatalogSearchEngine>();

    private static CatalogDiscoveryService Discovery(IKeyVaultSecretProvider provider, IOpenApiIngestionService ingestion) =>
        new(new InMemoryTableMetadataRepository(), AuditWriterTestServices.Over(new InMemoryAuditLogRepository()),
            Options.Create(new GatewayOptions()), null,
            provider, ingestion, UnusedSearch, NullLogger<CatalogDiscoveryService>.Instance);

    private static RequestContext Ctx() => new(new Sid("admin"), Roles: ["GovernanceAdmin"]);

    private static TableMetadata Table(string name, string source = "src_b") => new()
    {
        Identifier = new TableIdentifier(source, "dbo", name),
        Table = new Table { SourceName = source, SchemaName = "dbo", TableName = name, DataSourceType = DataSourceType.Sql, IsActive = true },
        Columns = [],
        PrimaryKeyColumns = []
    };

    [Theory]
    [InlineData("secret_namespace_is_bound_to_the_datasource")]
    [InlineData("foreign_datasource_secret_ref_is_rejected")]
    [InlineData("existing_secret_is_never_overwritten")]
    [InlineData("throwing_provider_denies_the_write")]
    [InlineData("mcp_registration_uses_the_datasource_namespace")]
    [InlineData("mcp_registration_refuses_existing_secret")]
    [InlineData("ingestion_refuses_existing_secret")]
    public async Task Ghsa_v5c2_cc86_regression(string bullet)
    {
        var secrets = bullet == "throwing_provider_denies_the_write"
            ? new InMemoryKeyVaultSecretProvider(_ => throw new InvalidOperationException("backend unavailable"))
            : new InMemoryKeyVaultSecretProvider();
        var ingestion = Substitute.For<IOpenApiIngestionService>();
        ingestion.IngestOpenApiJsonAsync(default!, default!, default, default, default, default).ReturnsForAnyArgs(
            new OpenApiIngestionResult(true, "T", 1, 1, ["a"], []));
        var request = new DatasourceRegistrationRequest("Crane", "telemetry", SpecContent: Spec,
            Auth: new DatasourceAuthDto("apiKey", Name: "X-K", Value: "legit-secret"));

        switch (bullet)
        {
            case "secret_namespace_is_bound_to_the_datasource":
                (await Discovery(secrets, ingestion).RegisterDatasourceAsync(request, Ctx())).Success.ShouldBeTrue();
                secrets.WrittenRefs.ShouldContain("datasource:telemetry:crane:secret");
                break;
            case "foreign_datasource_secret_ref_is_rejected":
                var foreign = request with { Auth = new DatasourceAuthDto("apiKey", Name: "X-K", SecretRef: "datasource:telemetry:other:secret") };
                await Should.ThrowAsync<ArgumentException>(() => Discovery(secrets, ingestion).RegisterDatasourceAsync(foreign, Ctx()));
                secrets.WrittenRefs.ShouldBeEmpty();
                break;
            case "existing_secret_is_never_overwritten":
                secrets.Add("datasource:telemetry:crane:secret", [9, 9, 9]);
                await Should.ThrowAsync<ArgumentException>(() => Discovery(secrets, ingestion).RegisterDatasourceAsync(request, Ctx()));
                secrets.WrittenRefs.ShouldBeEmpty();
                break;
            case "throwing_provider_denies_the_write":
                await Should.ThrowAsync<ArgumentException>(() => Discovery(secrets, ingestion).RegisterDatasourceAsync(request, Ctx()));
                secrets.WrittenRefs.ShouldBeEmpty();
                break;
            case "mcp_registration_uses_the_datasource_namespace":
                var planning = new AccessPlanningService(AuditWriterTestServices.Over(new InMemoryAuditLogRepository()), new InMemoryTableMetadataRepository(),
                    new InMemoryConsentRepository(), new TotpVerificationService(), new InMemoryTotpSecretStore(), secretProvider: secrets);
                var mcp = new AdminRegisterDatasourceRequest("crane", "telemetry", Auth: new DatasourceAuthDto("apiKey", Secret: "s"));
                var registered = await planning.RegisterDatasourceAsync(mcp, "admin");
                registered.SecretRef.ShouldBe("datasource:telemetry:crane:auth_secret");
                break;
            case "mcp_registration_refuses_existing_secret":
                secrets.Add("datasource:telemetry:crane:auth_secret", [9]);
                var existing = new AccessPlanningService(AuditWriterTestServices.Over(new InMemoryAuditLogRepository()), new InMemoryTableMetadataRepository(),
                    new InMemoryConsentRepository(), new TotpVerificationService(), new InMemoryTotpSecretStore(), secretProvider: secrets);
                await Should.ThrowAsync<ArgumentException>(() => existing.RegisterDatasourceAsync(
                    new AdminRegisterDatasourceRequest("crane", "telemetry", Auth: new DatasourceAuthDto("apiKey", Secret: "s")), "admin"));
                secrets.WrittenRefs.ShouldBeEmpty();
                break;
            case "ingestion_refuses_existing_secret":
                var existingSecrets = new InMemoryKeyVaultSecretProvider([9]);
                var direct = new OpenApiIngestionService(new InMemoryTableMetadataRepository(), NullLogger<OpenApiIngestionService>.Instance, secretProvider: existingSecrets);
                foreach (var (type, scheme) in new[] { ("apiKey", (string?)null), ("http", "bearer"), ("oauth2", null) })
                {
                    var auth = new DatasourceAuthDto(type, Scheme: scheme, Value: "v", ClientSecret: "v", SecretRef: "datasource:telemetry:crane:secret");
                    await Should.ThrowAsync<ArgumentException>(() => direct.IngestOpenApiJsonAsync(Spec, "telemetry", defaultBaseUrl: null, auth: auth, dryRun: false));
                }

                existingSecrets.WrittenRefs.ShouldBeEmpty();
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(bullet), bullet, "Unknown regression case.");
        }
    }

    [Theory]
    [InlineData("strictest_rule_wins_in_any_order")]
    [InlineData("rule_change_invalidates_the_cache")]
    public async Task Ghsa_7pjw_hvff_regression(string bullet)
    {
        static TableMetadata WithRule(string name, string ruleType) => Table(name) with
        {
            Columns = [new TableColumn { ColumnName = "pin" }],
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["pin"] = new MaskingRule { RuleType = ruleType } }
        };

        var repo = new MutableTableRepo();
        var catalog = new CatalogFederatedMaskingCatalog(repo, Options.Create(new GatewayOptions()), new Autheris.Application.Policy.Classification.EffectiveColumnClassificationReader(new Autheris.Tests.Unit.Governance.Classification.TestInMemoryClassificationStore()));

        void Returns(params TableMetadata[] tables) =>
            repo.Tables = tables;

        if (bullet.StartsWith("rule_change", StringComparison.Ordinal))
        {
            Returns(WithRule("t1", "MASK_EMAIL"));
            (await catalog.GetClassificationsAsync())["pin"].RuleType.ShouldBe("MASK_EMAIL");
            Returns(WithRule("t1", "NULLIFY"));
            catalog.Invalidate();
            (await catalog.GetClassificationsAsync())["pin"].RuleType.ShouldBe("NULLIFY");
            return;
        }

        var own = WithRule("t1", "NULLIFY");
        var second = WithRule("t2", "MASK_EMAIL");
        foreach (var order in new[] { new[] { own, second }, new[] { second, own } })
        {
            Returns(order);
            catalog.Invalidate();
            (await catalog.GetClassificationsAsync())["pin"].RuleType.ShouldBe("NULLIFY");
        }
    }

    [Theory]
    [InlineData("audit_reports_actual_masking_path")]
    [InlineData("non_root_deny_column_never_staged_wildcard")]
    [InlineData("non_root_deny_column_never_staged_explicit")]
    [InlineData("name_clash_root_clear_member_masked_stays_masked")]
    [InlineData("member_mask_applied_per_member")]
    public async Task Ghsa_7ccv_5qwm_regression(string bullet)
    {
        if (bullet != "audit_reports_actual_masking_path")
        {
            await (bullet switch
            {
                "non_root_deny_column_never_staged_wildcard" => FederatedSubtreeColumnDecisionTests.AssertDenyColumnNeverStagedAsync(wildcard: true),
                "non_root_deny_column_never_staged_explicit" => FederatedSubtreeColumnDecisionTests.AssertDenyColumnNeverStagedAsync(wildcard: false),
                "name_clash_root_clear_member_masked_stays_masked" => FederatedSubtreeColumnDecisionTests.AssertMemberMaskAppliedPerMemberAsync(nameClash: true),
                "member_mask_applied_per_member" => FederatedSubtreeColumnDecisionTests.AssertMemberMaskAppliedPerMemberAsync(nameClash: false),
                _ => throw new ArgumentOutOfRangeException(nameof(bullet))
            });
            return;
        }

        var engine = new FastSqlEngine();
        const string sql = "SELECT o.id, oi.item_name FROM pg.public.orders o JOIN pg.public.order_items oi ON o.id = oi.order_id JOIN ms.dbo.shipments s ON o.id = s.id";
        var metadata = engine.Analyze(sql.AsMemory());

        TableMetadata Meta(string domain, string schema, string name, params string[] cols) => new()
        {
            Identifier = new TableIdentifier(domain, schema, name),
            Table = new Table { TableName = name, SchemaName = schema, SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql, SourceName = domain, IsActive = true },
            Columns = cols.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList()
        };

        var metas = new[] { Meta("pg", "public", "orders", "id"), Meta("pg", "public", "order_items", "id", "order_id", "item_name"), Meta("ms", "dbo", "shipments", "id") };
        var tables = metas.Select((m, i) => new ResolvedSourceTable(metadata.ReferencedTables[i], m.Identifier, m, m.Identifier.Domain)).ToList();
        var decisions = tables.ToDictionary(t => t.Metadata.Identifier,
            t => TableAccessDecision.Allowed(t.Metadata.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true));
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-REG")], "TestAuth"));
        var requests = new CrossSourcePlanner(engine).Plan(sql, metadata, tables, decisions, new CrossSourceOptions { Enabled = true }, user).StagingRequests.Where(r => r.Metadata.Identifier.Domain == "pg").ToList();

        var connector = new StubAutherisConnector(
            "pg",
            rows: [new Dictionary<string, object?> { ["id"] = 1, ["item_name"] = "Widget" }],
            getSplits: (_, _, _) => Task.FromResult<IReadOnlyList<ConnectorSplit>>([ConnectorSplit.Default("s")]));
        var registry = new InMemoryConnectorRegistry();
        registry.RegisterConnector("pg", connector);
        var audit = new InMemoryAuditLogRepository();

        var staging = new FederatedStagingService(registry, StubColumnMaskingProvider.Null, audit,
            Options.Create(new GatewayOptions { DataSources = new SqlDataSourceOptions { Allowlist = ["pg", "ms", "sales", "hr"] } }), NullLogger<FederatedStagingService>.Instance);
        await staging.StageAsync(requests, user, new FederationBudget(5, 1000, 5000, 32 * 1024 * 1024, 128 * 1024 * 1024, 30, 4));

        var members = audit.Entries.Where(e => e.EventType == AuditEventTypes.WebSqlCrossSourceSourceRead).ToList();
        members.ShouldNotBeEmpty();
        members.ShouldAllBe(e => JsonDocument.Parse(e.DetailsJson!).RootElement.GetProperty("inDbMaskingExecuted").GetBoolean() == false);
    }

    [Theory]
    [InlineData("definition_connection_gated")]
    [InlineData("definition_data_source_gated")]
    [InlineData("table_source_gated")]
    [InlineData("empty_table_source_still_gated")]
    [InlineData("denied_source_never_reaches_invoker")]
    [InlineData("subscription_without_registered_gate_denied")]
    [InlineData("all_tables_subscription_admission")]
    [InlineData("iceberg_list_hides_denied_sources")]
    [InlineData("webhook_drop_is_recorded")]
    public async Task Ghsa_92vp_pp52_regression(string bullet)
    {
        switch (bullet)
        {
            case "definition_connection_gated":
                await Procedures.ProcedureTransportGateTests.AssertSourceDeniedBeforeInvokeAsync("definition_connection");
                break;
            case "definition_data_source_gated":
                await Procedures.ProcedureTransportGateTests.AssertSourceDeniedBeforeInvokeAsync("definition_data_source");
                break;
            case "table_source_gated":
                await Procedures.ProcedureTransportGateTests.AssertSourceDeniedBeforeInvokeAsync("table_source");
                break;
            case "empty_table_source_still_gated":
                await Procedures.ProcedureTransportGateTests.AssertSourceDeniedBeforeInvokeAsync("empty_table_source_uses_domain");
                await Procedures.ProcedureTransportGateTests.AssertEmptySourceNameStillGatedAsync();
                break;
            case "denied_source_never_reaches_invoker":
                // Every denial case above asserts the invoker and the row-scope resolver were not called.
                await Procedures.ProcedureTransportGateTests.AssertSourceDeniedBeforeInvokeAsync("table_source");
                break;
            case "subscription_without_registered_gate_denied":
                await Autheris.Tests.Unit.GraphQL.CdcSubscriptionGovernorTransportTests.AssertNoGateDeniesTableSubscriptionAsync();
                break;
            case "all_tables_subscription_admission":
                await Autheris.Tests.Unit.GraphQL.CdcSubscriptionGovernorTransportTests.AssertAllTablesAdmissionAsync();
                break;
            case "iceberg_list_hides_denied_sources":
                await Autheris.Tests.Unit.Federation.IcebergListTransportGateTests.AssertListHidesDeniedSourcesAsync();
                break;
            case "webhook_drop_is_recorded":
                await Autheris.Tests.Unit.Streaming.CdcWebhookDeliveryServiceTests.AssertTransportDropIsRecordedAsync();
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(bullet));
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Ghsa_3fhv_363w_regression()
    {
        var ordersId = new TableIdentifier("sales", "dbo", "orders");
        var hiddenId = new TableIdentifier("hr", "dbo", "salaries");

        var orders = new TableMetadata
        {
            Identifier = ordersId,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "orders", DisplayName = "Orders", IsActive = true },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int", DiscoveryHidden = false, Description = "Order ID" },
                new TableColumn { ColumnName = "secret_note", DataType = "varchar", DiscoveryHidden = true, Description = "Internal note" }
            ]
        };
        var salaries = new TableMetadata
        {
            Identifier = hiddenId,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "hr", SchemaName = "dbo", TableName = "salaries", DisplayName = "Salaries", IsActive = true },
            Columns = [new TableColumn { ColumnName = "salary", DataType = "int" }]
        };

        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetAllTablesAsync(Arg.Any<CancellationToken>()).Returns(Task.FromResult<IReadOnlyList<TableMetadata>>([orders, salaries]));
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeSingleReadsFromCatalog(repo);

        var consents = Substitute.For<IConsentRepository>();
        consents.GetAllActiveConsentsForSubjectsAsync(
                Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>([new Consent { TableIdentifier = ordersId, Effect = ConsentEffect.Allow}]));

        var golden = new Autheris.Application.Mcp.Services.GoldenQueryService(
            Options.Create(new GatewayOptions()),
            NullLogger<Autheris.Application.Mcp.Services.GoldenQueryService>.Instance);
        golden.RegisterGoldenQuery(new GoldenQuery("gq-safe", "sales", "orders", "Safe", "", "query { orders { id } }"));
        golden.RegisterGoldenQuery(new GoldenQuery("gq-hidden-col", "sales", "orders", "HiddenCol", "", "query { orders { id secret_note } }"));
        golden.RegisterGoldenQuery(new GoldenQuery("gq-hidden-rel", "sales", "orders", "HiddenRel", "", "query { orders { id salaries { salary } } }"));

        var map = Substitute.For<Autheris.Application.Mcp.Interfaces.IGraphQlCatalogMap>();
        map.GetTableAsync(ordersId, Arg.Any<CancellationToken>())
            .Returns(new GraphQlTableMapping(
                ordersId,
                "orders",
                "Orders",
                "OrdersFilter",
                "OrdersOrderBy",
                [new GraphQlColumnMapping("id", "id", "Int"), new GraphQlColumnMapping("secret_note", "secret_note", "String")],
                [new GraphQlRelationMapping("salaries", hiddenId, true)]));

        var compiler = new Autheris.Application.Mcp.Services.SemanticMcpCompiler(
            repo,
            NullLogger<Autheris.Application.Mcp.Services.SemanticMcpCompiler>.Instance,
            golden,
            consents,
            graphQlCatalogMap: map,
            decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll());

        var caller = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER")], "Bearer"));

        var compiled = await compiler.CompileToolAsync("query_orders", ordersId);
        compiled.InputJsonSchema.ShouldContain("\"id\"");
        compiled.InputJsonSchema.ShouldNotContain("secret_note");

        var examples = await compiler.ReadSemanticResourceAsync(caller, "examples://sales/orders");
        examples.ShouldNotBeNull();
        examples!.Text.ShouldContain("Safe");
        examples.Text.ShouldNotContain("secret_note");
        examples.Text.ShouldNotContain("salaries");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Ghsa_6cm8_cfcm_regression()
    {
        var tables = new Autheris.Tests.Unit.Catalog.Discovery.FakeDiscoveryTableRepository();
        var orders = Autheris.Tests.Unit.Catalog.Discovery.DiscoveryTestBuilder.MakeTable(
            "sales",
            "orders",
            columns: [("id", false, false), ("ssn", true, false)]);
        tables.Tables.Add(orders);

        var store = new Autheris.Tests.Unit.Catalog.Discovery.FakeDiscoveryArtifactStore();
        store.Artifacts[orders.Table.Id] = new DiscoveryArtifacts(
            orders.Table.Id,
            SamplesJson: """[{"id":1,"ssn":"CANARY-PII-999"}]""",
            StatisticsJson: null,
            ContentSha256: "sha",
            UploadedBy: "S-UP",
            UploadedAt: DateTimeOffset.UtcNow,
            SchemaVersion: 1);

        var pdp = new Autheris.Tests.Unit.Catalog.Discovery.FakeAccessDecisionPoint(req => TableAccessDecision.Allowed(
            req.Object.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["ssn"] = ColumnAccessLevel.Mask
            }));

        var normalUser = Autheris.Tests.Unit.Catalog.Discovery.DiscoveryTestBuilder.User("S-1-5-21-NORMAL");

        var withPdp = new Autheris.Application.Catalog.Discovery.DiscoveryArtifactService(
            tables,
            store,
            new Autheris.Tests.Unit.Catalog.Discovery.FakeDiscoveryOwnershipRepository(),
            new Autheris.Tests.Unit.Catalog.Discovery.FakeAuditWriter(),
            new Autheris.Application.Security.GatewayRoleEvaluator(),
            Options.Create(new GatewayOptions { }),
            Options.Create(new CatalogDiscoveryOptions()),
            decisionPoint: pdp);
        var samples = await withPdp.GetSamplesAsync(normalUser, orders.Identifier.ToString());
        samples.Payload!.Available.ShouldBeTrue();
        samples.Payload.Samples[0].ContainsKey("id").ShouldBeTrue();
        samples.Payload.Samples[0].ContainsKey("ssn").ShouldBeFalse();

        var withoutPdp = new Autheris.Application.Catalog.Discovery.DiscoveryArtifactService(
            tables,
            store,
            new Autheris.Tests.Unit.Catalog.Discovery.FakeDiscoveryOwnershipRepository(),
            new Autheris.Tests.Unit.Catalog.Discovery.FakeAuditWriter(),
            new Autheris.Application.Security.GatewayRoleEvaluator(),
            Options.Create(new GatewayOptions { }),
            Options.Create(new CatalogDiscoveryOptions()));
        var failClosed = await withoutPdp.GetSamplesAsync(normalUser, orders.Identifier.ToString());
        failClosed.Payload!.Available.ShouldBeFalse();
        failClosed.Payload.Samples.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Ghsa_vxp8_mf72_regression()
    {
        // 1. IdentityPipeline strips the ClusterAdmin alias of GatewayAdmin resolved by IRoleResolver for ForwardAuth principals.
        var realm = new Autheris.Domain.Identity.IdentityRealm(
            "forward-realm",
            Autheris.Domain.Identity.IdentityRealmKind.ForwardAuth,
            groupSource: Autheris.Domain.Identity.RealmGroupSource.Resolver,
            allowedGatewayRoles: new HashSet<Autheris.Domain.Security.GatewayRole>
            {
                Autheris.Domain.Security.GatewayRole.GatewayAdmin,
                Autheris.Domain.Security.GatewayRole.GovernanceAdmin
            });
        var resolver = Substitute.For<Autheris.Application.Identity.IRoleResolver>();
        TestIdentityPipeline.StubResolution(
            resolver,
            new Autheris.Domain.Identity.RoleResolution(
                new HashSet<string>(),
                new HashSet<string>(["ClusterAdmin", "GovernanceAdmin"], StringComparer.OrdinalIgnoreCase),
                new Dictionary<string, string>(),
                DateTimeOffset.UtcNow,
                DateTimeOffset.UtcNow.AddMinutes(5),
                "test"));
        var pipeline = TestIdentityPipeline.Create(new FakeIdentityRealmRegistry(realm), resolver);

        var rawFwd = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "alice"), new Claim("oid", "alice-oid")], "ForwardAuth"));
        var processed = await pipeline.ProcessAsync(rawFwd, "ForwardAuth", null, CancellationToken.None);
        processed.FindAll(ClaimTypes.Role).Select(c => c.Value).ShouldNotContain("ClusterAdmin");
        processed.FindAll(ClaimTypes.Role).Select(c => c.Value).ShouldContain("GovernanceAdmin");
        Autheris.Domain.Security.GatewayAdminPolicy.IsGatewayAdmin(processed).ShouldBeFalse();

        // 2. EndpointSecurity.IsGatewayAdmin, GatewayPolicies.HasRole(GatewayAdmin), and the grant record export reject a ForwardAuth ClusterAdmin claim.
        var forgedFwd = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-FWD"),
            new Claim(ClaimTypes.Role, "ClusterAdmin")
        ], "ForwardAuth"));
        Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(forgedFwd).ShouldBeFalse();
        Autheris.Api.Security.GatewayPolicies.HasRole(forgedFwd, Autheris.Domain.Security.GatewayRole.GatewayAdmin).ShouldBeFalse();

        var ctx = new DefaultHttpContext { User = forgedFwd };
        var result = await ConsentWorkflowAdminEndpoints.ExportGrantRecordAsync(
            Guid.NewGuid(),
            ctx,
            Substitute.For<Autheris.Application.Governance.Grants.Records.IGrantRecordExportService>());
        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
    }

    private sealed class MutableTableRepo : ITableMetadataRepository
    {
        public IReadOnlyList<TableMetadata> Tables { get; set; } = [];
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
            => Task.FromResult(Tables.FirstOrDefault(t => t.Identifier == table));
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default)
            => Task.FromResult(Tables);
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
            => throw new NotSupportedException();
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default)
            => throw new NotSupportedException();
    }
}
