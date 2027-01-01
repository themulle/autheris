namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// The MCP semantic resources (glossary, column docs) follow the catalog text rule of the discovery path: the description, long
/// description and meta text of a column that is masked for the caller never reach the client, and an undecidable case withholds all text.
/// </summary>
[Trait("Category", "Security")]
public sealed class McpSemanticResourceMaskedTextTests
{
    private const string Canary = "CANARY-NOT-FOR-AGENTS";
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");
    private static readonly TableIdentifier OrdersArchive = new("sales", "archive", "orders");

    private static TableMetadata Table(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { TableName = id.TableName, SchemaName = id.Schema, SourceName = id.Domain, SourceType = "PostgreSQL" },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int", Description = "Order key" },
            new TableColumn
            {
                ColumnName = "secret",
                DataType = "varchar",
                Description = Canary + " description",
                LongDescription = Canary + " long text",
                Meta = new Dictionary<string, string> { ["description"] = Canary + " meta" }
            }
        ]
    };

    private static ClaimsPrincipal User() =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-MCP-USER")], "MCP"));

    private static TableAccessDecision Decision(TableIdentifier id, bool hideText, RestrictedScopeClearance? clearance = null) =>
        new(id, true, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["secret"] = ColumnAccessLevel.Mask
        }, null, [], false)
        {
            HiddenCatalogTextColumns = hideText ? new HashSet<string>(["secret"], StringComparer.OrdinalIgnoreCase) : null,
            ScopeClearance = clearance
        };

    /// <summary>A decision point answering <see cref="AccessOperation.Discover"/> batches from a function (no mocking framework).</summary>
    private sealed class FakeDecisionPoint(Func<IReadOnlyList<TableMetadata>, IReadOnlyList<TableAccessDecision>> decide) : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            ValueTask.FromResult(decide(objects));

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private static SemanticMcpCompiler Compiler(
        Func<IReadOnlyList<TableMetadata>, IReadOnlyList<TableAccessDecision>> decide,
        bool hideForRestrictedScopes = false,
        params TableMetadata[] tables) =>
        McpSemanticResourceSecurityTests.Compiler(
            tables,
            visibility: null,
            decisionPoint: new FakeDecisionPoint(decide),
            discoveryOptions: Options.Create(new CatalogDiscoveryOptions
            {
                Discovery = new CatalogDiscoverySettings { HideMaskedColumnCatalogTextForRestrictedScopes = hideForRestrictedScopes }
            }));

    private static IReadOnlyList<TableAccessDecision> HideSecret(IReadOnlyList<TableMetadata> t) => t.Select(x => Decision(x.Identifier, hideText: true)).ToList();

    [Fact]
    public async Task Glossary_MaskedColumnWithHiddenText_OmitsTheDescription()
    {
        var compiler = Compiler(HideSecret, tables: Table(Orders));

        var glossary = await compiler.ReadSemanticResourceAsync(User(), "glossary://sales/public/orders");

        glossary.ShouldNotBeNull();
        glossary.Text.ShouldNotContain(Canary);
        glossary.Text.ShouldContain("Order key");
        glossary.Text.ShouldContain("`secret`");
    }

    [Fact]
    public async Task ColumnDocs_MaskedColumnWithHiddenText_AnswersNotFoundAndIsNotListed()
    {
        var compiler = Compiler(HideSecret, tables: Table(Orders));

        (await compiler.ReadSemanticResourceAsync(User(), "dbt://models/sales/public/orders/columns/secret/docs")).ShouldBeNull();
        (await compiler.ReadSemanticResourceAsync(User(), "dbt://models/orders/columns/secret/docs")).ShouldBeNull();
        (await compiler.ReadSemanticResourceAsync(User(), "dbt://models/sales/public/orders/columns/id/docs")).ShouldNotBeNull();

        var page = await compiler.ListSemanticResourceUrisAsync(User());
        page.Items.ShouldNotContain(r => r.Uri.Contains("secret"));
        page.Items.ShouldContain(r => r.Uri == "dbt://models/sales/public/orders/columns/id/docs");
    }

    [Fact]
    public async Task GetSemanticResources_MaskedColumnWithHiddenText_AppearsInNoResourceText()
    {
        var compiler = Compiler(HideSecret, tables: Table(Orders));

        var resources = await compiler.GetSemanticResourcesAsync(principal: User());

        resources.ShouldNotBeEmpty();
        resources.ShouldAllBe(r => !r.Text.Contains(Canary) && !r.Uri.Contains("secret"));
    }

    [Fact]
    public async Task RestrictedScope_MaskedColumn_HidesTextWhenTheTenantOptionIsOn()
    {
        var clearance = new RestrictedScopeClearance(
            new HashSet<string>(["Agent.Read"], StringComparer.OrdinalIgnoreCase),
            new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        var compiler = Compiler(t => t.Select(x => Decision(x.Identifier, hideText: false, clearance)).ToList(), hideForRestrictedScopes: true, Table(Orders));

        var glossary = await compiler.ReadSemanticResourceAsync(User(), "glossary://sales/public/orders");

        glossary.ShouldNotBeNull();
        glossary.Text.ShouldNotContain(Canary);
        (await compiler.ReadSemanticResourceAsync(User(), "dbt://models/sales/public/orders/columns/secret/docs")).ShouldBeNull();
    }

    /// <summary>The examples follow the rule of describe_dataset and get_golden_queries: an entry that names a column whose text is withheld is left out, and a table without a decision has none.</summary>
    [Theory]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    [InlineData(false, true, false)]
    public async Task Examples_LeaveOutAColumnWhoseTextIsWithheld(bool decided, bool hideForRestrictedScopes, bool named)
    {
        var clearance = new RestrictedScopeClearance(
            new HashSet<string>(["Agent.Read"], StringComparer.OrdinalIgnoreCase),
            new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        var golden = new GoldenQueryService(Options.Create(new GatewayOptions()), NullLogger<GoldenQueryService>.Instance);
        golden.RegisterGoldenQuery(new GoldenQuery("q-secret", "sales", "orders", "Lookup by secret", "d", "SELECT id, secret FROM sales.public.orders", null, [], DateTimeOffset.UnixEpoch));
        golden.RegisterGoldenQuery(new GoldenQuery("q-id", "sales", "orders", "List ids", "d", "SELECT id FROM sales.public.orders", null, [], DateTimeOffset.UnixEpoch));
        var compiler = McpSemanticResourceSecurityTests.Compiler(
            [Table(Orders)], visibility: null, golden,
            new FakeDecisionPoint(t => decided ? t.Select(x => Decision(x.Identifier, hideText: false, clearance)).ToList() : []),
            Options.Create(new CatalogDiscoveryOptions { Discovery = new CatalogDiscoverySettings { HideMaskedColumnCatalogTextForRestrictedScopes = hideForRestrictedScopes } }));

        var text = (await compiler.ReadSemanticResourceAsync(User(), "examples://sales/public/orders"))?.Text ?? string.Empty;

        text.Contains("List ids", StringComparison.Ordinal).ShouldBe(decided);
        text.Contains("Lookup by secret", StringComparison.Ordinal).ShouldBe(named);
    }

    [Fact]
    public async Task ClearColumn_KeepsItsDescription()
    {
        var compiler = Compiler(t => t.Select(x => Decision(x.Identifier, hideText: false)).ToList(), tables: Table(Orders));

        var glossary = await compiler.ReadSemanticResourceAsync(User(), "glossary://sales/public/orders");

        glossary.ShouldNotBeNull();
        glossary.Text.ShouldContain("Order key");
        glossary.Text.ShouldContain(Canary + " description");
    }

    [Fact]
    public async Task UndecidableAccess_WithholdsAllColumnText()
    {
        var compiler = Compiler(_ => throw new InvalidOperationException("pdp down"), tables: Table(Orders));

        var glossary = await compiler.ReadSemanticResourceAsync(User(), "glossary://sales/public/orders");
        var resources = await compiler.GetSemanticResourcesAsync(principal: User());

        glossary.ShouldNotBeNull();
        glossary.Text.ShouldNotContain(Canary);
        glossary.Text.ShouldNotContain("Order key");
        resources.ShouldAllBe(r => !r.Text.Contains(Canary) && !r.Text.Contains("Order key"));
        (await compiler.ReadSemanticResourceAsync(User(), "dbt://models/sales/public/orders/columns/id/docs")).ShouldBeNull();
    }

    [Fact]
    public async Task Uris_CarryTheSchema_AndSameNamedTablesStayApart()
    {
        var compiler = Compiler(t => t.Select(x => Decision(x.Identifier, hideText: false)).ToList(), tables: [Table(Orders), Table(OrdersArchive)]);

        var page = await compiler.ListSemanticResourceUrisAsync(User());
        page.Items.ShouldContain(r => r.Uri == "glossary://sales/public/orders");
        page.Items.ShouldContain(r => r.Uri == "glossary://sales/archive/orders");

        var archive = await compiler.ReadSemanticResourceAsync(User(), "glossary://sales/archive/orders");
        archive.ShouldNotBeNull();
        archive.Text.ShouldContain("sales.orders");
        archive.Uri.ShouldBe("glossary://sales/archive/orders");

        // The form without the schema is ambiguous for these two tables and answers like an unknown one.
        (await compiler.ReadSemanticResourceAsync(User(), "glossary://sales/orders")).ShouldBeNull();
    }

    [Fact]
    public async Task SemanticResources_ControlBidiAndOverCapText_AreSanitizedCappedAndNoticeEmitted_MatchingDescribeDataset()
    {
        var long2500 = new string('t', 2500);
        var longCol2500 = new string('c', 2500);
        var longSpec8500 = new string('l', 8500);
        var longMeta700 = new string('m', 700);
        var tableId = new TableIdentifier("sales", "public", "sanitized_orders");

        var table = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "sales",
                SchemaName = "public",
                TableName = "sanitized_orders",
                DisplayName = "Sanitized Orders",
                Description = "Table\u0007\u202E\u200B desc " + long2500,
                SourceType = "PostgreSQL",
                DataSourceType = DataSourceType.Sql,
                IsActive = true
            },
            Columns =
            [
                new TableColumn
                {
                    ColumnName = "id",
                    DataType = "int",
                    Description = "Col\u0007\u2066\u200B desc " + longCol2500,
                    LongDescription = "Long\u0007\u202E\nline2 " + longSpec8500,
                    Meta = new Dictionary<string, string>
                    {
                        ["specification"] = "Meta\u0007\u202E spec " + longMeta700
                    }
                }
            ]
        };

        var userSid = "S-1-5-21-MCP-USER";
        var consents = new InMemoryConsentRepository(
            new Consent
            {
                Id = Guid.NewGuid(),
                TableIdentifier = tableId,
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(userSid),
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(30),
                ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
            });
        var gwOpts = Options.Create(new GatewayOptions
        {
            Mcp = new McpOptions { Enabled = true }
        });
        var repo = new InMemoryTableMetadataRepository(table);
        var visibility = CatalogVisibilityTestFactory.Create(repo, consents, gwOpts.Value);
        var pdp = new FakeDecisionPoint(list => list.Select(x => new TableAccessDecision(
            x.Identifier,
            true,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["id"] = ColumnAccessLevel.Clear },
            null,
            [],
            false)).ToList());

        var discoveryRepo = new FakeDiscoveryTableRepository();
        discoveryRepo.Tables.Add(table);
        var discovery = new DiscoveryService(
            discoveryRepo,
            new FakeAccessDecisionPoint(req => TableAccessDecision.Allowed(
                req.Object.Identifier,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["id"] = ColumnAccessLevel.Clear },
                hasUnconstrainedColumnAllow: true)),
            consents,
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            gwOpts,
            Options.Create(new CatalogDiscoveryOptions()),
            logger: NullLogger<DiscoveryService>.Instance);

        var golden = new GoldenQueryService(gwOpts, NullLogger<GoldenQueryService>.Instance);
        golden.RegisterGoldenQuery(new GoldenQuery(
            "g-sanitized",
            "sales",
            "sanitized_orders",
            "Example\u0007\u202E Title",
            "Example\u0007\u2066 desc " + long2500,
            "query\u0007\u202E { sales { sanitized_orders { id } } }",
            "{\"k\":\"v\u0007\u202E\"}"));

        var catalog = new McpDatasetCatalog(
            repo,
            consents,
            new StubGatewayExecutionService(),
            new InMemoryAuditLogRepository(),
            goldenQueryService: golden,
            options: gwOpts,
            visibilityService: visibility,
            discoveryService: discovery,
            switches: ReadPathSwitches.From(gwOpts.Value), decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll());

        var compiler = new SemanticMcpCompiler(
            repo,
            NullLogger<SemanticMcpCompiler>.Instance,
            goldenQueryService: golden,
            consentRepo: consents,
            options: gwOpts,
            catalogVisibility: visibility,
            decisionPoint: pdp);

        var principal = User();
        var described = await catalog.DescribeDatasetAsync(principal, tableId.ToString());
        var glossary = await compiler.ReadSemanticResourceAsync(principal, $"glossary://{tableId.Domain}/{tableId.Schema}/{tableId.TableName}");
        var colDocs = await compiler.ReadSemanticResourceAsync(principal, $"dbt://models/{tableId.Domain}/{tableId.Schema}/{tableId.TableName}/columns/id/docs");
        var examples = await compiler.ReadSemanticResourceAsync(principal, $"examples://{tableId.Domain}/{tableId.Schema}/{tableId.TableName}");

        glossary.ShouldNotBeNull();
        colDocs.ShouldNotBeNull();
        examples.ShouldNotBeNull();

        foreach (var text in new[] { glossary!.Text, colDocs!.Text, examples!.Text })
        {
            text.ShouldNotContain("\u0007");
            text.ShouldNotContain("\u202E");
            text.ShouldNotContain("\u2066");
            text.ShouldNotContain("\u200B");
            text.ShouldContain(McpDatasetDescription.SourceMetadataUntrustedNotice);
        }

        // Sanitized & capped values match describe_dataset output.
        described.Description.ShouldNotBeNull();
        glossary.Text.ShouldContain(described.Description!);
        glossary.Text.ShouldNotContain(long2500);

        var describedCol = described.Columns.ShouldHaveSingleItem();
        describedCol.Description.ShouldNotBeNull();
        describedCol.LongDescription.ShouldNotBeNull();
        glossary.Text.ShouldContain(describedCol.Description!);
        glossary.Text.ShouldNotContain(longCol2500);

        colDocs.Text.ShouldContain(describedCol.Description!);
        colDocs.Text.ShouldContain(describedCol.LongDescription!);
        colDocs.Text.ShouldNotContain(longCol2500);
        colDocs.Text.ShouldNotContain(longSpec8500);
        colDocs.Text.ShouldNotContain(longMeta700);

        examples.Text.ShouldNotContain(long2500);
        examples.Text.ShouldContain("Example Title");
    }
}
