#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Policy.Pdp;

using System;
using Autheris.Tests.Common.Fakes;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Application.Events;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Events;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>WP-SIMPL-46 step 5: the MCP guardrail asks the one decision point for every disclosed table (SEC-AZ-01, SEC-AZ-10).</summary>
[Trait("Category", "Security")]
public sealed class AiDataGuardrailDecisionPointTests
{
    private const string Secret = "region = 'EU-secret'";
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");
    private static readonly TableIdentifier Customers = new("crm", "dbo", "customers");

    private sealed class FixedDemoData : IDemoDataSwitch
    {
        public bool Enabled => false;
    }

    private static TableAccessDecision Denied(TableIdentifier table) =>
        TableAccessDecision.Denied(table, Secret) with
        {
            Reasons = [new DecisionReason(DecisionStep.DefaultDeny, "DEFAULT_DENY", null, null)]
        };

    private sealed record Harness(
        AiDataGuardrailService Guardrail,
        IAccessDecisionPoint Pdp,
        InMemoryAuditLogRepository Audit,
        IGatewayEventBus Bus,
        IMcpQueryExecutor Executor);

    private static Harness Create(Func<TableIdentifier, TableAccessDecision> decide, Action<AccessRequest>? capture = null, bool knownTables = true, Func<TableIdentifier, TableMetadata>? metadataOf = null, CatalogOutputShape? shape = null, CatalogView view = CatalogView.Granted, bool released = false, bool granted = false, Func<string, IReadOnlyList<TableIdentifier>?>? documentTables = null, bool bypassMcpAuth = false)
    {
        var pdp = Substitute.For<IAccessDecisionPoint>();
        pdp.DecideAsync(Arg.Any<AccessRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capture?.Invoke(ci.Arg<AccessRequest>());
                return ValueTask.FromResult(decide(ci.Arg<AccessRequest>().Object.Identifier));
            });
        var tables = Substitute.For<ITableMetadataRepository>();
        tables.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => knownTables
                ? (metadataOf?.Invoke(ci.Arg<TableIdentifier>()) ?? new TableMetadata { Identifier = ci.Arg<TableIdentifier>(), Table = new Table { IsActive = true } })
                : null);
        var map = Substitute.For<IGraphQlCatalogMap>();
        map.ResolveDocumentTablesAsync(Arg.Any<string>(), Arg.Any<TenantId>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult(documentTables is null ? [Orders] : documentTables(ci.Arg<string>())));
        var audit = new InMemoryAuditLogRepository();
        var bus = Substitute.For<IGatewayEventBus>();
        var executor = Substitute.For<IMcpQueryExecutor>();
        executor.ExecuteOperationAsync(Arg.Any<McpToolDefinition>(), Arg.Any<string>(), Arg.Any<McpSessionContext>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult("""{"data":{}}"""));

        // Casbin stays disabled (the default): the decision point check runs regardless.
        var guardrail = new AiDataGuardrailService(
            new McpToolRegistry(Options.Create(new GatewayOptions()), new FixedDemoData()),
            Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true }, Insecure = new InsecureGettingStartedOptions { danger_bypass_mcp_auth = bypassMcpAuth } }),
            NullLogger<AiDataGuardrailService>.Instance,
            audit,
            queryExecutor: executor,
            decisionPoint: pdp,
            tableMetadataRepository: tables,
            graphQlCatalogMap: map,
            sqlEngine: new TrinoSqlEngine.FastSqlEngine(),
            catalogVisibility: Visibility(shape, view),
            consentRepository: ConsentsFor(granted),
            eventBus: bus);
        return new Harness(guardrail, pdp, audit, bus, executor);
    }

    private static IConsentRepository ConsentsFor(bool granted)
    {
        var repo = Substitute.For<IConsentRepository>();
        IReadOnlyList<Consent> consents = granted
            ? [new Consent { TableIdentifier = Orders, TenantId = new TenantId("tenant-a"), Effect = ConsentEffect.Allow, GranteeType = GranteeType.User, GranteeSid = new Sid("S-1-USER") }]
            : [];
        repo.GetAllActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<TenantId>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(consents));
        return repo;
    }

    private static ICatalogVisibilityService Visibility(CatalogOutputShape? shape, CatalogView view)
    {
        var visibility = Substitute.For<ICatalogVisibilityService>();
        visibility.FindVisibleAsync(Arg.Any<CatalogCaller>(), Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => shape is { } s
                ? new CatalogVisibleRow(new TableMetadata { Identifier = ci.Arg<TableIdentifier>(), Table = new Table { IsActive = true }, CatalogView = view }, s)
                : (CatalogVisibleRow?)null);
        return visibility;
    }

    private static McpSessionContext Session() =>
        new("s1", "agent", "tenant-a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "S-1-USER");

    [Fact]
    public async Task Tool_call_denied_when_decision_point_denies()
    {
        var h = Create(Denied);

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_graphql", """{"query":"{ sales_public_orders { id } }"}"""), Session());

        result.IsSuccess.ShouldBeFalse();
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
        await h.Pdp.Received(1).DecideAsync(
            Arg.Is<AccessRequest>(r => r.Transport == AccessTransport.Mcp && r.Operation == AccessOperation.Read && r.Object.Identifier == Orders),
            Arg.Any<CancellationToken>());
        // Audited with reason codes only: neither the policy text nor a predicate value reaches the audit trail.
        h.Audit.Entries.ShouldContain(e => e.Decision == "DENY" && e.DetailsJson!.Contains("DEFAULT_DENY") && !e.DetailsJson.Contains("EU-secret"));
        h.Audit.Entries.ShouldAllBe(e => !e.DetailsJson!.Contains("EU-secret"));
        await h.Bus.Received(1).PublishAsync(Arg.Any<PolicyDeniedEvent>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Tool_call_allowed_when_decision_point_allows()
    {
        var h = Create(t => TableAccessDecision.Allowed(t, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true));

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_graphql", """{"query":"{ sales_public_orders { id } }"}"""), Session());

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
    }

    [Fact]
    public async Task Tool_call_denied_when_decision_point_throws()
    {
        var h = Create(_ => throw new InvalidOperationException("boom"));

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_graphql", """{"query":"{ sales_public_orders { id } }"}"""), Session());

        result.IsSuccess.ShouldBeFalse();
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Resource_read_denied_when_decision_point_denies_any_disclosed_table()
    {
        var h = Create(t => t == Customers
            ? Denied(t)
            : TableAccessDecision.Allowed(t, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true));
        var read = false;

        var result = await h.Guardrail.ReadResourceWithGuardrailAsync(
            "autheris://semantic/sales",
            [Orders, Customers],
            _ =>
            {
                read = true;
                return Task.FromResult("{}");
            },
            Session());

        result.IsSuccess.ShouldBeFalse();
        read.ShouldBeFalse();
        h.Audit.Entries.ShouldContain(e => e.Decision == "DENY" && e.DetailsJson!.Contains("DEFAULT_DENY") && !e.DetailsJson.Contains("EU-secret"));
        h.Audit.Entries.ShouldAllBe(e => !e.DetailsJson!.Contains("EU-secret"));
    }

    [Fact]
    public void Constructor_requires_a_decision_point()
    {
        var ex = Should.Throw<ArgumentNullException>(() => new AiDataGuardrailService(
            new McpToolRegistry(Options.Create(new GatewayOptions()), new FixedDemoData()),
            Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true } }),
            NullLogger<AiDataGuardrailService>.Instance,
            new InMemoryAuditLogRepository(),
            decisionPoint: null));

        ex.ParamName.ShouldBe("decisionPoint");
    }

    [Fact]
    public async Task Sql_tool_naming_a_catalog_pseudo_table_still_reaches_the_decision_point()
    {
        // A user-named governance.catalog.t is a data target like any other; only the catalog tools skip the decision.
        var h = Create(Denied);

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_sql", """{"sql":"SELECT * FROM governance.catalog.t"}"""), Session());

        result.IsSuccess.ShouldBeFalse();
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
        await h.Pdp.Received(1).DecideAsync(
            Arg.Is<AccessRequest>(r => r.Object.Identifier.TableName == "t" && r.Transport == AccessTransport.Mcp),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Tool_call_denied_when_catalog_has_no_metadata_for_the_table()
    {
        var h = Create(t => TableAccessDecision.Allowed(t, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true), knownTables: false);

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_graphql", """{"query":"{ sales_public_orders { id } }"}"""), Session());

        result.IsSuccess.ShouldBeFalse();
        await h.Pdp.DidNotReceiveWithAnyArgs().DecideAsync(default!, default);
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Degraded_group_snapshot_reaches_the_decision_point_as_degraded_without_groups()
    {
        AccessRequest? captured = null;
        var h = Create(t => TableAccessDecision.Denied(t, "degraded"), r => captured = r);
        var session = new McpSessionContext(
            "s1", "agent", "tenant-a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
            UserSid: "S-1-USER", GroupSids: ["S-1-GROUP"], GroupsDegraded: true);

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_graphql", """{"query":"{ sales_public_orders { id } }"}"""), session);

        result.IsSuccess.ShouldBeFalse();
        captured.ShouldNotBeNull();
        captured.Subject.GroupResolutionStatus.ShouldBe(Autheris.Domain.Identity.GroupResolutionStatus.Degraded);
        captured.Subject.GroupSids.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decision_point_timeout_with_a_live_token_denies()
    {
        var h = Create(_ => throw new OperationCanceledException("pdp timeout"));

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest("query_graphql", """{"query":"{ sales_public_orders { id } }"}"""), Session());

        result.IsSuccess.ShouldBeFalse();
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    private static ValueTask<McpToolCallResult> Describe(Harness h, string args) =>
        h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.DescribeDataset, args), Session());

    private const string OrdersArgs = """{"dataset":"sales.public.orders"}""";

    [Fact]
    public async Task Describe_full_view_with_consent_grant_on_an_unreleased_row_is_decided_and_a_deny_blocks_the_profiles()
    {
        var h = Create(Denied, shape: CatalogOutputShape.Full, view: CatalogView.Granted, released: false, granted: true);

        var result = await Describe(h, OrdersArgs);

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("DATASET_NOT_FOUND");
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
        await h.Pdp.Received(1).DecideAsync(
            Arg.Is<AccessRequest>(r => r.Object.Identifier == Orders && r.Transport == AccessTransport.Mcp && r.Operation == AccessOperation.Read),
            Arg.Any<CancellationToken>());
    }

    [Theory]
    // Non-brief describe_dataset checks PDP when granted (value profiles possible) and allows visible ungranted metadata (#1150).
    [InlineData(CatalogOutputShape.Full, CatalogView.Granted, false, false, false)]
    [InlineData(CatalogOutputShape.Full, CatalogView.Granted, false, true, true)]
    [InlineData(CatalogOutputShape.Full, CatalogView.Granted, true, false, false)]
    public async Task Describe_non_brief_is_always_decided(
        CatalogOutputShape shape, CatalogView view, bool released, bool granted, bool decided)
    {
        var h = Create(Denied, shape: shape, view: view, released: released, granted: granted);

        var result = await Describe(h, OrdersArgs);

        result.IsSuccess.ShouldBe(!decided);
        if (decided)
        {
            await h.Pdp.Received(1).DecideAsync(Arg.Any<AccessRequest>(), Arg.Any<CancellationToken>());
        }
        else
        {
            await h.Pdp.DidNotReceiveWithAnyArgs().DecideAsync(default!, default);
        }
    }

    [Theory]
    [InlineData("""{"dataset":"sales.public.orders","brief":true}""", false)]
    [InlineData("""{"dataset":"sales.public.orders","brief":"true"}""", false)]
    [InlineData("""{"dataset":"sales.public.orders","BRIEF":"True"}""", false)]
    [InlineData("""{"dataset":"sales.public.orders","brief":1}""", true)]
    [InlineData("""{"dataset":"sales.public.orders","brief":"1"}""", true)]
    [InlineData("""{"dataset":"sales.public.orders","brief":"yes"}""", true)]
    [InlineData("""{"dataset":"sales.public.orders","brief":null}""", true)]
    [InlineData("""{"dataset":"sales.public.orders","brief":false}""", true)]
    [InlineData("""{"dataset":"sales.public.orders","brief":true,"Brief":false}""", true)]
    [InlineData("""{"dataset":"sales.public.orders","brief":false,"BRIEF":true}""", true)]
    public async Task Brief_is_parsed_exactly_as_the_handler_and_never_looser(string args, bool decided)
    {
        // A full view that would emit value profiles (granted): only an unambiguous brief request skips the decision.
        var h = Create(Denied, shape: CatalogOutputShape.Full, view: CatalogView.Granted, released: true, granted: true);

        var result = await Describe(h, args);

        result.IsSuccess.ShouldBe(!decided);
    }

    [Fact]
    public async Task Describe_without_a_visible_row_is_decided()
    {
        // No visible row (unknown, hidden or a failing lookup) is decided, never skipped.
        var unknown = Create(Denied, knownTables: false, shape: null);
        (await Describe(unknown, OrdersArgs)).IsSuccess.ShouldBeFalse();

        var noRow = Create(Denied, shape: null);
        (await Describe(noRow, OrdersArgs)).IsSuccess.ShouldBeFalse();
    }

    [Theory]
    [InlineData("autheris://api/docs/endpoints")]
    [InlineData("autheris://api/docs/mcp-tools")]
    [InlineData("autheris://api/openapi.json")]
    [InlineData("autheris://catalog/summary")]
    [InlineData("autheris://catalog/datasources")]
    [InlineData("autheris://governance/my-access")]
    public async Task Catalog_level_resources_need_no_data_grant(string uri)
    {
        var h = Create(Denied);

        var result = await h.Guardrail.ReadResourceWithGuardrailAsync(uri, McpResourceProvider.GuardTargets(uri)!, _ => Task.FromResult("{}"), Session());

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        await h.Pdp.DidNotReceiveWithAnyArgs().DecideAsync(default!, default);
    }

    [Theory]
    [InlineData("autheris://catalog/datasets/governance.catalog.datasets/schema")]
    [InlineData("autheris://catalog/datasets/sales.public.orders/schema")]
    public async Task Schema_resource_naming_a_table_is_decided_even_for_a_pseudo_table_name(string uri)
    {
        var h = Create(Denied);

        var result = await h.Guardrail.ReadResourceWithGuardrailAsync(uri, McpResourceProvider.GuardTargets(uri)!, _ => Task.FromResult("{}"), Session());

        result.IsSuccess.ShouldBeFalse();
        await h.Pdp.Received(1).DecideAsync(Arg.Any<AccessRequest>(), Arg.Any<CancellationToken>());
    }

    private static readonly Func<TableIdentifier, TableAccessDecision> AllowAll =
        t => TableAccessDecision.Allowed(t, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

    private static string Args(string query) => System.Text.Json.JsonSerializer.Serialize(new { query });

    private const string OrdersDoc = "query { sales_public_orders(first: 3) { id } }";

    [Fact]
    public async Task Simulate_query_on_an_allowed_gateway_field_reaches_the_executor()
    {
        var h = Create(AllowAll);

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("simulate_query", Args(OrdersDoc)), Session());

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        await h.Executor.ReceivedWithAnyArgs(1).ExecuteOperationAsync(default!, default!, default!, default);
        await h.Pdp.Received().DecideAsync(Arg.Is<AccessRequest>(r => r.Object.Identifier == Orders), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Simulate_query_on_a_denied_table_gets_the_same_answer_as_query_graphql()
    {
        var h = Create(Denied);

        var viaGraphQl = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("query_graphql", Args(OrdersDoc)), Session());
        var viaSimulate = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("simulate_query", Args(OrdersDoc)), Session());

        viaGraphQl.IsSuccess.ShouldBeFalse();
        viaSimulate.IsSuccess.ShouldBeFalse();
        viaSimulate.ErrorMessage.ShouldBe(viaGraphQl.ErrorMessage);
        viaSimulate.ErrorMessage!.ShouldNotContain("orders");
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Simulate_query_denies_when_any_resolved_table_is_denied()
    {
        var h = Create(t => t == Customers ? Denied(t) : AllowAll(t), documentTables: _ => [Orders, Customers]);

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("simulate_query", Args(OrdersDoc)), Session());

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage!.ShouldNotContain("customers");
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Simulate_query_with_an_unresolvable_document_fails_closed_without_the_executor()
    {
        var h = Create(AllowAll, documentTables: _ => null);

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("simulate_query", Args("query { no_such_field { x } }")), Session());

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("DATASET_NOT_FOUND");
        result.ErrorMessage!.ShouldNotContain("no_such_field");
        await h.Pdp.DidNotReceiveWithAnyArgs().DecideAsync(default!, default);
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Simulate_query_ignores_a_legacy_table_form_inside_the_document()
    {
        var h = Create(t => t == Orders ? AllowAll(t) : Denied(t), documentTables: _ => [Customers]);
        const string doc = "query { crm_dbo_customers(where: { note: { eq: \"table(domain: \\\"sales\\\", schema: \\\"public\\\", name: \\\"orders\\\")\" } }) { id } }";

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("simulate_query", Args(doc)), Session());

        result.IsSuccess.ShouldBeFalse();
        await h.Pdp.Received().DecideAsync(Arg.Is<AccessRequest>(r => r.Object.Identifier == Customers), Arg.Any<CancellationToken>());
        await h.Pdp.DidNotReceive().DecideAsync(Arg.Is<AccessRequest>(r => r.Object.Identifier == Orders || r.Object.Identifier.Domain == "governance"), Arg.Any<CancellationToken>());
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Simulate_query_introspection_only_document_needs_no_decision()
    {
        var h = Create(Denied, documentTables: _ => []);

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("simulate_query", Args("query { __typename }")), Session());

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        await h.Pdp.DidNotReceiveWithAnyArgs().DecideAsync(default!, default);
    }

    [Fact]
    public async Task Simulate_query_on_an_inactive_table_is_not_accessible()
    {
        var h = Create(AllowAll, metadataOf: t => new TableMetadata { Identifier = t, Table = new Table { IsActive = false } });

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("simulate_query", Args(OrdersDoc)), Session());

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("DATASET_NOT_FOUND");
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Simulate_query_oversized_document_fails_closed_like_query_graphql()
    {
        var h = Create(AllowAll, documentTables: doc => doc.Length > 64 * 1024 ? null : [Orders]);
        var big = "query { sales_public_orders { id } } # " + new string('x', 70_000);

        var viaGraphQl = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("query_graphql", Args(big)), Session());
        var viaSimulate = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("simulate_query", Args(big)), Session());

        viaGraphQl.IsSuccess.ShouldBeFalse();
        viaSimulate.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(viaSimulate).ShouldBe("DATASET_NOT_FOUND");
        viaSimulate.ErrorMessage.ShouldBe(viaGraphQl.ErrorMessage);
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Simulate_query_under_auth_bypass_still_fails_closed_on_an_unresolvable_document()
    {
        var h = Create(AllowAll, documentTables: _ => null, bypassMcpAuth: true);

        var result = await h.Guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("simulate_query", Args("query { no_such_field { x } }")), Session());

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("DATASET_NOT_FOUND");
        await h.Executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }
}
