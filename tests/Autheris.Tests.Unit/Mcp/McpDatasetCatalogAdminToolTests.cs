namespace Autheris.Tests.Unit.Mcp;

using Autheris.Tests.Common;
using System.Security.Claims;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Mcp.Tools;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

using Autheris.Domain.Options;
using Autheris.Domain.Security;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Issue #111 WP-4 (A-8): the MCP tool <c>admin_set_dataset_catalog</c> calls the same service with the principal rebuilt from the session.</summary>
[Trait("Category", "Security")]
public sealed class McpDatasetCatalogAdminToolTests
{
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private static readonly McpSessionContext Session = new(
        "s1", "sp1", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "S-1-5-21-99999999-500", Roles: ["ClusterAdmin"]);

    private readonly IAccessPlanningService _planning = Substitute.For<IAccessPlanningService>();
    private readonly IDatasetCatalogAdminService _datasets = Substitute.For<IDatasetCatalogAdminService>();

    private Task<McpToolCallResult> Run(string json, IDatasetCatalogAdminService? service = null, McpSessionContext? session = null) =>
        McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog, json, session ?? Session, _planning, service ?? _datasets).AsTask();

    [Fact]
    public void Tool_IsRegistered_AsAdminTool_Ungrouped_WithClosedSchema()
    {
        var def = McpAdminTools.Definitions().Single(d => d.Name == "admin_set_dataset_catalog");

        McpAdminTools.IsAdminTool("admin_set_dataset_catalog").ShouldBeTrue();
        McpToolGroups.IsKnownBuiltIn("admin_set_dataset_catalog").ShouldBeTrue();
        McpToolGroups.Of("admin_set_dataset_catalog").ShouldBe(McpToolGroup.None);
        def.InputJsonSchema.ShouldContain("\"additionalProperties\": false");
        def.InputJsonSchema.ShouldContain("\"dataset\"");
    }

    [Fact]
    public void SessionOfAClusterAdmin_ResolvesToGlobal_OtherRolesAndReadOnlyAreNoAdminToolUsers()
    {
        CallerScopeResolver.Resolve(McpProtocolHandler.BuildPrincipalFromSession(Session)).ShouldBe(CallerScope.Global);
        McpAdminTools.CanUseAdminTools(Session with { Roles = ["GovernanceAdmin"] }, authBypassed: false).ShouldBeFalse();
        McpAdminTools.CanUseAdminTools(Session with { IsReadOnly = true }, authBypassed: false).ShouldBeFalse();
    }

    [Fact]
    public async Task ForwardsDatasetTagsAndVisibility_WithTheSessionPrincipal_AndSourceMcp()
    {
        _datasets.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(
            DatasetCatalogOutcome.Applied, Orders, new DatasetCatalogSettings([new DatasetTag("pii", DatasetTagSource.Admin)])));

        var result = await Run("""{"dataset":"sales.dbo.orders","tags":["pii"],"planId":"plan_1","confirmationToken":"tok"}""");

        result.IsSuccess.ShouldBeTrue();
        await _datasets.Received(1).ApplyAsync(
            Arg.Is<ClaimsPrincipal?>(p => p != null && p.FindFirst(ClaimTypes.PrimarySid)!.Value == "S-1-5-21-99999999-500" && p.IsInRole("ClusterAdmin")),
            "sales.dbo.orders",
            Arg.Is<DatasetCatalogEdit>(e => e.ReplaceTags!.Single() == "pii" && !e.Malformed),
            "mcp", Arg.Any<CancellationToken>(), false);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Answer_NamesAHoldOfTheImport_ThatTheSettingDoesNotLift(bool held)
    {
        var meta = Autheris.Application.Catalog.Services.CatalogImportHold.Apply(null, "semantic_import", held);
        var snapshot = new DatasetSettingsSnapshot("active", new TableKeyDefinition([], []), DatasetRequiredFilters.None, new DatasetCatalogSettings([]))
        {
            Target = new TableMetadata { Identifier = Orders, Table = new Table { SourceMeta = meta } }
        };
        _datasets.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(
            new DatasetCatalogResult(DatasetCatalogOutcome.Unchanged, Orders, snapshot.Catalog) { Snapshot = snapshot, StructuralVisible = true });

        var result = await Run("""{"dataset":"sales.dbo.orders","tags":["pii"],"planId":"plan_1","confirmationToken":"tok"}""");

        result.ContentJson.Contains("\"hiddenByImport\":true", StringComparison.Ordinal).ShouldBe(held);
    }

    [Theory]
    [InlineData("""{"dataset":"a.b.c","extra":1}""")]
    [InlineData("""{"dataset":"a.b.c","tags":"pii"}""")]
    [InlineData("""{"tags":["x"]}""")]
    [InlineData("""{"dataset":"a.b.c","tags":["x"]}""")]
    [InlineData("""not json""")]
    public async Task MalformedOrIncompleteArguments_AreRejected_BeforeTheService(string json)
    {
        var result = await Run(json);

        result.IsSuccess.ShouldBeFalse();
        _datasets.ReceivedCalls().ShouldBeEmpty();
    }

    [Theory]
    [InlineData(DatasetCatalogOutcome.NotFound, "NOT_FOUND")]
    [InlineData(DatasetCatalogOutcome.Forbidden, "FORBIDDEN")]
    [InlineData(DatasetCatalogOutcome.InvalidTag, "INVALID_TAG")]
    [InlineData(DatasetCatalogOutcome.TagLimitExceeded, "TAG_LIMIT_EXCEEDED")]
    [InlineData(DatasetCatalogOutcome.Unavailable, "UNAVAILABLE")]
    public async Task ServiceRefusal_IsAToolError_WithTheStableCode(DatasetCatalogOutcome outcome, string code)
    {
        _datasets.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(outcome));

        var result = await Run("""{"dataset":"a.b.c","tags":["x"],"planId":"plan_1","confirmationToken":"tok"}""");

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage.ShouldBe(code);
    }

    [Fact]
    public async Task WithoutConfirmation_TheEditIsOnlyPlanned_AndTheServiceIsNotCalled()
    {
        _planning.PlanAdminOperationAsync(default!, default!, default!, default!, default)
            .ReturnsForAnyArgs(new AdminPlanAccessResult("plan_9", "a.b.c", [], [], DateTimeOffset.UtcNow.AddMinutes(10)));

        var result = await Run("""{"dataset":"a.b.c","tags":["x"]}""");

        result.IsSuccess.ShouldBeTrue();
        result.ContentJson.ShouldContain("CONFIRMATION_REQUIRED");
        result.ContentJson.ShouldContain("plan_9");
        _datasets.ReceivedCalls().ShouldBeEmpty();
        await _planning.Received(1).PlanAdminOperationAsync(
            McpAdminTools.SetDatasetCatalog, "a.b.c", Arg.Is<string>(d => d.Length == 64), "S-1-5-21-99999999-500", Arg.Any<CancellationToken>());
        await _planning.DidNotReceiveWithAnyArgs().ConsumeAdminOperationAsync(default!, default!, default!, default!, default);
    }

    [Fact]
    public async Task ARejectedConfirmation_RunsNothing()
    {
        _planning.ConsumeAdminOperationAsync(default!, default!, default!, default!, default)
            .ReturnsForAnyArgs<Task>(_ => throw new System.Security.SecurityException("The confirmed plan does not match this operation and its arguments."));

        var result = await Run("""{"dataset":"a.b.c","tags":["x"],"planId":"plan_1","confirmationToken":"tok"}""");

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage!.ShouldContain("does not match");
        _datasets.ReceivedCalls().ShouldBeEmpty();
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("3f2504e0-4f89-11d3-9a0c-0305e82c3301")]
    [InlineData("a.b.c.d")]
    [InlineData("sales.dbo.orders%2F")]
    public async Task SetDatasetCatalog_GuidDataset_IsRejectedBeforeService(string dataset)
    {
        var result = await Run($$"""{"dataset":"{{dataset}}","tags":["x"],"planId":"plan_1","confirmationToken":"tok"}""");

        result.IsSuccess.ShouldBeFalse();
        _datasets.ReceivedCalls().ShouldBeEmpty();
        _planning.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    public async Task NoServiceConfigured_IsAToolError_NothingIsAttempted()
    {
        var result = await McpAdminTools.ExecuteAdminToolAsync(McpAdminTools.SetDatasetCatalog,
            """{"dataset":"a.b.c","tags":["x"]}""", Session, _planning);

        result.IsSuccess.ShouldBeFalse();
    }

    [Fact]
    public async Task SetCatalog_WithState_AppliesViaService()
    {
        var snapshot = new DatasetSettingsSnapshot("quarantined", new TableKeyDefinition(["id"], []), new DatasetRequiredFilters(["region"], []), new DatasetCatalogSettings([]));
        _datasets.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(
            DatasetCatalogOutcome.Applied, Orders, snapshot.Catalog, Snapshot: snapshot, ETag: "abc123") { StructuralVisible = true });

        var result = await Run("""
            {"dataset":"sales.dbo.orders","state":"quarantined","stateReason":"drift","keys":{"primaryKey":["id"]},
             "requiredFilters":{"requiredFilterColumns":["region"]},"ifMatch":"\"abc-1\"","planId":"plan_1","confirmationToken":"tok"}
            """);

        result.IsSuccess.ShouldBeTrue();
        await _datasets.Received(1).ApplyAsync(
            Arg.Any<ClaimsPrincipal?>(),
            "sales.dbo.orders",
            Arg.Is<DatasetCatalogEdit>(e => e.State == "quarantined" && e.StateReason == "drift" && e.Keys!.PrimaryKey.Single() == "id" &&
                e.RequiredFilters!.Columns.Single() == "region" && e.IfMatch!.Single() == "abc-1" && !e.Malformed && !e.IfMatchMalformed),
            "mcp", Arg.Any<CancellationToken>(), false);
        using var doc = System.Text.Json.JsonDocument.Parse(result.ContentJson);
        doc.RootElement.GetProperty("etag").GetString().ShouldBe("\"abc123\"");
        doc.RootElement.GetProperty("state").GetString().ShouldBe("quarantined");
        doc.RootElement.GetProperty("keys").GetProperty("primaryKey")[0].GetString().ShouldBe("id");
        doc.RootElement.GetProperty("requiredFilters").GetProperty("requiredFilterColumns")[0].GetString().ShouldBe("region");
    }

    [Fact]
    public async Task SetCatalog_WithProtection_MapsTheMemberAndReportsTheOutcome()
    {
        var snapshot = new DatasetSettingsSnapshot("active", new TableKeyDefinition([], []), DatasetRequiredFilters.None, new DatasetCatalogSettings([]));
        var effective = new EffectiveProtection(
            new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), null, ProtectionClass.Internal, ProtectionClass.Internal, null,
            new Dictionary<string, ColumnProtection>(), CatalogVisibilityMode.OnRequest);
        var outcome = new Autheris.Application.Governance.Domains.ProtectionWriteOutcome("a.b.c", Guid.NewGuid(), null, effective, Outcome: Autheris.Application.Governance.Classification.ColumnWriteOutcome.Applied, KeptColumns: ["email"]);
        _datasets.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(
            DatasetCatalogOutcome.Applied, Orders, snapshot.Catalog, Snapshot: snapshot, ETag: "abc") { Protection = outcome });

        var result = await Run("""{"dataset":"a.b.c","protection":{"protectionClass":"INTERNAL","maskCategory":"PII_EMAIL"},"planId":"plan_1","confirmationToken":"tok"}""");

        result.IsSuccess.ShouldBeTrue();
        await _datasets.Received(1).ApplyAsync(
            Arg.Any<ClaimsPrincipal?>(), "a.b.c",
            Arg.Is<DatasetCatalogEdit>(e => e.Protection == new DatasetProtectionEdit(ProtectionClass.Internal, "PII_EMAIL") && !e.Malformed),
            "mcp", Arg.Any<CancellationToken>(), false);
        using var doc = System.Text.Json.JsonDocument.Parse(result.ContentJson);
        var protection = doc.RootElement.GetProperty("protection");
        protection.GetProperty("tableClass").GetString().ShouldBe("INTERNAL");
        protection.GetProperty("outcome").GetString().ShouldBe("APPLIED");
        protection.GetProperty("keptColumns")[0].GetString().ShouldBe("email");
    }

    [Fact]
    public async Task SetCatalog_WithUnknownProtectionClass_IsMalformed()
    {
        _datasets.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(DatasetCatalogOutcome.InvalidRequest));

        await Run("""{"dataset":"a.b.c","protection":{"protectionClass":"NOPE"},"planId":"plan_1","confirmationToken":"tok"}""");

        await _datasets.Received(1).ApplyAsync(Arg.Any<ClaimsPrincipal?>(), "a.b.c", Arg.Is<DatasetCatalogEdit>(e => e.Malformed), "mcp", Arg.Any<CancellationToken>(), false);
    }

    [Fact]
    public async Task SetCatalog_StaleIfMatch_PreconditionFailed()
    {
        _datasets.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(DatasetCatalogOutcome.PreconditionFailed));

        var result = await Run("""{"dataset":"a.b.c","state":"active","ifMatch":"\"stale\"","planId":"plan_1","confirmationToken":"tok"}""");

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage.ShouldBe("PRECONDITION_FAILED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Missing_ifMatch_is_precondition_required_after_authorization()
    {
        // The service authorizes first; a missing ifMatch reaches it as a list that never matches, so an unauthorized session still gets FORBIDDEN.
        _datasets.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(DatasetCatalogOutcome.PreconditionFailed));

        var result = await Run("""{"dataset":"a.b.c","state":"active","planId":"plan_1","confirmationToken":"tok"}""");

        result.IsSuccess.ShouldBeFalse();
        result.ErrorMessage.ShouldBe("PRECONDITION_REQUIRED");
        await _datasets.Received(1).ApplyAsync(
            Arg.Any<ClaimsPrincipal?>(), "a.b.c",
            Arg.Is<DatasetCatalogEdit>(e => e.IfMatch != null && !Autheris.Application.Common.EntityTagMatch.Matches(e.IfMatch, "any")),
            "mcp", Arg.Any<CancellationToken>(), false);

        _datasets.ApplyAsync(default, default!, default!, default!, default, default).ReturnsForAnyArgs(new DatasetCatalogResult(DatasetCatalogOutcome.Forbidden));
        (await Run("""{"dataset":"a.b.c","state":"active","planId":"plan_1","confirmationToken":"tok"}""")).ErrorMessage.ShouldBe("FORBIDDEN");
    }

    [Fact]
    public void StateTool_IsNotRegistered()
    {
        McpAdminTools.Definitions().ShouldNotContain(d => d.Name == "admin_set_dataset_state");
        McpAdminTools.IsAdminTool("admin_set_dataset_state").ShouldBeFalse();
        McpToolGroups.IsKnownBuiltIn("admin_set_dataset_state").ShouldBeFalse();
    }
}

