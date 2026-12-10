namespace Autheris.Tests.Unit.Catalog;

using System.Security.Claims;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;
using Autheris.Domain.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>PATCH catalog-settings: one partial update for tags, privacy and discovery; every decision stays in the service.</summary>
[Trait("Category", "Security")]
public sealed class CatalogSettingsPatchEndpointTests
{
    private const string Dataset = "sales.dbo.orders";
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");

    private readonly RecordingService _service = new();
    private readonly ITableMetadataRepository _tables = Substitute.For<ITableMetadataRepository>();
    private readonly Owners _owners = new();
    private readonly InMemoryAuditWriter _audit = new();
    private readonly CountingBus _bus = new();
    private readonly Capabilities _caps = new();
    private readonly DatasetSettingsFakeStore _store = new(Orders, new DatasetCatalogSettings([new DatasetTag("sales", DatasetTagSource.Dbt), new DatasetTag("pii", DatasetTagSource.Admin)]));

    public CatalogSettingsPatchEndpointTests()
    {
        _tables.GetActiveTableIdentifierAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<TableIdentifier>().Equals(Orders) ? Orders : (TableIdentifier?)null);
        _store.Install(_tables);
        _tables.GetTableMetadataAsync(Orders, Arg.Any<CancellationToken>())
            .Returns(new TableMetadata
            {
                Identifier = Orders,
                Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "orders" },
                Columns = [new TableColumn { ColumnName = "col1" }]
            });
    }

    private DatasetCatalogAdminService RealService() => new(
        _tables, _owners, _audit,
        new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions { Catalog = new DataCatalogOptions { MaxTagsPerDataset = 32 } }),
        TimeProvider.System, _bus, _caps);

    private static ClaimsPrincipal Admin() => Wp0.User("S-1-5-21-root", null, ["ClusterAdmin"]);
    private static ClaimsPrincipal Owner() => Wp0.User("S-1-5-21-owner", "tenant-a");
    private static ClaimsPrincipal Delegate() => Wp0.User("S-1-5-21-delegate", "tenant-a");
    private static ClaimsPrincipal Stranger() => Wp0.User("S-1-5-21-stranger", "tenant-a");

    private void ManagedBy(params string[] sids) => _owners.Managers = [.. sids];

    private static DefaultHttpContext Context(ClaimsPrincipal user, string? json, string query = "")
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        ctx.User = user;
        ctx.Request.Method = "PATCH";
        ctx.Request.QueryString = new QueryString(query);
        ctx.Request.Body = new MemoryStream(json is null ? [] : Encoding.UTF8.GetBytes(json));
        ctx.Features.Set(new AuditContext());

        // The write requires a precondition; "*" matches the existing dataset (a test that needs another one overrides it).
        ctx.Request.Headers.IfMatch = "*";
        return ctx;
    }

    private static async Task<(int Status, string Body)> Execute(IResult result)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        ctx.User = Admin();
        await result.ExecuteAsync(ctx);
        return (ctx.Response.StatusCode, Encoding.UTF8.GetString(((MemoryStream)ctx.Response.Body).ToArray()));
    }

    private async Task<(int Status, string Body)> Patch(IDatasetCatalogAdminService service, ClaimsPrincipal user, string? json, string query = "", string id = Dataset)
        => await Execute(await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler(id, Context(user, json, query), service, default));

    private Task<(int Status, string Body)> PatchReal(ClaimsPrincipal user, string? json, string query = "", string id = Dataset)
        => Patch(RealService(), user, json, query, id);

    private static DatasetCatalogResult Ok() =>
        new(DatasetCatalogOutcome.Applied, Orders, new DatasetCatalogSettings([new DatasetTag("pii", DatasetTagSource.Admin)]));

    private DatasetCatalogSettings _state
    {
        get => _store.Catalog;
        set => _store.Catalog = value;
    }

    private async Task AssertNoWritesAsync()
    {
        _store.Commits.ShouldBe(0);
        await Task.CompletedTask;
    }

    [Fact]
    public async Task Patch_MapsAllMembersToOneEdit()
    {
        // SEC-1622-1
        var json = """{"tags":["PII"],"minGroupSize":"5","nonPersonal":true,"hidden":true,"hiddenColumns":["col1"],"samplesDisabled":false}""";

        var (status, _) = await Patch(_service, Admin(), json);

        status.ShouldBe(200);
        var call = _service.Calls.Single();
        call.Id.ShouldBe(Dataset);
        call.Source.ShouldBe("admin");
        call.DryRun.ShouldBeFalse();
        var e = call.Edit;
        e.ReplaceTags!.ShouldBe(["PII"]);
        e.AddTags.ShouldBeNull();
        e.RemoveTags.ShouldBeNull();
        e.MinGroupSize.ShouldBe("5");
        e.NonPersonal.ShouldBe(true);
        e.DiscoveryHidden.ShouldBe(true);
        e.HiddenColumns!.ShouldBe(["col1"]);
        e.SamplesDisabled.ShouldBe(false);
        e.Malformed.ShouldBeFalse();
    }

    [Fact]
    public async Task Patch_ProtectionMember_IsMappedToTheEdit()
    {
        var (status, _) = await Patch(_service, Admin(), """{"protection":{"protectionClass":"INTERNAL","maskCategory":"PII_EMAIL"}}""");

        status.ShouldBe(200);
        var e = _service.Calls.Single().Edit;
        e.Malformed.ShouldBeFalse();
        e.Protection.ShouldBe(new DatasetProtectionEdit(Autheris.Domain.Security.ProtectionClass.Internal, "PII_EMAIL"));
    }

    [Theory]
    [InlineData("""{"protection":{"protectionClass":"NOT_A_CLASS"}}""")]
    [InlineData("""{"protection":{"protectionClass":"INTERNAL","other":1}}""")]
    [InlineData("""{"protection":"INTERNAL"}""")]
    public async Task Patch_ProtectionMember_UnknownClassOrMember_IsRefused(string json)
    {
        var (status, _) = await Patch(_service, Admin(), json);

        status.ShouldBe(400);
        _service.Calls.Single().Edit.Malformed.ShouldBeTrue();
    }

    [Fact]
    public async Task Patch_Response_CarriesTheProtectionOutcome_OnlyWhenTheRequestHadProtection()
    {
        var snapshot = new DatasetSettingsSnapshot("active", new TableKeyDefinition([], []), DatasetRequiredFilters.None, new DatasetCatalogSettings([]));
        var effective = new EffectiveProtection(
            new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), null, Autheris.Domain.Security.ProtectionClass.Internal,
            Autheris.Domain.Security.ProtectionClass.Internal, null,
            new Dictionary<string, ColumnProtection>(), CatalogVisibilityMode.OnRequest);
        var with = new RecordingService
        {
            Fixed = new DatasetCatalogResult(DatasetCatalogOutcome.Applied, Orders, snapshot.Catalog, Snapshot: snapshot, ETag: "x")
            {
                Protection = new Autheris.Application.Governance.Domains.ProtectionWriteOutcome(Dataset, Guid.NewGuid(), null, effective, LooserThanContainer: true, KeptColumns: ["email"])
            }
        };
        var without = new RecordingService { Fixed = new DatasetCatalogResult(DatasetCatalogOutcome.Applied, Orders, snapshot.Catalog, Snapshot: snapshot, ETag: "x") };

        var (_, bodyWith) = await Patch(with, Admin(), """{"protection":{"protectionClass":"INTERNAL"}}""");
        var (_, bodyWithout) = await Patch(without, Admin(), """{"hidden":true}""");

        using var doc = System.Text.Json.JsonDocument.Parse(bodyWith);
        var protection = doc.RootElement.GetProperty("protection");
        protection.GetProperty("tableClass").GetString().ShouldBe("INTERNAL");
        protection.GetProperty("looserThanContainer").GetBoolean().ShouldBeTrue();
        protection.GetProperty("keptColumns")[0].GetString().ShouldBe("email");
        protection.GetProperty("outcome").GetString().ShouldBe("APPLIED");
        System.Text.Json.JsonDocument.Parse(bodyWithout).RootElement.TryGetProperty("protection", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Patch_AddAndRemoveTags_AreMappedWithoutReplace()
    {
        await Patch(_service, Admin(), """{"addTags":["a"],"removeTags":["b"]}""");

        var e = _service.Calls.Single().Edit;
        e.AddTags!.ShouldBe(["a"]);
        e.RemoveTags!.ShouldBe(["b"]);
        e.ReplaceTags.ShouldBeNull();
    }

    [Theory]
    [InlineData("""{"tags":["a"],"addTags":["b"]}""")]
    [InlineData("""{"tags":["a"],"removeTags":["b"]}""")]
    public async Task Patch_TagsWithAddOrRemove_IsMalformed(string json)
    {
        // SEC-1622-4
        var (status, _) = await Patch(_service, Admin(), json);

        status.ShouldBe(400);
        _service.Calls.Single().Edit.Malformed.ShouldBeTrue();
        _service.Calls.Single().DryRun.ShouldBeFalse();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("{}")]
    [InlineData("""{"hidden":null}""")]
    [InlineData("[]")]
    [InlineData("not json")]
    public async Task Patch_EmptyBody_IsMalformed_AfterAuthorization(string? json)
    {
        // SEC-1622-4
        var (status, _) = await Patch(_service, Admin(), json);

        status.ShouldBe(400);
        // The service (which authorizes first) is always consulted; the body problem is only answered through it.
        _service.Calls.Single().Edit.Malformed.ShouldBeTrue();
        _service.Calls.Single().DryRun.ShouldBeFalse();
    }

    [Fact]
    public async Task Patch_DryRun_PassesFlag_AndMarksAudit()
    {
        // SEC-1622-7
        var ctx = Context(Admin(), """{"hidden":true}""", "?dryRun=true");

        var result = await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler(Dataset, ctx, _service, default);

        (await Execute(result)).Status.ShouldBe(200);
        _service.Calls.Single().Edit.Malformed.ShouldBeFalse();
        _service.Calls.Single().DryRun.ShouldBeTrue();
        ctx.Features.Get<AuditContext>()!.EventType.ShouldBe(AuditEventTypes.CatalogRead);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("?dryRun=TRUE")]
    [InlineData("?dryRun=False")]
    [InlineData("?dryRun=yes")]
    [InlineData("?dryRun=1")]
    [InlineData("?dryRun=")]
    [InlineData("?dryRun=true&dryRun=false")]
    [InlineData("?dryRun=true,false")]
    public async Task InvalidDryRun_Returns400(string query)
    {
        // SEC-1622-7
        var (status, body) = await Patch(_service, Admin(), """{"hidden":true}""", query);

        status.ShouldBe(400);
        body.ShouldNotContain("yes");
        _service.Calls.ShouldAllBe(c => c.Edit.Malformed && !c.DryRun);
    }

    [Fact]
    public async Task Patch_InvalidDryRun_Returns400()
    {
        (await Patch(_service, Admin(), """{"hidden":true}""", "?dryRun=maybe")).Status.ShouldBe(400);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("""{"hidden":true,"evilMember":"secret-value"}""")]
    [InlineData("""{"hidden":"yes"}""")]
    [InlineData("""{"tags":"pii"}""")]
    [InlineData("""{"tags":[1]}""")]
    [InlineData("""{"hidden":true,"hidden":false}""")]
    public async Task UnknownMember_Returns400_AfterAuthorization_NoEcho(string json)
    {
        // SEC-1622-4: an unknown member is answered only after authorization and never echoed.
        var (status, body) = await Patch(_service, Admin(), json);

        status.ShouldBe(400);
        body.ShouldNotContain("evilMember");
        body.ShouldNotContain("secret-value");
        _service.Calls.Single().Edit.Malformed.ShouldBeTrue();
        _service.Calls.Single().DryRun.ShouldBeFalse();

        // A caller who cannot manage the dataset never learns that the body was malformed.
        ManagedBy();
        var denied = await PatchReal(Stranger(), json);
        denied.Status.ShouldBe(404);
        denied.Body.ShouldNotContain("BAD_REQUEST");
        await AssertNoWritesAsync();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task UnknownAndNotManageable_AreByteIdentical()
    {
        // SEC-1622-4, SEC-1622-8
        ManagedBy();
        const string json = """{"tags":["x"]}""";

        var unknown = await PatchReal(Stranger(), json, id: "sales.dbo.missing");
        var notManageable = await PatchReal(Stranger(), json);

        unknown.Status.ShouldBe(404);
        notManageable.ShouldBe(unknown);
        notManageable.Body.ShouldContain("RESOURCE_NOT_FOUND");
        await AssertNoWritesAsync();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task NullMember_MeansUnchanged_NotRemove()
    {
        // SEC-1622-3
        await Patch(_service, Admin(), """{"tags":null,"hiddenColumns":null,"hidden":true,"nonPersonal":null}""");

        var e = _service.Calls.Single().Edit;
        e.ReplaceTags.ShouldBeNull();
        e.HiddenColumns.ShouldBeNull();
        e.NonPersonal.ShouldBeNull();
        e.DiscoveryHidden.ShouldBe(true);
        e.Malformed.ShouldBeFalse();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task EmptyTags_ClearsAdminTagsOnly()
    {
        // SEC-1622-3
        var (status, _) = await PatchReal(Admin(), """{"tags":[]}""");

        status.ShouldBe(200);
        _state.Tags.ShouldAllBe(t => t.Source == DatasetTagSource.Dbt);
        _state.Tags.Count.ShouldBe(1);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Owner_Patch_Hidden_False_OnHiddenDataset_Forbidden_NoWrites()
    {
        // SEC-1622-1, SEC-1622-2: one forbidden member fails the whole request before any write.
        _state = _state with { DiscoveryHidden = true };
        ManagedBy("S-1-5-21-owner");

        var (status, _) = await PatchReal(Owner(), """{"tags":["a"],"minGroupSize":"5","hidden":false}""");

        status.ShouldBe(403);
        await AssertNoWritesAsync();
        _state.DiscoveryHidden.ShouldBeTrue();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Owner_Patch_TagsAndHide_Allowed_As_Before()
    {
        // SEC-1622-2
        ManagedBy("S-1-5-21-owner");

        var (status, _) = await PatchReal(Owner(), """{"tags":["a"],"hidden":true}""");

        status.ShouldBe(200);
        _state.DiscoveryHidden.ShouldBeTrue();
        _state.Tags.ShouldContain(t => t.Tag == "a");
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Delegate_Patch_Parity_With_OldRoutes()
    {
        // SEC-1622-2: a delegate (an authorized approver of the table) may edit the same categories as the owner.
        ManagedBy("S-1-5-21-delegate");

        var allowed = await PatchReal(Delegate(), """{"tags":["d"],"minGroupSize":"3","hidden":true}""");
        _state = _state with { DiscoveryHidden = true };
        var unhide = await PatchReal(Delegate(), """{"hidden":false}""");
        var stranger = await PatchReal(Stranger(), """{"addTags":["d"]}""");

        allowed.Status.ShouldBe(200);
        unhide.Status.ShouldBe(403);
        stranger.Status.ShouldBe(404);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task ItOnlyAdmin_Patch_Forbidden()
    {
        // SEC-1622-1: an IT administrator without governance capacity or ownership never edits catalog settings.
        _caps.ItAdmin = true;
        ManagedBy();

        var (status, _) = await PatchReal(Admin(), """{"tags":["a"],"hidden":true}""");

        status.ShouldBe(403);
        await AssertNoWritesAsync();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task DryRun_NoWrites_NoEvent_NoCacheInvalidation()
    {
        // SEC-1622-7
        var (status, _) = await PatchReal(Admin(), """{"tags":["a"],"minGroupSize":"5","hidden":true}""", "?dryRun=true");

        status.ShouldBe(200);
        await AssertNoWritesAsync();
        _bus.Published.ShouldBe(0);
        _audit.Entries.ShouldBeEmpty();
        _state.DiscoveryHidden.ShouldBeFalse();
    }

    [Theory]
    [InlineData(DatasetCatalogOutcome.NotFound, 404, "RESOURCE_NOT_FOUND")]
    [InlineData(DatasetCatalogOutcome.Forbidden, 403, "ACCESS_DENIED")]
    [InlineData(DatasetCatalogOutcome.InvalidTag, 400, "INVALID_TAG")]
    [InlineData(DatasetCatalogOutcome.TagLimitExceeded, 400, "TAG_LIMIT_EXCEEDED")]
    [InlineData(DatasetCatalogOutcome.InvalidColumns, 400, "INVALID_COLUMNS")]
    [InlineData(DatasetCatalogOutcome.InvalidRequest, 400, "BAD_REQUEST")]
    [InlineData(DatasetCatalogOutcome.Unavailable, 503, "SERVICE_UNAVAILABLE")]
    public async Task OutcomeMapping_IsStable(DatasetCatalogOutcome outcome, int status, string code)
    {
        // SEC-1622-8
        var service = new RecordingService { Fixed = new DatasetCatalogResult(outcome) };

        var (actualStatus, body) = await Patch(service, Admin(), """{"hidden":true}""");

        actualStatus.ShouldBe(status);
        using var doc = System.Text.Json.JsonDocument.Parse(body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(code);
        doc.RootElement.TryGetProperty("error", out _).ShouldBeFalse();
    }

    private readonly DatasetSettingsHarness _h = new();

    private async Task<(int Status, string Body, DefaultHttpContext Ctx)> PatchStructural(ClaimsPrincipal user, string json, string? ifMatch = null)
    {
        var ctx = Context(user, json);
        if (ifMatch is not null)
        {
            ctx.Request.Headers.IfMatch = ifMatch;
        }

        var result = await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler(Dataset, ctx, _h.Service(), default);
        var (status, body) = await Execute(result);
        return (status, body, ctx);
    }

    [Fact]
    public async Task Patch_StateKeysFilters_Returns200_WithETag()
    {
        var (status, body, ctx) = await PatchStructural(
            DatasetSettingsHarness.Root(),
            """{"state":"deprecated","stateReason":"retire","keys":{"primaryKey":["id"]},"requiredFilters":{"requiredFilterColumns":["region"]}}""");

        status.ShouldBe(200);
        ctx.Response.Headers.ETag.ToString().ShouldBe($"\"{_h.Store.ETag}\"");
        using var doc = System.Text.Json.JsonDocument.Parse(body);
        doc.RootElement.GetProperty("state").GetString().ShouldBe("deprecated");
        doc.RootElement.GetProperty("keys").GetProperty("primaryKey")[0].GetString().ShouldBe("id");
        doc.RootElement.GetProperty("requiredFilterColumns")[0].GetString().ShouldBe("region");
        _h.Store.Commits.ShouldBe(1);
        _h.Store.Writes.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task Patch_StaleIfMatch_412()
    {
        var (status, _, _) = await PatchStructural(DatasetSettingsHarness.Root(), """{"state":"deprecated"}""", "\"stale\"");

        status.ShouldBe(412);
        _h.Store.Commits.ShouldBe(0);
        _h.Store.State.State.ShouldBe("active");
    }

    [Fact]
    public async Task Patch_CurrentIfMatch_Applies()
    {
        var (status, _, _) = await PatchStructural(DatasetSettingsHarness.Root(), """{"state":"deprecated"}""", $"\"{_h.Store.ETag}\"");

        status.ShouldBe(200);
        _h.Store.State.State.ShouldBe("deprecated");
    }

    [Fact]
    public async Task Patch_Forbidden_HasRequiredPolicy()
    {
        var (status, body, _) = await PatchStructural(DatasetSettingsHarness.NotGovernance(), """{"state":"quarantined"}""");

        status.ShouldBe(403);
        using var doc = System.Text.Json.JsonDocument.Parse(body);
        doc.RootElement.GetProperty("requiredPolicy").GetString().ShouldBe("GovernanceAdmin");
        _h.Store.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Patch_UnknownNestedKeysMember_400()
    {
        var (status, _, _) = await PatchStructural(DatasetSettingsHarness.Root(), """{"keys":{"primaryKey":["id"],"bogus":1}}""");

        status.ShouldBe(400);
        _h.Store.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Patch_StateReasonWithoutState_400()
    {
        var (status, _, _) = await PatchStructural(DatasetSettingsHarness.Root(), """{"stateReason":"why","hidden":true}""");

        status.ShouldBe(400);
        _h.Store.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Patch_InvalidDirection_400_GenericBody()
    {
        var (status, body, _) = await PatchStructural(DatasetSettingsHarness.Root(), """{"keys":{"primaryKey":["id"],"primaryKeyDirections":["SIDEWAYS"]}}""");

        status.ShouldBe(400);
        body.ShouldNotContain("SIDEWAYS");
        _h.Store.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Get_ReturnsETag_AndStateKeysFilters()
    {
        _h.Store.State = _h.Store.State with
        {
            State = "deprecated",
            Keys = new TableKeyDefinition(["id"], []),
            RequiredFilters = new DatasetRequiredFilters(["region"], [["id", "email"]])
        };
        var ctx = Context(DatasetSettingsHarness.Root(), null);

        var (status, body) = await Execute(await CatalogApiEndpoints.GetDatasetCatalogSettingsHandler(Dataset, _h.Service(), ctx, default));

        status.ShouldBe(200);
        ctx.Response.Headers.ETag.ToString().ShouldBe($"\"{_h.Store.ETag}\"");
        using var doc = System.Text.Json.JsonDocument.Parse(body);
        doc.RootElement.GetProperty("state").GetString().ShouldBe("deprecated");
        doc.RootElement.GetProperty("keys").GetProperty("primaryKey")[0].GetString().ShouldBe("id");
        doc.RootElement.GetProperty("requiredFilterColumns")[0].GetString().ShouldBe("region");
        doc.RootElement.GetProperty("requiredFilterColumnGroups")[0][1].GetString().ShouldBe("email");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Route_AuthenticatedOnly_AuditedFull_CatalogSettingsChanged()
    {
        // SEC-1622-1
        foreach (var prefix in new[] { "/api/v1/catalog" })
        {
            var endpoint = Endpoints().Single(e => e.RoutePattern.RawText == $"{prefix}/datasets/{{datasetId}}/catalog-settings" && Methods(e).Contains("PATCH"));

            endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().ShouldNotBeEmpty();
            endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().ShouldAllBe(a => string.IsNullOrEmpty(a.Policy));
            endpoint.Metadata.GetMetadata<IAllowAnonymous>().ShouldBeNull();
            endpoint.Metadata.GetMetadata<AuditPolicy>()!.Level.ShouldBe(AuditLevel.Full);
            endpoint.Metadata.GetMetadata<AuditPolicy>()!.EventType.ShouldBe(AuditEventTypes.CatalogSettingsChanged);
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public void OldRoutes_AreNotRegistered()
    {
        // SEC-1622-9
        var registered = Endpoints().SelectMany(e => Methods(e).Select(m => $"{m} {e.RoutePattern.RawText}")).ToHashSet();

        foreach (var prefix in new[] { "/api/v1/catalog" })
        {
            registered.ShouldNotContain($"PUT {prefix}/datasets/{{datasetId}}/tags");
            registered.ShouldNotContain($"POST {prefix}/datasets/{{datasetId}}/tags");
            registered.ShouldNotContain($"PUT {prefix}/datasets/{{datasetId}}/discovery");
            registered.ShouldNotContain($"PUT {prefix}/datasets/{{datasetId}}/privacy");
            registered.ShouldContain($"GET {prefix}/datasets/{{datasetId}}/catalog-settings");
        }
    }

    private List<RouteEndpoint> Endpoints()
    {
        var routes = new TestEndpointRouteBuilder(services => services.AddSingleton<IDatasetCatalogAdminService>(_service), permissiveServices: true);
        routes.MapCatalogEndpoints();
        return [.. routes.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>()];
    }

    private static IReadOnlyList<string> Methods(RouteEndpoint e) => e.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? [];

    private sealed record ServiceCall(string Id, DatasetCatalogEdit Edit, string Source, bool DryRun);

    private sealed class RecordingService : IDatasetCatalogAdminService
    {
        public List<ServiceCall> Calls { get; } = [];

        public DatasetCatalogResult? Fixed { get; init; }

        public Task<DatasetCatalogResult> ApplyAsync(ClaimsPrincipal? caller, string datasetId, DatasetCatalogEdit edit, string source, CancellationToken ct, bool dryRun = false)
        {
            Calls.Add(new ServiceCall(datasetId, edit, source, dryRun));
            return Task.FromResult(Fixed ?? (edit.Malformed ? new DatasetCatalogResult(DatasetCatalogOutcome.InvalidRequest) : Ok()));
        }

        public Task RecordManifestProbesAsync(ClaimsPrincipal? caller, int attempts, CancellationToken ct) => Task.CompletedTask;

        public Task<DatasetCatalogResult> GetAsync(ClaimsPrincipal? caller, string datasetId, CancellationToken ct) => Task.FromResult(Ok());
    }

    private sealed class Owners : IContainerOwnership
    {
        public HashSet<string> Managers { get; set; } = [];

        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default)
            => Task.FromResult(Managers.Contains(approverSid.Value) && table.Equals(Orders));
    }

    private sealed class Capabilities : IGovernanceCapabilities
    {
        public bool ItAdmin { get; set; }

        public bool IsGovernance(ClaimsPrincipal? principal, TenantId tenant) => false;

        public bool IsItAdmin(ClaimsPrincipal? principal, TenantId tenant) => ItAdmin;

        public ValueTask<bool> IsOwnerMemberAsync(SecurityPrincipalContext principal, ContainerRef container, CancellationToken ct) => ValueTask.FromResult(false);

        public ValueTask<bool> CanClassifyAsync(SecurityPrincipalContext principal, ContainerRef container, TenantId objectTenant, CancellationToken ct) => ValueTask.FromResult(false);

        public bool CanEditPolicy(ClaimsPrincipal? principal, TenantId objectTenant) => false;
    }

    private sealed class CountingBus : IEventBus
    {
        public int Published { get; private set; }

        public event Action? ConnectionRestored { add { } remove { } }

        public Task PublishAsync<T>(string channel, T message, CancellationToken ct = default)
        {
            Published++;
            return Task.CompletedTask;
        }

        public IDisposable Subscribe<T>(string channel, Func<T, Task> handler) => throw new NotSupportedException();

        public Task<long> IncrementCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(0L);

        public Task<long> GetCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(0L);
    }
}
