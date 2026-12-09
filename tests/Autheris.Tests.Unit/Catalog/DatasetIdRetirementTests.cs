namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Api;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// The table uuid is internal: every external dataset address is the strict <c>domain.schema.table</c> (see <see cref="DatasetId"/>).
/// A uuid, a double-encoded value or any other malformed value is a fixed 400 (or no match in a resolver) before any repository or service call,
/// and the raw value never reaches the audit target.
/// </summary>
[Trait("Category", "Security")]
public sealed class DatasetIdRetirementTests
{
    private const string TableGuid = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
    private const string Person = "S-1-5-21-1684-1684-1684-1001";

    /// <summary>Records every call and answers with the default value (no mock framework: the mock-count ratchet is at its ceiling).</summary>
    public class CallRecorder : DispatchProxy
    {
        public List<string> Calls { get; } = [];

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            Calls.Add(targetMethod!.Name);
            var returnType = targetMethod.ReturnType;
            if (returnType == typeof(Task))
            {
                return Task.CompletedTask;
            }

            if (returnType.IsGenericType && returnType.GetGenericTypeDefinition() == typeof(Task<>))
            {
                var inner = returnType.GetGenericArguments()[0];
                var value = inner.IsValueType ? Activator.CreateInstance(inner) : null;
                return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(inner).Invoke(null, [value]);
            }

            return returnType.IsValueType && returnType != typeof(void) ? Activator.CreateInstance(returnType) : null;
        }
    }

    private sealed class FakeAdminService : IDatasetCatalogAdminService
    {
        public int Calls { get; private set; }
        public string? LastDataset { get; private set; }

        public Task<DatasetCatalogResult> ApplyAsync(ClaimsPrincipal? caller, string datasetId, DatasetCatalogEdit edit, string source, CancellationToken ct, bool dryRun = false)
        {
            Calls++;
            LastDataset = datasetId;
            return Task.FromResult(new DatasetCatalogResult(DatasetCatalogOutcome.NotFound));
        }

        public Task RecordManifestProbesAsync(ClaimsPrincipal? caller, int attempts, CancellationToken ct) => Task.CompletedTask;

        public Task<DatasetCatalogResult> GetAsync(ClaimsPrincipal? caller, string datasetId, CancellationToken ct)
        {
            Calls++;
            LastDataset = datasetId;
            return Task.FromResult(new DatasetCatalogResult(DatasetCatalogOutcome.NotFound));
        }
    }

    private sealed class FakeArtifactService : IDiscoveryArtifactService
    {
        public int Calls { get; private set; }
        public string? LastDataset { get; private set; }

        public Task<DiscoveryArtifactWriteResult> UpsertAsync(ClaimsPrincipal? principal, string? datasetId, ReadOnlyMemory<byte> rawBody, string source, CancellationToken ct = default)
        {
            Calls++;
            LastDataset = datasetId;
            return Task.FromResult(new DiscoveryArtifactWriteResult(DiscoveryArtifactOutcome.NotFound));
        }

        public Task<DiscoveryArtifactWriteResult> DeleteAsync(ClaimsPrincipal? principal, string? datasetId, string source, CancellationToken ct = default)
        {
            Calls++;
            LastDataset = datasetId;
            return Task.FromResult(new DiscoveryArtifactWriteResult(DiscoveryArtifactOutcome.NotFound));
        }

        public Task<DiscoverySamplesReadResult> GetSamplesAsync(ClaimsPrincipal? principal, string? datasetId, int? limit = null, DiscoverySurface surface = DiscoverySurface.Rest, CancellationToken ct = default)
        {
            Calls++;
            LastDataset = datasetId;
            return Task.FromResult(new DiscoverySamplesReadResult(DiscoveryArtifactOutcome.Ok, new DiscoverySamplesResponse(false, [])));
        }
    }

    private static DefaultHttpContext Http(AuditContext? audit = null)
    {
        var context = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, Person)], "Bearer")),
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider()
        };
        context.Response.Body = new MemoryStream();
        if (audit is not null)
        {
            context.Features.Set(audit);
        }

        return context;
    }

    private static async Task<(int? Status, string Body)> RenderAsync(IResult result, DefaultHttpContext http)
    {
        var status = (result as IStatusCodeHttpResult)?.StatusCode;
        await result.ExecuteAsync(http);
        http.Response.Body.Position = 0;
        return (status, await new StreamReader(http.Response.Body).ReadToEndAsync());
    }

    private static string Overlong() => "a." + new string('b', DatasetId.MaxLength) + ".c";

    [Fact]
    public async Task Resolver_Guid_ReturnsNullWithoutRepositoryCall()
    {
        var repository = DispatchProxy.Create<ITableMetadataRepository, CallRecorder>();

        (await DatasetIdResolver.ResolveActiveAsync(TableGuid, repository, CancellationToken.None)).ShouldBeNull();

        ((CallRecorder)(object)repository).Calls.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("crm.public.cu\u0001stomers")]
    [InlineData("crm.public.customers\n")]
    [InlineData(" crm.public.customers")]
    [InlineData("crm.public.customers%2F")]
    [InlineData("OVERLONG")]
    public async Task Resolver_ControlCharsOrOverlong_ReturnsNullWithoutRepositoryCall(string id)
    {
        var repository = DispatchProxy.Create<ITableMetadataRepository, CallRecorder>();

        (await DatasetIdResolver.ResolveActiveAsync(id == "OVERLONG" ? Overlong() : id, repository, CancellationToken.None)).ShouldBeNull();

        ((CallRecorder)(object)repository).Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task CatalogSettingsGet_Guid_Returns400BeforeService()
    {
        var service = new FakeAdminService();
        var http = Http();

        var result = await CatalogApiEndpoints.GetDatasetCatalogSettingsHandler(TableGuid, service, http, CancellationToken.None);

        var (status, body) = await RenderAsync(result, http);
        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("3f2504e0");
        service.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task CatalogSettingsPatch_Guid_Returns400BeforeService()
    {
        var service = new FakeAdminService();
        var http = Http();

        var result = await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler(TableGuid, http, service, CancellationToken.None);

        (await RenderAsync(result, http)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        service.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task CatalogSettingsGet_InvalidId_AuditTargetIsNotRawInput()
    {
        var audit = new AuditContext();
        var service = new FakeAdminService();

        await CatalogApiEndpoints.GetDatasetCatalogSettingsHandler(TableGuid, service, Http(audit), CancellationToken.None);

        audit.Target.ShouldBe(CatalogApiEndpoints.InvalidIdentifierAuditTarget);
        audit.Target.ShouldNotContain("3f2504e0");

        // A valid id sets the canonical form as the audit target and is passed on in that form.
        var valid = new AuditContext();
        await CatalogApiEndpoints.GetDatasetCatalogSettingsHandler("default.public.orders", service, Http(valid), CancellationToken.None);

        valid.Target.ShouldBe("default.public.orders");
        service.LastDataset.ShouldBe("default.public.orders");
    }

    [Fact]
    public async Task DiscoveryArtifactsPut_Guid_Returns400()
    {
        var service = new FakeArtifactService();
        var http = Http();

        var result = await CatalogApiEndpoints.PutDiscoveryArtifactsHandler(TableGuid, service, null, http, CancellationToken.None);

        (await RenderAsync(result, http)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        service.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task DiscoveryArtifactsDelete_Guid_Returns400()
    {
        var service = new FakeArtifactService();
        var http = Http();

        var result = await CatalogApiEndpoints.DeleteDiscoveryArtifactsHandler(TableGuid, service, http, CancellationToken.None);

        (await RenderAsync(result, http)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        service.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task Samples_Guid_Returns400()
    {
        var service = new FakeArtifactService();
        var http = Http();

        var result = await CatalogApiEndpoints.GetDiscoverySamplesHandler(TableGuid, null, service, http, CancellationToken.None);

        (await RenderAsync(result, http)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        service.Calls.ShouldBe(0);
    }

    [Theory]
    [InlineData("crm.public.orders%252E")]
    [InlineData("crm.public.orders%2F")]
    public async Task Samples_DoubleEncoded_Returns400(string id)
    {
        var service = new FakeArtifactService();
        var http = Http();

        var result = await CatalogApiEndpoints.GetDiscoverySamplesHandler(id, null, service, http, CancellationToken.None);

        var (status, body) = await RenderAsync(result, http);
        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("%25");
        service.Calls.ShouldBe(0);
    }

    private static ExternalCatalogTestHarness SeedExternal()
    {
        var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        harness.AddTable("pg", "customers", ownerTenantId: "tenant-a");
        return harness;
    }

    private static ClaimsPrincipal ExternalUser() =>
        ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", Person, scopes: "Apps.Read");

    [Fact]
    public async Task ExternalObject_Guid_Returns400()
    {
        await using var harness = SeedExternal();
        var guid = harness.Tables.Tables.Single().Table.Id.ToString();

        var response = await harness.GetObjectByIdAsync(ExternalUser(), guid);

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldNotContain(guid);
        (await harness.GetObjectByIdAsync(ExternalUser(), "pg.dbo.customers")).StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task ExternalRelations_Guid_Returns400()
    {
        await using var harness = SeedExternal();
        var guid = harness.Tables.Tables.Single().Table.Id.ToString();

        var result = await harness.GetReader().ListRelationsAsync(
            ExternalUser(), new TenantId("tenant-a"), guid, new ExternalCatalogRelationQuery(null, null, null, 50, null));

        result.Error.ShouldNotBeNull();
        result.Error.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        result.Error.Detail.ShouldNotContain(guid);
    }

    [Fact]
    public async Task AssignTables_GuidEntry_Returns400()
    {
        var (service, domains, _) = GovernanceDomainEndpointsAuthorizationTests.BuildService();
        var domainId = Guid.NewGuid();
        domains.GetAsync(GovernanceDomainEndpointsAuthorizationTests.TenantA, domainId, Arg.Any<CancellationToken>())
            .Returns(new GovernanceDomain(domainId, GovernanceDomainEndpointsAuthorizationTests.TenantA, "Sales", null, null, null, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, false, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
        var http = (DefaultHttpContext)GovernanceDomainEndpointsAuthorizationTests.HttpFor(GovernanceDomainEndpointsAuthorizationTests.GovSid.Value, "GovernanceAdmin");
        http.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        http.Response.Body = new MemoryStream();

        var result = await GovernanceDomainEndpoints.AssignTablesAsync(
            http, domainId, new GovernanceDomainEndpoints.AssignTablesRequest([TableGuid]), service, CancellationToken.None);

        (await RenderAsync(result, http)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        await domains.DidNotReceiveWithAnyArgs().AssignTablesAsync(default, default, default!, default, default);
    }

    [Fact]
    public async Task AssignTables_MissingDatasetIds_Returns400()
    {
        var (service, domains, _) = GovernanceDomainEndpointsAuthorizationTests.BuildService();
        var http = (DefaultHttpContext)GovernanceDomainEndpointsAuthorizationTests.HttpFor(GovernanceDomainEndpointsAuthorizationTests.GovSid.Value, "GovernanceAdmin");
        http.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        http.Response.Body = new MemoryStream();

        var result = await GovernanceDomainEndpoints.AssignTablesAsync(
            http, Guid.NewGuid(), new GovernanceDomainEndpoints.AssignTablesRequest(), service, CancellationToken.None);

        (await RenderAsync(result, http)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        await domains.DidNotReceiveWithAnyArgs().AssignTablesAsync(default, default, default!, default, default);
    }

    [Fact]
    public async Task AssignTables_OverCapWithBadEntry_Returns422BeforeParse()
    {
        var (service, domains, _) = GovernanceDomainEndpointsAuthorizationTests.BuildService(maxTablesPerAssignment: 2);
        var http = (DefaultHttpContext)GovernanceDomainEndpointsAuthorizationTests.HttpFor(GovernanceDomainEndpointsAuthorizationTests.GovSid.Value, "GovernanceAdmin");
        http.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        http.Response.Body = new MemoryStream();

        var result = await GovernanceDomainEndpoints.AssignTablesAsync(
            http, Guid.NewGuid(), new GovernanceDomainEndpoints.AssignTablesRequest(["not-a-dataset", "crm.public.a", "crm.public.b"]), service, CancellationToken.None);

        (await RenderAsync(result, http)).Status.ShouldBe(StatusCodes.Status422UnprocessableEntity);
        await domains.DidNotReceiveWithAnyArgs().AssignTablesAsync(default, default, default!, default, default);
    }

    [Fact]
    public async Task AssignTables_NonGovernanceCallerWithBadEntry_Returns403()
    {
        var (service, domains, _) = GovernanceDomainEndpointsAuthorizationTests.BuildService();
        var http = (DefaultHttpContext)GovernanceDomainEndpointsAuthorizationTests.HttpFor("S-1-5-21-1001-20", "TenantAdmin");
        http.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        http.Response.Body = new MemoryStream();

        var result = await GovernanceDomainEndpoints.AssignTablesAsync(
            http, Guid.NewGuid(), new GovernanceDomainEndpoints.AssignTablesRequest(["not-a-dataset"]), service, CancellationToken.None);

        (await RenderAsync(result, http)).Status.ShouldBe(StatusCodes.Status403Forbidden);
        await domains.DidNotReceiveWithAnyArgs().AssignTablesAsync(default, default, default!, default, default);
    }

    [Fact]
    public async Task AssignTables_ForeignTenantDataset_SameResponseAsUnknown()
    {
        var (service, domains, tables) = GovernanceDomainEndpointsAuthorizationTests.BuildService();
        var domainId = Guid.NewGuid();
        domains.GetAsync(GovernanceDomainEndpointsAuthorizationTests.TenantA, domainId, Arg.Any<CancellationToken>())
            .Returns(new GovernanceDomain(domainId, GovernanceDomainEndpointsAuthorizationTests.TenantA, "Sales", null, null, null, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, false, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
        tables.Add(new TableMetadata
        {
            Identifier = new TableIdentifier("crm", "public", "theirs"),
            OwnerTenantId = "tenant-b",
            Table = new Table { Id = Guid.NewGuid(), SourceName = "crm", SchemaName = "public", TableName = "theirs", IsActive = true },
            Columns = [new TableColumn { ColumnName = "email" }]
        });

        async Task<(int? Status, string Body)> AssignAsync(string dataset)
        {
            var http = (DefaultHttpContext)GovernanceDomainEndpointsAuthorizationTests.HttpFor(GovernanceDomainEndpointsAuthorizationTests.GovSid.Value, "GovernanceAdmin");
            http.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
            http.Response.Body = new MemoryStream();
            var result = await GovernanceDomainEndpoints.AssignTablesAsync(
                http, domainId, new GovernanceDomainEndpoints.AssignTablesRequest([dataset]), service, CancellationToken.None);
            return await RenderAsync(result, http);
        }

        var foreign = await AssignAsync("crm.public.theirs");
        var unknown = await AssignAsync("crm.public.nothing");

        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
        foreign.Status.ShouldBe(unknown.Status);
        System.Text.RegularExpressions.Regex.Replace(foreign.Body, "\"(correlationId|traceId)\":\"[^\"]*\"", string.Empty)
            .ShouldBe(System.Text.RegularExpressions.Regex.Replace(unknown.Body, "\"(correlationId|traceId)\":\"[^\"]*\"", string.Empty));
    }

    [Fact]
    public void ProtectionResponse_HasNoTableId()
    {
        var outcome = new ProtectionWriteOutcome(
            "crm.public.customers",
            Guid.NewGuid(),
            null,
            new EffectiveProtection(
                new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
                null,
                ProtectionClass.Internal,
                ProtectionClass.Internal,
                null,
                new Dictionary<string, ColumnProtection>(),
                CatalogVisibilityMode.OnRequest));

        var json = JsonSerializer.Serialize(GovernanceDomainEndpoints.ToProtectionDto(outcome));

        json.ShouldContain("\"datasetId\":\"crm.public.customers\"");
        json.ShouldNotContain("tableId", Case.Insensitive);
        json.ShouldNotContain(outcome.TableId.ToString());
    }
}
