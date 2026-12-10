namespace Autheris.Tests.Unit.ConsentRequests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// Optional <c>If-Match</c> (content entity tag) and dry run on the consent workflow administration writes (routes and external systems):
/// a stale or wildcard-on-missing precondition answers 412 without a write, a system of another tenant answers like an unknown id, and a dry
/// run validates like the write without storing.
/// </summary>
[Trait("Category", "Security")]
public sealed class ConsentAdminWriteConditionTests
{
    private const string Tenant = "tenant-admin";
    private const string OtherTenant = "tenant-other";
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);
    private static readonly Guid ForeignSystemId = Guid.Parse("cccccccc-0000-0000-0000-000000001619");
    private static readonly Guid UnknownSystemId = Guid.Parse("dddddddd-0000-0000-0000-000000001619");

    private static readonly ConsentWorkflowRoute StoredRoute = new(
        Tenant, WorkflowRouteScopeKind.Tenant, "*", ConsentWorkflowMode.Internal, null, 30, 14, true, "S-1-5-21-1001", FixedNow);

    private static IConsentWorkflowAdminRepository AdminRepo(List<string> calls, ConsentWorkflowRoute? stored) =>
        NullFake.Create<IConsentWorkflowAdminRepository>((method, args) =>
        {
            calls.Add(method.Name);
            return method.Name switch
            {
                nameof(IConsentWorkflowAdminRepository.GetWorkflowRouteAsync) => Task.FromResult(stored),
                nameof(IConsentWorkflowAdminRepository.UpsertWorkflowRouteAsync) => Task.FromResult((ConsentWorkflowRoute)args![0]!),
                nameof(IConsentWorkflowAdminRepository.UpsertExternalWorkflowSystemAsync) => Task.FromResult((ExternalWorkflowSystem)args![0]!),
                _ => NullFake.UseDefault
            };
        });

    /// <summary>A tenant-scoped config store holding one system of another tenant.</summary>
    private static IConsentWorkflowConfigRepository ConfigRepo() =>
        NullFake.Create<IConsentWorkflowConfigRepository>((method, args) =>
            method.Name == nameof(IConsentWorkflowConfigRepository.GetExternalWorkflowSystemAsync)
                ? Task.FromResult<ExternalWorkflowSystem?>(
                    ((Autheris.Domain.Common.TenantId)args![0]!).Value == OtherTenant && (Guid)args[1]! == ForeignSystemId
                        ? new ExternalWorkflowSystem(ForeignSystemId, OtherTenant, "Foreign", "foreign-client", string.Empty, string.Empty, true, "x", FixedNow, null, ExternalWorkflowSystemRole.Observer)
                        : null)
                : NullFake.UseDefault);

    private static IHostEnvironment Production() =>
        NullFake.Create<IHostEnvironment>((method, _) =>
            method.Name == "get_" + nameof(IHostEnvironment.EnvironmentName) ? Environments.Production : NullFake.UseDefault);

    private static Task<ConsentWorkflowRoute> RefuseStale(long? _) => Task.FromException<ConsentWorkflowRoute>(new Autheris.Application.Common.ResourcePreconditionFailedException());

    private static Task<ConsentWorkflowRoute> Accept(ConsentWorkflowRoute route, long? _) => Task.FromResult(route);

    private static DefaultHttpContext AdminContext(string? ifMatch = null, string query = "")
    {
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim("tenant_id", Tenant),
                new Claim("sub", "S-1-5-21-1001"),
                new Claim(ClaimTypes.Role, "GovernanceAdmin")
            ], "Test"))
        };
        if (ifMatch is not null)
        {
            context.Request.Headers.IfMatch = ifMatch;
        }

        context.Request.QueryString = new QueryString(query);
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static async Task<(int Status, string? Code, string? Detail, string Body)> ExecuteAsync(HttpContext context, IResult result)
    {
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        var body = await new StreamReader(context.Response.Body).ReadToEndAsync();
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        return (context.Response.StatusCode,
            root.TryGetProperty("code", out var code) ? code.GetString() : null,
            root.TryGetProperty("detail", out var detail) ? detail.GetString() : null,
            body);
    }

    private static Task<IResult> UpsertRouteAsync(HttpContext context, List<string> calls, ConsentWorkflowRoute? stored) =>
        ConsentWorkflowAdminEndpoints.UpsertRouteAsync(
            "TENANT", "*", new ConsentWorkflowAdminEndpoints.UpsertWorkflowRouteRequest("INTERNAL", null, 45, 14),
            context, AdminRepo(calls, stored), ConfigRepo(), new FakeTimeProvider(FixedNow), CancellationToken.None);

    private static Task<IResult> UpsertSystemAsync(HttpContext context, List<string> calls, Guid id) =>
        ConsentWorkflowAdminEndpoints.UpsertExternalSystemAsync(
            id,
            new ConsentWorkflowAdminEndpoints.UpsertExternalSystemRequest("Cockpit", "cockpit-client", Role: "Observer"),
            context, AdminRepo(calls, null), ConfigRepo(), Production(), new FakeTimeProvider(FixedNow), CancellationToken.None);

    [Fact]
    public async Task Route_stale_if_match_returns_412_without_write_and_without_state()
    {
        var calls = new List<string>();
        var context = AdminContext(ifMatch: "\"0123456789abcdef0123456789abcdef\"");

        var (status, code, _, body) = await ExecuteAsync(context, await UpsertRouteAsync(context, calls, StoredRoute));

        status.ShouldBe(StatusCodes.Status412PreconditionFailed);
        code.ShouldBe("PRECONDITION_FAILED");
        body.ShouldNotContain(ConsentWorkflowAdminEndpoints.RouteETag(StoredRoute));
        calls.ShouldNotContain(nameof(IConsentWorkflowAdminRepository.UpsertWorkflowRouteAsync));
    }

    [Fact]
    public async Task Concurrent_route_writer_after_read_returns_412()
    {
        var stored = StoredRoute with { RowVersion = 3 };
        long? passedVersion = null;
        var repo = NullFake.Create<IConsentWorkflowAdminRepository>((method, args) => method.Name switch
        {
            nameof(IConsentWorkflowAdminRepository.GetWorkflowRouteAsync) => Task.FromResult<ConsentWorkflowRoute?>(stored),
            // The store saw another writer commit row version 4 after the handler read version 3.
            nameof(IConsentWorkflowAdminRepository.UpsertWorkflowRouteAsync) => RefuseStale(passedVersion = (long?)args![1]),
            _ => NullFake.UseDefault
        });
        var context = AdminContext(ifMatch: "\"" + ConsentWorkflowAdminEndpoints.RouteETag(stored) + "\"");

        var result = await ConsentWorkflowAdminEndpoints.UpsertRouteAsync(
            "TENANT", "*", new ConsentWorkflowAdminEndpoints.UpsertWorkflowRouteRequest("INTERNAL", null, 45, 14),
            context, repo, ConfigRepo(), new FakeTimeProvider(FixedNow), CancellationToken.None);
        var (status, code, _, _) = await ExecuteAsync(context, result);

        passedVersion.ShouldBe(3, "the store compares against the row version the precondition was judged on");
        status.ShouldBe(StatusCodes.Status412PreconditionFailed);
        code.ShouldBe("PRECONDITION_FAILED");
    }

    [Fact]
    public async Task Route_without_precondition_returns_428_without_write()
    {
        var calls = new List<string>();
        var context = AdminContext();

        var (status, code, _, _) = await ExecuteAsync(context, await UpsertRouteAsync(context, calls, StoredRoute));

        status.ShouldBe(StatusCodes.Status428PreconditionRequired);
        code.ShouldBe("PRECONDITION_REQUIRED");
        calls.ShouldNotContain(nameof(IConsentWorkflowAdminRepository.UpsertWorkflowRouteAsync));
    }

    [Fact]
    public async Task Create_only_route_passes_row_version_zero()
    {
        long? passedVersion = -1;
        var repo = NullFake.Create<IConsentWorkflowAdminRepository>((method, args) => method.Name switch
        {
            nameof(IConsentWorkflowAdminRepository.GetWorkflowRouteAsync) => Task.FromResult<ConsentWorkflowRoute?>(null),
            nameof(IConsentWorkflowAdminRepository.UpsertWorkflowRouteAsync) => Accept((ConsentWorkflowRoute)args![0]!, passedVersion = (long?)args[1]),
            _ => NullFake.UseDefault
        });
        var context = AdminContext();
        context.Request.Headers.IfNoneMatch = "*";

        var result = await ConsentWorkflowAdminEndpoints.UpsertRouteAsync(
            "TENANT", "*", new ConsentWorkflowAdminEndpoints.UpsertWorkflowRouteRequest("INTERNAL", null, 45, 14),
            context, repo, ConfigRepo(), new FakeTimeProvider(FixedNow), CancellationToken.None);

        (await ExecuteAsync(context, result)).Status.ShouldBe(StatusCodes.Status200OK);
        passedVersion.ShouldBe(0);
    }

    [Fact]
    public async Task Route_get_etag_is_accepted_by_the_next_write()
    {
        var calls = new List<string>();
        var etag = "\"" + ConsentWorkflowAdminEndpoints.RouteETag(StoredRoute) + "\"";
        var context = AdminContext(ifMatch: etag);

        var (status, _, _, _) = await ExecuteAsync(context, await UpsertRouteAsync(context, calls, StoredRoute));

        status.ShouldBe(StatusCodes.Status200OK);
        calls.ShouldContain(nameof(IConsentWorkflowAdminRepository.UpsertWorkflowRouteAsync));
        context.Response.Headers.ETag.ToString().ShouldNotBe(etag);
    }

    [Fact]
    public async Task Star_on_missing_route_returns_412_and_creates_nothing()
    {
        var calls = new List<string>();
        var context = AdminContext(ifMatch: "*");

        var (status, _, _, _) = await ExecuteAsync(context, await UpsertRouteAsync(context, calls, stored: null));

        status.ShouldBe(StatusCodes.Status412PreconditionFailed);
        calls.ShouldNotContain(nameof(IConsentWorkflowAdminRepository.UpsertWorkflowRouteAsync));
    }

    [Fact]
    public async Task Unknown_and_foreign_external_system_give_identical_412()
    {
        var foreign = AdminContext(ifMatch: "*");
        var unknown = AdminContext(ifMatch: "*");
        var calls = new List<string>();

        var foreignResult = await ExecuteAsync(foreign, await UpsertSystemAsync(foreign, calls, ForeignSystemId));
        var unknownResult = await ExecuteAsync(unknown, await UpsertSystemAsync(unknown, calls, UnknownSystemId));

        foreignResult.Status.ShouldBe(StatusCodes.Status412PreconditionFailed);
        (unknownResult.Status, unknownResult.Code, unknownResult.Detail).ShouldBe((foreignResult.Status, foreignResult.Code, foreignResult.Detail));
        foreignResult.Body.ShouldNotContain("Foreign");
        calls.ShouldNotContain(nameof(IConsentWorkflowAdminRepository.UpsertExternalWorkflowSystemAsync));
    }

    [Fact]
    public void External_system_etag_holds_no_secret_in_clear()
    {
        var system = new ExternalWorkflowSystem(UnknownSystemId, Tenant, "Cockpit", "cockpit-client", "https://cockpit.example.com/e", "protected-secret-value",
            true, "admin", FixedNow, null, ExternalWorkflowSystemRole.Workflow);

        var etag = ConsentWorkflowAdminEndpoints.ExternalSystemETag(system);

        etag.Length.ShouldBe(32);
        etag.ShouldNotContain("secret");
        ConsentWorkflowAdminEndpoints.ExternalSystemETag(system with { WebhookSecretProtected = "rotated" }).ShouldNotBe(etag);
    }

    [Fact]
    public async Task DryRun_writes_nothing_and_answers_the_same_document()
    {
        var calls = new List<string>();
        var tag = "\"" + ConsentWorkflowAdminEndpoints.RouteETag(StoredRoute) + "\"";
        var dry = AdminContext(ifMatch: tag, query: "?dryRun=true");
        var real = AdminContext(ifMatch: tag);

        var dryResult = await ExecuteAsync(dry, await UpsertRouteAsync(dry, calls, StoredRoute));
        calls.ShouldNotContain(nameof(IConsentWorkflowAdminRepository.UpsertWorkflowRouteAsync));
        var drySystem = AdminContext(query: "?dryRun=true");
        drySystem.Request.Headers.IfNoneMatch = "*";
        (await ExecuteAsync(drySystem, await UpsertSystemAsync(drySystem, calls, UnknownSystemId))).Status.ShouldBe(StatusCodes.Status200OK);
        calls.ShouldNotContain(nameof(IConsentWorkflowAdminRepository.UpsertExternalWorkflowSystemAsync));
        var realResult = await ExecuteAsync(real, await UpsertRouteAsync(real, calls, StoredRoute));

        dryResult.Status.ShouldBe(StatusCodes.Status200OK);
        realResult.Status.ShouldBe(StatusCodes.Status200OK);
        dryResult.Body.ShouldBe(realResult.Body);
        dry.Response.Headers.ETag.ToString().ShouldBe(real.Response.Headers.ETag.ToString());
    }

    [Theory]
    [InlineData("?dryRun=1")]
    [InlineData("?dryRun=")]
    public async Task Invalid_dryRun_returns_400_and_never_applies(string query)
    {
        var calls = new List<string>();
        var context = AdminContext(query: query);

        var (status, _, _, _) = await ExecuteAsync(context, await UpsertRouteAsync(context, calls, StoredRoute));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        calls.ShouldNotContain(nameof(IConsentWorkflowAdminRepository.UpsertWorkflowRouteAsync));
    }
}
