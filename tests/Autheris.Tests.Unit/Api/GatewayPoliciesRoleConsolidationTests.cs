namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Compliance;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GatewayPoliciesRoleConsolidationTests
{
    public static readonly string[] LegacyRoleNames =
    [
        "DataOwner",
        "DataSteward",
        "Auditor",
        "Analyst",
        "Operator",
        "SchemaAdmin",
        "SecurityAdmin",
        "PrivacyAdmin",
        "DataProtectionOfficer",
        "AiAgent",
        "McpCaller",
        "Developer",
    ];

    private static readonly string[] RemovedPolicyFieldNames =
    [
        "Approver",
        "PrivacyAdmin",
        "SchemaAdmin",
        "OperatorOrAbove",
        "DataStewardOrAdmin",
        "AuditorOrAbove",
        "GovernanceAuditRead",
        "ApproverRoles",
        "PrivacyAdminRoles",
        "SchemaAdminRoles",
        "OperatorOrAboveRoles",
        "DataStewardOrAdminRoles",
        "AuditorOrAboveRoles",
        "GovernanceAuditReadRoles",
    ];

    private static ServiceProvider BuildAuthorizationProvider()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthorization(GatewayPolicies.Configure);
        return services.BuildServiceProvider();
    }

    private static ClaimsPrincipal Principal(
        string scheme = "Bearer",
        params string[] roles)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, "S-1-5-21-TEST-USER"),
        };
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, scheme));
    }

    private static HttpContext HttpContextWithPrincipal(ClaimsPrincipal principal)
    {
        var context = new DefaultHttpContext
        {
            User = principal,
        };
        context.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal);
        return context;
    }

    [Fact]
    public async Task GatewayAdmin_only_through_canonical_policy()
    {
        foreach (var removedField in RemovedPolicyFieldNames)
        {
            typeof(GatewayPolicies).GetField(removedField, BindingFlags.Public | BindingFlags.Static)
                .ShouldBeNull($"Legacy GatewayPolicies field '{removedField}' must be removed.");
        }

        var roleArrayFields = typeof(GatewayPolicies)
            .GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.FieldType == typeof(string[]));

        foreach (var field in roleArrayFields)
        {
            var values = (string[])field.GetValue(null)!;
            values.ShouldNotContain("ClusterAdmin", $"GatewayPolicies.{field.Name} must not contain 'ClusterAdmin' string literal.");
            foreach (var legacy in LegacyRoleNames)
            {
                values.ShouldNotContain(legacy, $"GatewayPolicies.{field.Name} must not contain legacy role '{legacy}'.");
            }
        }

        await using var sp = BuildAuthorizationProvider();
        var authz = sp.GetRequiredService<IAuthorizationService>();

        var canonicalGatewayAdmin = Principal(scheme: "Bearer", roles: "GatewayAdmin");
        var aliasGatewayAdmin = Principal(scheme: "Bearer", roles: "ClusterAdmin");
        var forwardAuthGatewayAdmin = Principal(scheme: "ForwardAuth", roles: "GatewayAdmin");
        var prefixedGatewayAdmin = Principal(scheme: "Bearer", roles: "x:GatewayAdmin");

        (await authz.AuthorizeAsync(canonicalGatewayAdmin, null, GatewayPolicies.ItAdmin)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(canonicalGatewayAdmin, null, GatewayPolicies.AdminOnly)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(aliasGatewayAdmin, null, GatewayPolicies.ItAdmin)).Succeeded.ShouldBeTrue();

        // GatewayAdmin does NOT imply GovernanceAdmin, FilterAdmin, CallerAttribute*, or DataProduct*.
        (await authz.AuthorizeAsync(canonicalGatewayAdmin, null, GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(canonicalGatewayAdmin, null, GatewayPolicies.VirtualFilterWrite)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(canonicalGatewayAdmin, null, GatewayPolicies.VirtualFilterApprove)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(canonicalGatewayAdmin, null, GatewayPolicies.CallerAttributeApprove)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(canonicalGatewayAdmin, null, GatewayPolicies.ProductSync)).Succeeded.ShouldBeFalse();

        // Non-canonical GatewayAdmin (ForwardAuth or prefixed) is denied everywhere GatewayAdmin is gated.
        (await authz.AuthorizeAsync(forwardAuthGatewayAdmin, null, GatewayPolicies.ItAdmin)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(prefixedGatewayAdmin, null, GatewayPolicies.ItAdmin)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(prefixedGatewayAdmin, null, GatewayPolicies.AdminOnly)).Succeeded.ShouldBeFalse();
    }

    public static IEnumerable<object[]> LegacyRoleCases() =>
        LegacyRoleNames.Select(r => new object[] { r });

    [Theory]
    [MemberData(nameof(LegacyRoleCases))]
    public async Task Legacy_role_strings_satisfy_nothing(string legacyRole)
    {
        GatewayRoleExtensions.TryParseRole(legacyRole, out _).ShouldBeFalse($"TryParseRole('{legacyRole}') must return false.");

        await using var sp = BuildAuthorizationProvider();
        var authz = sp.GetRequiredService<IAuthorizationService>();

        var principal = Principal(scheme: "Bearer", roles: legacyRole);
        var httpContext = HttpContextWithPrincipal(principal);

        string[] policiesToDeny =
        [
            GatewayPolicies.ItAdmin,
            GatewayPolicies.GovernanceAdmin,
            GatewayPolicies.AdminOnly,
            GatewayPolicies.AuditRead,
            GatewayPolicies.SchemaPublisher,
            GatewayPolicies.McpCaller,
            GatewayPolicies.VirtualFilterRead,
            GatewayPolicies.VirtualFilterWrite,
            GatewayPolicies.VirtualFilterApprove,
            GatewayPolicies.CallerAttributeRead,
            GatewayPolicies.CallerAttributeApprove,
            GatewayPolicies.CallerAttributeSimulate,
            GatewayPolicies.ProductSync,
            GatewayPolicies.SunsettingRead,
            GatewayPolicies.SunsettingEvaluate,
            GatewayPolicies.ComplianceCertificateRead,
        ];

        foreach (var policy in policiesToDeny)
        {
            (await authz.AuthorizeAsync(principal, httpContext, policy)).Succeeded
                .ShouldBeFalse($"Legacy role '{legacyRole}' must be denied by policy '{policy}'.");
        }
    }

    [Fact]
    public async Task Consolidated_policies_enforce_role_boundaries()
    {
        await using var sp = BuildAuthorizationProvider();
        var authz = sp.GetRequiredService<IAuthorizationService>();

        // GovernanceAdmin satisfies GovernanceAdmin/AdminOnly/AuditRead, not ItAdmin.
        var govAdmin = Principal(scheme: "Bearer", roles: "GovernanceAdmin");
        (await authz.AuthorizeAsync(govAdmin, HttpContextWithPrincipal(govAdmin), GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(govAdmin, HttpContextWithPrincipal(govAdmin), GatewayPolicies.AdminOnly)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(govAdmin, HttpContextWithPrincipal(govAdmin), GatewayPolicies.AuditRead)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(govAdmin, HttpContextWithPrincipal(govAdmin), GatewayPolicies.ItAdmin)).Succeeded.ShouldBeFalse();

        // GatewayAdmin satisfies ItAdmin & AdminOnly & AuditRead (via SecurityAuditor implication), not GovernanceAdmin.
        var gatewayAdmin = Principal(scheme: "Bearer", roles: "GatewayAdmin");
        (await authz.AuthorizeAsync(gatewayAdmin, HttpContextWithPrincipal(gatewayAdmin), GatewayPolicies.ItAdmin)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(gatewayAdmin, HttpContextWithPrincipal(gatewayAdmin), GatewayPolicies.AdminOnly)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(gatewayAdmin, HttpContextWithPrincipal(gatewayAdmin), GatewayPolicies.AuditRead)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(gatewayAdmin, HttpContextWithPrincipal(gatewayAdmin), GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();

        // Prefixed role values grant nothing.
        foreach (var prefixed in new[] { "x:GovernanceAdmin", "x:GatewayAdmin", "x:TenantAdmin" })
        {
            var principal = Principal(scheme: "Bearer", roles: prefixed);
            foreach (var policy in new[] { GatewayPolicies.GovernanceAdmin, GatewayPolicies.AdminOnly, GatewayPolicies.AuditRead, GatewayPolicies.ItAdmin })
            {
                (await authz.AuthorizeAsync(principal, HttpContextWithPrincipal(principal), policy)).Succeeded.ShouldBeFalse($"{prefixed} must not satisfy {policy}.");
            }
        }

        // SecurityAuditor satisfies AuditRead, not GovernanceAdmin or ItAdmin.
        var auditor = Principal(scheme: "Bearer", roles: "SecurityAuditor");
        (await authz.AuthorizeAsync(auditor, HttpContextWithPrincipal(auditor), GatewayPolicies.AuditRead)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(auditor, HttpContextWithPrincipal(auditor), GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(auditor, HttpContextWithPrincipal(auditor), GatewayPolicies.ItAdmin)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(auditor, HttpContextWithPrincipal(auditor), GatewayPolicies.AdminOnly)).Succeeded.ShouldBeFalse();
    }

    private static DefaultHttpContext HandlerContext(ClaimsPrincipal principal, string query = "")
    {
        var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        var ctx = new DefaultHttpContext
        {
            User = principal,
            RequestServices = services,
        };
        if (!string.IsNullOrEmpty(query))
        {
            ctx.Request.QueryString = new QueryString(query);
        }

        ctx.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal);
        return ctx;
    }

    private static int StatusCodeOf(IResult result) =>
        result is IStatusCodeHttpResult sc && sc.StatusCode.HasValue
            ? sc.StatusCode.Value
            : StatusCodes.Status200OK;

    [Fact]
    public async Task Roles_match_route_policies_and_in_handler_checks()
    {
        await using var sp = BuildAuthorizationProvider();
        var authz = sp.GetRequiredService<IAuthorizationService>();
        var profileRepo = Substitute.For<IAccessProfileRepository>();
        profileRepo.GetAllProfilesAsync(Arg.Any<CancellationToken>()).Returns(Array.Empty<AccessProfile>());
        var applySvc = Substitute.For<IDeclarativeConsentApplyService>();
        var sunsetSvc = Substitute.For<ISchemaSunsettingService>();
        var tableRepo = Substitute.For<ITableMetadataRepository>();
        var consentRepo = Substitute.For<IConsentRepository>();
        var gdprSvc = Substitute.For<IGdprDisclosureReportService>();
        var pdfExporter = Substitute.For<IGdprAuditReportExporter>();
        bool capturedIsGovAdmin = false;
        gdprSvc.GetGdprDataDisclosureReportAsync(
                Arg.Any<TableIdentifier?>(),
                Arg.Any<Sid?>(),
                Arg.Any<int>(),
                Arg.Do<CallerSecurityContext?>(c => capturedIsGovAdmin = c?.IsGovernanceAdmin == true),
                Arg.Any<CancellationToken>())
            .Returns(new GdprDisclosureReport(
                null,
                "S-1-5-21-OTHER",
                DateTimeOffset.UtcNow,
                365,
                0,
                Array.Empty<GdprRecipientAccessRecord>(),
                Array.Empty<string>(),
                "0 active consents",
                false,
                "sha256:0",
                null));
        pdfExporter.ExportReportToPdf(Arg.Any<GdprDisclosureReport>())
            .Returns(new GdprAuditExportResult([1, 2, 3], "application/pdf", "report.pdf", null, DateTimeOffset.UtcNow));

        // 1. GovernanceAdmin passes both route policies and all GovernanceAdmin / AuditRead handlers.
        var govAdmin = Principal(scheme: "Bearer", roles: "GovernanceAdmin");
        var govCtx = HandlerContext(govAdmin, "?prune=invalid");
        foreach (var policy in new[]
        {
            GatewayPolicies.GovernanceAdmin,
            GatewayPolicies.AuditRead,
            GatewayPolicies.ComplianceCertificateRead,
            GatewayPolicies.SunsettingRead,
            GatewayPolicies.SunsettingEvaluate,
            GatewayPolicies.ProfileRead,
            GatewayPolicies.ProfileAdmin,
        })
        {
            (await authz.AuthorizeAsync(govAdmin, govCtx, policy)).Succeeded.ShouldBeTrue(policy);
        }

        GatewayPolicies.HasRequestRole(govCtx, GatewayRole.GovernanceAdmin).ShouldBeTrue();
        GatewayPolicies.HasAnyRequestRole(govCtx, [GatewayRole.GovernanceAdmin, GatewayRole.SecurityAuditor]).ShouldBeTrue();
        StatusCodeOf(await GovernanceEndpoints.ApplyConsentManifestAsync(govCtx, applySvc, CancellationToken.None)).ShouldBe(StatusCodes.Status400BadRequest);
        StatusCodeOf(await GovernanceEndpoints.DecideProfileAssignmentAsync(govCtx, "p1", Guid.NewGuid(), profileRepo, CancellationToken.None)).ShouldBe(StatusCodes.Status400BadRequest);
        StatusCodeOf(await GovernanceEndpoints.GetProfilesAsync(govCtx, profileRepo, CancellationToken.None)).ShouldBe(StatusCodes.Status200OK);
        StatusCodeOf(await GovernanceEndpoints.EvaluateSunsettingAsync(null, sunsetSvc, govCtx)).ShouldBe(StatusCodes.Status400BadRequest);
        StatusCodeOf(await GovernanceEndpoints.ExportGdprPdfAsync(null, null, null, "S-1-5-21-OTHER", null, gdprSvc, pdfExporter, govCtx, CancellationToken.None)).ShouldBe(StatusCodes.Status200OK);
        capturedIsGovAdmin.ShouldBeTrue();
        (await authz.AuthorizeAsync(govAdmin, govCtx, GatewayPolicies.GrantRecordVerify)).Succeeded.ShouldBeTrue();
        StatusCodeOf(await AdminWritePrivilegesEndpoints.GetAsync("", govCtx, Options.Create(new GatewayOptions()), tableRepo, consentRepo)).ShouldBe(StatusCodes.Status400BadRequest);
        ClassificationAdminEndpoints.BuildCaller(govCtx).IsGovernanceAdmin.ShouldBeTrue();
        DocEndpointAccess.BuildCaller(govCtx, "S-1-5-21-TEST-USER").IsGovernanceAdmin.ShouldBeTrue();
        ConsentApiEndpoints.ResolveCaller(govCtx).IsPrivReader.ShouldBeTrue();
        Autheris.Api.Security.GatewayPolicies.IsRequestApprover(govCtx).ShouldBeTrue();
        Autheris.Api.Security.GatewayPolicies.IsRequestGovernanceAdminOnly(govCtx).ShouldBeTrue();

        // 2. GatewayAdmin passes route policies and handlers for GatewayAdmin/AuditRead.
        var gatewayAdmin = Principal(scheme: "Bearer", roles: "GatewayAdmin");
        var gatewayAdminCtx = HandlerContext(gatewayAdmin);
        (await authz.AuthorizeAsync(gatewayAdmin, gatewayAdminCtx, GatewayPolicies.ItAdmin)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(gatewayAdmin, gatewayAdminCtx, GatewayPolicies.UsageAdmin)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(gatewayAdmin, gatewayAdminCtx, GatewayPolicies.ProfileAdmin)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(gatewayAdmin, gatewayAdminCtx, GatewayPolicies.AuditRead)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(gatewayAdmin, gatewayAdminCtx, GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();
        GatewayPolicies.HasAnyRequestRole(gatewayAdminCtx, GatewayPolicies.UsageAdminRoles).ShouldBeTrue();
        StatusCodeOf(await GovernanceEndpoints.GetProfilesAsync(gatewayAdminCtx, profileRepo, CancellationToken.None)).ShouldBe(StatusCodes.Status200OK);
        ConsentApiEndpoints.ResolveCaller(gatewayAdminCtx).IsPrivReader.ShouldBeTrue();

        // 3. SecurityAuditor passes AuditRead/ProfileRead/GrantRecord handlers.
        var auditor = Principal(scheme: "Bearer", roles: "SecurityAuditor");
        var auditorCtx = HandlerContext(auditor);
        (await authz.AuthorizeAsync(auditor, auditorCtx, GatewayPolicies.AuditRead)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(auditor, auditorCtx, GatewayPolicies.ProfileRead)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(auditor, auditorCtx, GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();
        StatusCodeOf(await GovernanceEndpoints.GetProfilesAsync(auditorCtx, profileRepo, CancellationToken.None)).ShouldBe(StatusCodes.Status200OK);
        (await authz.AuthorizeAsync(auditor, auditorCtx, GatewayPolicies.GrantRecordVerify)).Succeeded.ShouldBeTrue();
    }

    [Fact]
    public async Task GatewayAdmin_is_denied_on_governance_admin_only_handlers_and_forward_auth_gateway_admin_never_escalates()
    {
        var profileRepo = Substitute.For<IAccessProfileRepository>();
        var applySvc = Substitute.For<IDeclarativeConsentApplyService>();

        // Canonical GatewayAdmin does not satisfy GovernanceAdmin-only handlers.
        var gatewayAdmin = Principal(scheme: "Bearer", roles: "GatewayAdmin");
        var gatewayAdminCtx = HandlerContext(gatewayAdmin, "?prune=invalid");
        StatusCodeOf(await GovernanceEndpoints.DecideProfileAssignmentAsync(gatewayAdminCtx, "p1", Guid.NewGuid(), profileRepo, CancellationToken.None)).ShouldBe(StatusCodes.Status403Forbidden);
        StatusCodeOf(await GovernanceEndpoints.ApplyConsentManifestAsync(gatewayAdminCtx, applySvc, CancellationToken.None)).ShouldBe(StatusCodes.Status403Forbidden);

        // ForwardAuth GatewayAdmin never implies any role in GatewayPolicies.HasRole or HasAnyRole.
        var forwardAuth = Principal(scheme: GatewayAdminPolicy.ForwardAuthScheme, roles: "GatewayAdmin");
        var forwardCtx = HandlerContext(forwardAuth);

        GatewayRole[] deniedRoles =
        [
            GatewayRole.GatewayAdmin,
            GatewayRole.SecurityAuditor,
            GatewayRole.SchemaPublisher,
            GatewayRole.Consumer,
            GatewayRole.GovernanceAdmin,
        ];
        foreach (var role in deniedRoles)
        {
            GatewayPolicies.HasRole(forwardAuth, role).ShouldBeFalse();
            GatewayPolicies.HasRequestRole(forwardCtx, role).ShouldBeFalse();
        }

        GatewayPolicies.HasAnyRole(forwardAuth, deniedRoles).ShouldBeFalse();
        GatewayPolicies.HasAnyRequestRole(forwardCtx, deniedRoles).ShouldBeFalse();
        GatewayPolicies.HasAnyRole(forwardAuth, ["GatewayAdmin"]).ShouldBeFalse();
        GatewayPolicies.HasAnyRequestRole(forwardCtx, ["GatewayAdmin"]).ShouldBeFalse();
    }

    [Fact]
    public async Task GetDatasources_EndpointPolicy_IsAdminOnly_AndAllowsAdmins_WhileDenyingNonAdmins()
    {
        var discovery = Substitute.For<ICatalogDiscoveryService>();
        discovery.ListDatasourcesAsync(Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<CatalogDatasourceSummary>());

        var services = new ServiceCollection();
        services.AddRouting();
        services.AddLogging();
        services.AddProblemDetails();
        services.AddSingleton(discovery);
        services.AddSingleton(Options.Create(new GatewayOptions()));
        services.AddAuthorization(GatewayPolicies.Configure);
        await using var sp = services.BuildServiceProvider();

        var routes = new TestRouteBuilder(new PermissiveProvider(sp));
        routes.MapCatalogEndpoints();

        var datasourcesEndpoint = routes.DataSources
            .SelectMany(d => d.Endpoints)
            .OfType<RouteEndpoint>()
            .Single(e => e.RoutePattern.RawText == "/api/v1/catalog/datasources" &&
                         (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods.Contains(HttpMethods.Get) ?? false));

        var authorizeData = datasourcesEndpoint.Metadata.GetOrderedMetadata<IAuthorizeData>();
        authorizeData.Select(a => a.Policy).ShouldContain(GatewayPolicies.AdminOnly);
        authorizeData.Select(a => a.Policy).ShouldNotContain(GatewayPolicies.GovernanceAdmin);

        var authz = sp.GetRequiredService<IAuthorizationService>();
        var gatewayAdmin = Principal(scheme: "Bearer", roles: "GatewayAdmin");
        var govAdmin = Principal(scheme: "Bearer", roles: "GovernanceAdmin");
        var aliasAdmin = Principal(scheme: "Bearer", roles: "TenantAdmin");
        var consumer = Principal(scheme: "Bearer", roles: "Consumer");
        var auditor = Principal(scheme: "Bearer", roles: "SecurityAuditor");
        var forwardGatewayAdmin = Principal(scheme: GatewayAdminPolicy.ForwardAuthScheme, roles: "GatewayAdmin");

        (await authz.AuthorizeAsync(gatewayAdmin, HttpContextWithPrincipal(gatewayAdmin), GatewayPolicies.AdminOnly)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(govAdmin, HttpContextWithPrincipal(govAdmin), GatewayPolicies.AdminOnly)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(aliasAdmin, HttpContextWithPrincipal(aliasAdmin), GatewayPolicies.AdminOnly)).Succeeded.ShouldBeTrue();
        (await authz.AuthorizeAsync(consumer, HttpContextWithPrincipal(consumer), GatewayPolicies.AdminOnly)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(auditor, HttpContextWithPrincipal(auditor), GatewayPolicies.AdminOnly)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(forwardGatewayAdmin, HttpContextWithPrincipal(forwardGatewayAdmin), GatewayPolicies.AdminOnly)).Succeeded.ShouldBeFalse();

        // Execute the endpoint delegate directly: a caller without a SID has no scope (403); administrators are served.
        DefaultHttpContext BuildEndpointContext(ClaimsPrincipal user)
        {
            var ctx = new DefaultHttpContext
            {
                User = user,
                RequestServices = sp
            };
            ctx.Response.Body = new System.IO.MemoryStream();
            return ctx;
        }

        var noSidCtx = BuildEndpointContext(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "GovernanceAdmin")], "Bearer")));
        await datasourcesEndpoint.RequestDelegate!(noSidCtx);
        noSidCtx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);

        var validGovAdminCtx = BuildEndpointContext(govAdmin);
        await datasourcesEndpoint.RequestDelegate!(validGovAdminCtx);
        validGovAdminCtx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);

        var gatewayAdminCtx = BuildEndpointContext(gatewayAdmin);
        await datasourcesEndpoint.RequestDelegate!(gatewayAdminCtx);
        gatewayAdminCtx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    private sealed class PermissiveProvider(IServiceProvider inner) : IServiceProvider, IServiceProviderIsService
    {
        public object? GetService(Type serviceType) =>
            serviceType == typeof(IServiceProviderIsService) ? this : inner.GetService(serviceType);

        public bool IsService(Type serviceType) => serviceType.IsInterface || inner.GetService(serviceType) != null;

        public bool IsKeyedService(Type serviceType, object? serviceKey) => false;
    }

    private sealed class TestRouteBuilder(IServiceProvider serviceProvider) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider { get; } = serviceProvider;

        public ICollection<EndpointDataSource> DataSources { get; } = [];

        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task GrantRecordVerify_Is_Union_Of_GrantVerify_And_AuditRead_Only()
    {
        // SEC-1622-10
        await using var sp = BuildAuthorizationProvider();
        var authz = sp.GetRequiredService<IAuthorizationService>();

        var auditor = Principal(scheme: "Bearer", roles: "SecurityAuditor");
        var govAdmin = Principal(scheme: "Bearer", roles: "GovernanceAdmin");
        var consumer = Principal(scheme: "Bearer", roles: "Consumer");
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity());

        foreach (var allowed in new[] { auditor, govAdmin })
        {
            var ctx = HttpContextWithPrincipal(allowed);
            (await authz.AuthorizeAsync(allowed, ctx, GatewayPolicies.AuditRead)).Succeeded.ShouldBeTrue();
            (await authz.AuthorizeAsync(allowed, ctx, GatewayPolicies.GrantRecordVerify)).Succeeded.ShouldBeTrue();
        }

        // Everything GrantVerify admits is admitted, and nothing beyond the union.
        var consumerCtx = HttpContextWithPrincipal(consumer);
        var grantVerify = (await authz.AuthorizeAsync(consumer, consumerCtx, GatewayPolicies.GrantVerify)).Succeeded;
        var auditRead = (await authz.AuthorizeAsync(consumer, consumerCtx, GatewayPolicies.AuditRead)).Succeeded;
        (await authz.AuthorizeAsync(consumer, consumerCtx, GatewayPolicies.GrantRecordVerify)).Succeeded.ShouldBe(grantVerify || auditRead);
        (await authz.AuthorizeAsync(consumer, consumerCtx, GatewayPolicies.GrantRecordVerify)).Succeeded.ShouldBeFalse();

        (await authz.AuthorizeAsync(anonymous, HttpContextWithPrincipal(anonymous), GatewayPolicies.GrantRecordVerify)).Succeeded.ShouldBeFalse();
    }
}
