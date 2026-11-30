namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Identity;
using Autheris.Application.Identity.Validators;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options.Security;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.ConsentRequests;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ConsentReviewerRoleTests
{
    private const string TenantA = "tenant-a";
    private const string TenantB = "tenant-b";
    private static readonly Sid AliceSid = new("S-1-5-21-500-1010");
    private static readonly Sid BobSid = new("S-1-5-21-500-1020");
    private static readonly TableIdentifier OrdersTable = new("pg", "public", "orders");

    public enum TokenMode
    {
        Full,
        ReadOnly,
        ConsentOnly
    }

    private static ClaimsPrincipal BuildPerson(
        Sid userSid,
        TokenMode mode,
        string tenantId = TenantA,
        bool includeRole = true,
        GatewayRole[]? allowedGatewayRoles = null)
    {
        var principal = ConsentApiTestHarness.BuildPrincipal(
            mode: "user",
            tenantId: tenantId,
            subjectOrClient: userSid.Value,
            roles: includeRole ? [nameof(GatewayRole.ConsentReviewer)] : null,
            scopes: mode == TokenMode.ConsentOnly ? ["data.access.review"] : mode == TokenMode.ReadOnly ? ["Agent.Read"] : ["Data.ReadWrite"]);

        var identity = (ClaimsIdentity)principal.Identity!;
        if (mode == TokenMode.ConsentOnly)
        {
            TokenAccessScope.MarkConsentOnly(identity);
        }
        else if (mode == TokenMode.ReadOnly)
        {
            TokenAccessScope.MarkReadOnly(identity);
        }

        if (allowedGatewayRoles is not null)
        {
            identity.AddClaim(RoleResolutionClaims.CreateAllowedGatewayRolesClaim(allowedGatewayRoles));
        }

        return principal;
    }

    private static ConsentRequest SeedUserRequest(ConsentApiTestHarness harness, Sid requesterSid, string tenantId = TenantA)
    {
        var req = new ConsentRequest
        {
            Id = Guid.NewGuid(),
            TableId = Guid.NewGuid(),
            TableIdentifier = OrdersTable,
            RequesterSid = requesterSid,
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = requesterSid.Value,
            BusinessJustification = "Quarterly governance audit check",
            Status = "PENDING",
            RequestedAt = ConsentApiTestHarness.FixedNow,
            RequestedValidFrom = ConsentApiTestHarness.FixedNow,
            RequestedValidTo = ConsentApiTestHarness.FixedNow.AddDays(30),
            UpdatedAt = ConsentApiTestHarness.FixedNow,
            TenantId = new TenantId(tenantId),
            WorkflowMode = ConsentWorkflowMode.Internal,
            Version = 1,
            RequestKind = ConsentRequestKind.Data,
            GrantKind = PermissionGrantKind.Data
        };
        harness.Store.Requests.Add(req);
        return req;
    }

    private static Consent SeedUserGrant(ConsentApiTestHarness harness, Sid granteeSid, string tenantId = TenantA)
    {
        var consent = new Consent
        {
            Id = Guid.NewGuid(),
            TableId = Guid.NewGuid(),
            TableIdentifier = OrdersTable,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = granteeSid,
            ValidFrom = ConsentApiTestHarness.FixedNow.AddDays(-1),
            ValidTo = ConsentApiTestHarness.FixedNow.AddDays(30),
            IsRevoked = false,
            TenantId = new TenantId(tenantId),
            GrantKind = PermissionGrantKind.Data
        };
        harness.Store.Consents.Add(consent);
        return consent;
    }

    private static HashSet<Guid> ReadIds(ExecutedEndpointResponse response)
    {
        response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        return response.ReadJson()
            .GetProperty("items")
            .EnumerateArray()
            .Select(static item => item.GetProperty("id").GetGuid())
            .ToHashSet();
    }

    [Fact]
    public async Task ConsentOnlyToken_WithConsentReviewer_ReadsAllTenantRequestsAndGrants_AndRespectsTenantIsolation()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var aliceReq = SeedUserRequest(harness, AliceSid, TenantA);
        var bobReq = SeedUserRequest(harness, BobSid, TenantA);
        var foreignReq = SeedUserRequest(harness, BobSid, TenantB);

        var aliceGrant = SeedUserGrant(harness, AliceSid, TenantA);
        var bobGrant = SeedUserGrant(harness, BobSid, TenantA);
        var foreignGrant = SeedUserGrant(harness, BobSid, TenantB);

        var reviewer = BuildPerson(AliceSid, TokenMode.ConsentOnly);

        var requestIds = ReadIds(await harness.ListRequestsAsync(reviewer));
        requestIds.ShouldBe([aliceReq.Id, bobReq.Id], ignoreOrder: true);
        requestIds.ShouldNotContain(foreignReq.Id);

        (await harness.GetRequestByIdAsync(reviewer, bobReq.Id)).StatusCode.ShouldBe(StatusCodes.Status200OK);
        (await harness.GetRequestByIdAsync(reviewer, foreignReq.Id)).StatusCode.ShouldBe(StatusCodes.Status404NotFound);

        var grantIds = ReadIds(await harness.ListGrantsAsync(reviewer));
        grantIds.ShouldBe([aliceGrant.Id, bobGrant.Id], ignoreOrder: true);
        grantIds.ShouldNotContain(foreignGrant.Id);

        (await harness.GetGrantByIdAsync(reviewer, bobGrant.Id)).StatusCode.ShouldBe(StatusCodes.Status200OK);
        (await harness.GetGrantByIdAsync(reviewer, foreignGrant.Id)).StatusCode.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task ConsentOnlyToken_WithConsentReviewer_CannotDecideRevokeAdminAuditMcpOrReadOtherContainers()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var bobReq = SeedUserRequest(harness, BobSid, TenantA);
        var bobGrant = SeedUserGrant(harness, BobSid, TenantA);
        var reviewer = BuildPerson(AliceSid, TokenMode.ConsentOnly);

        (await harness.AuthorizeAsync(reviewer, GatewayPolicies.AdminOnly)).Succeeded.ShouldBeFalse();
        (await harness.AuthorizeAsync(reviewer, GatewayPolicies.AuditRead)).Succeeded.ShouldBeFalse();
        (await harness.AuthorizeAsync(reviewer, GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();
        (await harness.AuthorizeAsync(reviewer, GatewayPolicies.McpCaller)).Succeeded.ShouldBeFalse();

        var caps = new GovernanceCapabilities();
        caps.IsGovernance(reviewer, new TenantId(TenantA)).ShouldBeFalse();

        // Non-owner ConsentReviewer cannot decide Bob's request or revoke Bob's grant.
        var decideResp = await harness.DecideAsync(reviewer, bobReq.Id, "approve", "idem-rev-1", ifMatch: "\"r1\"", expectedVersion: 1);
        decideResp.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);

        var revokeResp = await harness.RevokeGrantAsync(reviewer, bobGrant.Id, "Unauthorized cleanup", "idem-rev-2");
        revokeResp.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);

        // Non-owner ConsentReviewer gets 404 on another domain's container grant overview.
        var domainId = Guid.NewGuid();
        var ownerGroup = new Sid("group:S-1-5-21-SALES-OWNERS");
        var domains = NullFake.Create<IGovernanceDomainRepository>((m, _) =>
            m.Name == nameof(IGovernanceDomainRepository.GetAsync)
                ? Task.FromResult<GovernanceDomain?>(new GovernanceDomain(domainId, new TenantId(TenantA), "Sales", null, null, ownerGroup, ProtectionClass.Confidential, CatalogVisibilityMode.Open, false, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch))
                : NullFake.UseDefault);
        var containerCaps = new GovernanceCapabilities(domainRepository: domains);
        var approvals = NullFake.Create<IConsentApprovalRepository>((m, _) =>
            m.Name == nameof(IConsentApprovalRepository.QueryTenantConsentRequestsAsync)
                ? Task.FromResult(new ConsentRequestPage([], null))
                : NullFake.UseDefault);
        var consents = NullFake.Create<IConsentRepository>((m, _) =>
            m.Name == nameof(IConsentRepository.GetConsentPageAsync)
                ? Task.FromResult(new ConsentPage([], null))
                : NullFake.UseDefault);
        var inbox = new PermissionInboxService(approvals, consents, new ApproverResolver(domains), new ApproverEligibility(containerCaps), new SeparationOfDutiesService(), containerCaps, domains);
        var ctx = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
            User = reviewer,
            Response = { Body = new MemoryStream() }
        };
        var result = await ConsentApiEndpoints.GetContainerGrantsAsync("domain", domainId, ctx, inbox);
        await result.ExecuteAsync(ctx);
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Theory]
    [InlineData(TokenMode.ReadOnly)]
    [InlineData(TokenMode.Full)]
    public async Task NonConsentOnlyToken_WithConsentReviewer_RemainsScopedToOwnRequestsAndGrants_WithNoMcpOrAuditAccess(TokenMode mode)
    {
        await using var harness = ConsentApiTestHarness.Create();
        var aliceReq = SeedUserRequest(harness, AliceSid, TenantA);
        var bobReq = SeedUserRequest(harness, BobSid, TenantA);
        var aliceGrant = SeedUserGrant(harness, AliceSid, TenantA);
        var bobGrant = SeedUserGrant(harness, BobSid, TenantA);

        var caller = BuildPerson(AliceSid, mode);

        ReadIds(await harness.ListRequestsAsync(caller)).ShouldBe([aliceReq.Id]);
        (await harness.GetRequestByIdAsync(caller, bobReq.Id)).StatusCode.ShouldBe(StatusCodes.Status404NotFound);

        ReadIds(await harness.ListGrantsAsync(caller)).ShouldBe([aliceGrant.Id]);
        (await harness.GetGrantByIdAsync(caller, bobGrant.Id)).StatusCode.ShouldBe(StatusCodes.Status404NotFound);

        (await harness.AuthorizeAsync(caller, GatewayPolicies.McpCaller)).Succeeded.ShouldBeFalse();
        (await harness.AuthorizeAsync(caller, GatewayPolicies.AuditRead)).Succeeded.ShouldBeFalse();
    }

    [Fact]
    public void ServicePrincipal_WithConsentReviewerAndConsentOnlyClaim_IsNotPrivilegedConsentReader()
    {
        var spPrincipal = ConsentApiTestHarness.BuildAppPrincipal(TenantA, "observer-client", ExternalApiPermissions.ConsentRead, nameof(GatewayRole.ConsentReviewer));
        TokenAccessScope.MarkConsentOnly((ClaimsIdentity)spPrincipal.Identity!);

        var ctx = new DefaultHttpContext { User = spPrincipal };
        var (_, _, _, isServicePrincipal, _, isPrivReader) = ConsentApiEndpoints.ResolveCaller(ctx);

        isServicePrincipal.ShouldBeTrue();
        isPrivReader.ShouldBeFalse();
    }

    [Fact]
    public async Task ConsentOnlyToken_WithConsentReviewerOutsideRealmAllowedGatewayRoles_IsIgnored()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var aliceReq = SeedUserRequest(harness, AliceSid, TenantA);
        var bobReq = SeedUserRequest(harness, BobSid, TenantA);

        var reviewer = BuildPerson(AliceSid, TokenMode.ConsentOnly, allowedGatewayRoles: [GatewayRole.Consumer]);

        ReadIds(await harness.ListRequestsAsync(reviewer)).ShouldBe([aliceReq.Id]);
        (await harness.GetRequestByIdAsync(reviewer, bobReq.Id)).StatusCode.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Fact]
    public void StartupValidation_And_RealmRegistry_AcceptConsentReviewerInAllowedGatewayRoles()
    {
        var validator = new IdentityRealmOptionsValidator();
        var options = new IdentityRealmsOptions
        {
            Realms =
            {
                ["workforce"] = new IdentityRealmConfigOptions
                {
                    Kind = IdentityRealmKind.EntraWorkforce,
                    FixedTenantId = TenantA,
                    GroupSource = RealmGroupSource.Resolver,
                    Issuers = ["https://login.microsoftonline.com/tenant/v2.0"],
                    AllowedGatewayRoles = ["ConsentReviewer"]
                }
            }
        };

        validator.Validate(null, options).Succeeded.ShouldBeTrue();

        var subjectOptions = new IdentityRealmsOptions
        {
            Realms =
            {
                ["workload"] = new IdentityRealmConfigOptions
                {
                    Kind = IdentityRealmKind.GenericOidc,
                    FixedTenantId = TenantA,
                    GroupSource = RealmGroupSource.Resolver,
                    ResolverChain = ["subject-roles"],
                    UserKeyClaim = "sub",
                    Issuers = ["https://issuer.example"],
                    Audiences = ["autheris"],
                    AllowedGatewayRoles = ["ConsentReviewer"],
                    SubjectRoles = [new SubjectRoleMapping { Subject = "reviewer-app", Roles = ["ConsentReviewer"] }]
                }
            }
        };

        new SubjectRoleOptionsValidator().Validate(null, subjectOptions).Succeeded.ShouldBeTrue();
        SubjectRoleMapper.TryParseRoleName("ConsentReviewer", out var parsed).ShouldBeTrue();
        parsed.ShouldBe(GatewayRole.ConsentReviewer);
    }
}
