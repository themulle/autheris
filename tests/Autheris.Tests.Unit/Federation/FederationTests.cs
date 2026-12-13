namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Federation.Interfaces;
using Autheris.Application.Federation.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Federation;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class FederationTests
{
    [Fact]
    public async Task SubgraphContextPropagation_AppliesHeaders_WhenEnabled()
    {
        var options = Options.Create(new GatewayOptions
        {
            Federation = new FederationOptions
            {
                Enabled = true,
                EnableZeroTrustContextForwarding = true,
                SigningKey = "test-federation-signing-key-32bytes!!",
                SubjectHeaderName = "X-Gateway-Subject",
                TenantHeaderName = "X-Tenant-ID",
                RolesHeaderName = "X-Gateway-Roles"
            }
        });

        var service = new SubgraphContextPropagationService(options, NullLogger<SubgraphContextPropagationService>.Instance);
        var request = new HttpRequestMessage(HttpMethod.Post, "https://subgraph.corp.internal.example.org/graphql");

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER-123"),
            new Claim(ClaimTypes.Role, "FinanceUser"),
            new Claim(ClaimTypes.Role, "Auditor")
        ], "TestAuth"));

        await service.ApplySecurityHeadersAsync(request, "FinanceSubgraph", principal, "tenant-alpha");

        request.Headers.Contains("X-Gateway-Subject").ShouldBeTrue();
        request.Headers.GetValues("X-Gateway-Subject").ShouldContain("S-1-5-21-USER-123");

        request.Headers.Contains("X-Tenant-ID").ShouldBeTrue();
        request.Headers.GetValues("X-Tenant-ID").ShouldContain("tenant-alpha");

        request.Headers.Contains("X-Gateway-Roles").ShouldBeTrue();
        var rolesVal = string.Join(",", request.Headers.GetValues("X-Gateway-Roles"));
        rolesVal.ShouldContain("FinanceUser");
        rolesVal.ShouldContain("Auditor");

        request.Headers.Contains("X-Correlation-ID").ShouldBeTrue();
    }

    [Fact]
    public async Task SubgraphContextPropagation_BlocksRestrictedIp_SSRF()
    {
        var options = Options.Create(new GatewayOptions
        {
            Federation = new FederationOptions { Enabled = true }
        });

        var service = new SubgraphContextPropagationService(options, NullLogger<SubgraphContextPropagationService>.Instance);
        var request = new HttpRequestMessage(HttpMethod.Post, "http://127.0.0.1:5000/graphql");

        await Should.ThrowAsync<SecurityException>(async () =>
        {
            await service.ApplySecurityHeadersAsync(request, "LocalExploit", null, null);
        });
    }

    [Fact]
    public async Task SubgraphResultMasker_MasksSensitiveFields_Recursively()
    {
        var maskingProvider = new ColumnMaskingProvider();
        var options = Options.Create(new GatewayOptions
        {
            Federation = new FederationOptions
            {
                Enabled = true,
                EnableResultMasking = true
            }
        });

        var masker = new SubgraphResultMasker(maskingProvider, options, NullLogger<SubgraphResultMasker>.Instance);

        var rawData = new Dictionary<string, object?>
        {
            ["id"] = "CUST-99",
            ["userEmail"] = "alice@company.com",
            ["customerIban"] = "DE89 3704 0044 0532 0130 00",
            ["phoneNumber"] = "+49 170 1234567",
            ["salary"] = "95000",
            ["nested"] = new Dictionary<string, object?>
            {
                ["contactEmail"] = "bob@partner.org",
                ["diagnosis"] = "Hypertension"
            },
            ["items"] = new List<object?>
            {
                new Dictionary<string, object?>
                {
                    ["accountEmail"] = "charlie@web.de"
                }
            }
        };

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.Role, "StandardReader")
        ], "Test"));

        var masked = await masker.MaskResultDataAsync(rawData, principal, null) as IReadOnlyDictionary<string, object?>;
        masked.ShouldNotBeNull();

        masked["id"].ShouldBe("CUST-99");
        masked["userEmail"]!.ToString()!.ShouldBe("***@***"); // MASK_EMAIL matches the SQL mask (WP-ARC-B-04)
        masked["customerIban"]!.ToString()!.ShouldBe("****"); // MASK_IBAN matches the SQL mask (WP-ARC-B-04)
        masked["phoneNumber"]!.ToString()!.ShouldContain("***");
        masked["salary"]!.ToString()!.ShouldBe("[REDACTED]");

        var nested = masked["nested"] as IReadOnlyDictionary<string, object?>;
        nested.ShouldNotBeNull();
        nested["contactEmail"]!.ToString().ShouldBe("***@***");
        nested["diagnosis"]!.ToString().ShouldBe("[REDACTED]");

        var items = masked["items"] as List<object?>;
        items.ShouldNotBeNull();
        var item0 = items[0] as IReadOnlyDictionary<string, object?>;
        item0.ShouldNotBeNull();
        item0["accountEmail"]!.ToString().ShouldBe("***@***");
    }

    [Fact]
    [Trait("Category", "Security")]
    public Task SubgraphResultMasker_masks_classified_field_for_ClusterAdmin() => AssertAdminRoleIsMaskedLikeConsumerAsync("ClusterAdmin");

    [Fact]
    [Trait("Category", "Security")]
    public Task SubgraphResultMasker_masks_classified_field_for_GovernanceAdmin() => AssertAdminRoleIsMaskedLikeConsumerAsync("GovernanceAdmin");

    private static async Task AssertAdminRoleIsMaskedLikeConsumerAsync(string role)
    {
        var masker = new SubgraphResultMasker(
            new ColumnMaskingProvider(),
            Options.Create(new GatewayOptions { Federation = new FederationOptions { Enabled = true, EnableResultMasking = true } }),
            NullLogger<SubgraphResultMasker>.Instance);

        var rawData = new Dictionary<string, object?> { ["email"] = "admin@corp.local", ["salary"] = "150000" };
        var admin = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, role), new Claim(ClaimTypes.PrimarySid, "S-1-ADMIN")], "Test"));
        var consumer = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "Consumer"), new Claim(ClaimTypes.PrimarySid, "S-1-USER")], "Test"));

        var adminResult = await masker.MaskResultDataAsync(rawData, admin, null) as IReadOnlyDictionary<string, object?>;
        var consumerResult = await masker.MaskResultDataAsync(rawData, consumer, null) as IReadOnlyDictionary<string, object?>;

        adminResult.ShouldNotBeNull();
        consumerResult.ShouldNotBeNull();
        adminResult["email"].ShouldBe("***@***");
        adminResult["salary"].ShouldNotBe("150000");
        adminResult["email"].ShouldBe(consumerResult["email"]);
        adminResult["salary"].ShouldBe(consumerResult["salary"]);
    }

    [Fact]
    public async Task SubgraphSecurityDelegatingHandler_AppliesSecurityContext_AndForwardsBearer()
    {
        var propagationService = Substitute.For<ISubgraphContextPropagationService>();
        var httpContextAccessor = Substitute.For<IHttpContextAccessor>();

        var httpContext = new DefaultHttpContext();
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-TEST")], "Bearer"));
        httpContext.User = principal;
        httpContext.Items["TenantId"] = "tenant-xyz";
        httpContext.Request.Headers["Authorization"] = "Bearer test-jwt-token-123";
        httpContextAccessor.HttpContext.Returns(httpContext);

        var fedOptions = Options.Create(new GatewayOptions
        {
            Federation = new FederationOptions
            {
                ForwardAuthorizationBearer = true
            }
        });

        var innerHandler = new TestHttpMessageHandler();
        var handler = new SubgraphSecurityDelegatingHandler(
            "InventorySubgraph",
            propagationService,
            httpContextAccessor,
            NullLogger<SubgraphSecurityDelegatingHandler>.Instance,
            fedOptions)
        {
            InnerHandler = innerHandler
        };

        using var client = new HttpClient(handler);
        var request = new HttpRequestMessage(HttpMethod.Post, "https://93.184.216.34/graphql"); // SEC I-1: unresolvable hosts fail closed, so use a public IP literal

        await client.SendAsync(request, CancellationToken.None);

        await propagationService.Received(1).ApplySecurityHeadersAsync(
            Arg.Any<HttpRequestMessage>(),
            "InventorySubgraph",
            principal,
            "tenant-xyz",
            Arg.Any<CancellationToken>());

        innerHandler.LastRequest.ShouldNotBeNull();
        innerHandler.LastRequest.Headers.Authorization.ShouldNotBeNull();
        innerHandler.LastRequest.Headers.Authorization.Parameter.ShouldBe("test-jwt-token-123");
    }

    [Fact]
    public async Task AddFusionFederationServices_BindsSeparateHandlerPerNamedSubgraphClient()
    {
        var options = new GatewayOptions
        {
            Insecure = new InsecureGettingStartedOptions { danger_allow_insecure_transport = true },
            Federation = new FederationOptions
            {
                Enabled = true,
                EnableZeroTrustContextForwarding = false,
                ForwardAuthorizationBearer = false,
                Subgraphs =
                [
                    new SubgraphEndpointOptions
                    {
                        Name = "alpha",
                        Url = "https://alpha.internal/graphql",
                        ForwardClientBearerToken = true
                    },
                    new SubgraphEndpointOptions
                    {
                        Name = "beta",
                        Url = "https://beta.internal/graphql",
                        ForwardClientBearerToken = false
                    }
                ]
            }
        };

        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers["Authorization"] = "Bearer secret-client-jwt";

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(Options.Create(options));
        services.AddSingleton<IHttpContextAccessor>(new HttpContextAccessor { HttpContext = httpContext });
        services.AddFusionFederationServices(options);

        var captureAlpha = new TestHttpMessageHandler();
        var captureBeta = new TestHttpMessageHandler();
        services.Configure<HttpClientFactoryOptions>("alpha", o =>
            o.HttpMessageHandlerBuilderActions.Add(b => b.PrimaryHandler = captureAlpha));
        services.Configure<HttpClientFactoryOptions>("beta", o =>
            o.HttpMessageHandlerBuilderActions.Add(b => b.PrimaryHandler = captureBeta));

        await using var sp = services.BuildServiceProvider();
        var factory = sp.GetRequiredService<IHttpClientFactory>();

        using var alphaClient = factory.CreateClient("alpha");
        using var betaClient = factory.CreateClient("beta");

        await alphaClient.PostAsync("/graphql", new StringContent("{}"));
        await betaClient.PostAsync("/graphql", new StringContent("{}"));

        // Alpha (ForwardClientBearerToken = true) must preserve its own config even though beta was registered last.
        captureAlpha.LastRequest.ShouldNotBeNull();
        captureAlpha.LastRequest.Headers.Authorization.ShouldNotBeNull();
        captureAlpha.LastRequest.Headers.Authorization.Parameter.ShouldBe("secret-client-jwt");

        captureBeta.LastRequest.ShouldNotBeNull();
        captureBeta.LastRequest.Headers.Authorization.ShouldBeNull();
    }

    private sealed class TestHttpMessageHandler : HttpMessageHandler
    {
        public HttpRequestMessage? LastRequest { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequest = request;
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent("{\"data\":{}}")
            });
        }
    }
}
