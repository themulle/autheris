namespace Autheris.Tests.Unit.Policy.Pdp;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Tests.Unit.Products;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Procedures;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.ConsentRequests;
using Autheris.Tests.Unit.Persistence.DialectSql;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1420: Owner decision Option A on active owner grants (Finding 1), OAuth2 forced-refresh backoff/cooldown
/// (Finding 2), domain-bound runtime secret resolution (Finding 3), expires_in cap (Finding 4), race-free lock &amp;
/// bounded backoff tracking (Finding 5), deterministic includeGroups truncation (Finding 7), and SQL Server
/// upsert/insert concurrency hardening (Finding 8).
/// </summary>
[Trait("Category", "Security")]
public sealed class Issue1420OwnerGrantAndOAuth2SecurityTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly Sid OwnerUserSid = new("S-1-5-21-1001-2002-3003-20");
    private static readonly Sid OtherUserSid = new("S-1-5-21-1001-2002-3003-30");
    private static readonly Sid OwnerGroupSid = new("S-1-5-21-1001-2002-3003-512");
    private static readonly DateTimeOffset T0 = new(2026, 12, 3, 2, 0, 0, TimeSpan.Zero);

    [Fact]
    [Trait("Category", "Security")]
    public async Task OwnerGrant_OnSecretClassTable_AllowsClearPii_KeepsCredentialsMasked_WhileNonOwnerGetsMask()
    {
        var clock = new FakeTimeProvider(T0);
        var tableId = Guid.NewGuid();
        var table = CreateSecretCustomersTable(tableId);

        // Active owner grant for OwnerGroupSid.
        var ownerConsent = new Consent
        {
            Id = Guid.NewGuid(),
            TableId = tableId,
            TableIdentifier = table.Identifier,
            TenantId = TenantA,
            Effect = ConsentEffect.Allow,
            GrantSource = ConsentGrantSource.Owner,
            GrantKind = PermissionGrantKind.Data,
            GranteeType = GranteeType.Group,
            GranteeSid = OwnerGroupSid,
            ValidFrom = T0.AddMinutes(-1),
            ValidTo = OwnerGrantSynchronizer.OwnerGrantValidTo
        };

        // Non-owner regular data grant without unmask grant.
        var nonOwnerConsent = new Consent
        {
            Id = Guid.NewGuid(),
            TableId = tableId,
            TableIdentifier = table.Identifier,
            TenantId = TenantA,
            Effect = ConsentEffect.Allow,
            GrantSource = ConsentGrantSource.ConsentRequest,
            GrantKind = PermissionGrantKind.Data,
            GranteeType = GranteeType.User,
            GranteeSid = OtherUserSid,
            ValidFrom = T0.AddMinutes(-1),
            ValidTo = T0.AddDays(30),
            ColumnRules =
            [
                new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "email", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "api_secret", AccessLevel = ColumnAccessLevel.Clear }
            ]
        };

        var consents = new InMemoryConsentRepository(ownerConsent, nonOwnerConsent);

        var protection = new EffectiveProtection(
            new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
            OwnerGroupSid,
            ProtectionClass.Secret,
            ProtectionClass.Secret,
            TableMaskCategory: null,
            new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = new(ProtectionClass.Secret, null),
                ["email"] = new(ProtectionClass.Secret, ClassificationScopes.PiiCode),
                ["api_secret"] = new(ProtectionClass.Secret, ClassificationScopes.CredentialsCode)
            },
            CatalogVisibilityMode.OnRequest);

        var policy = new TableAccessPolicy(
            consents,
            new ConsentResolutionService(),
            new InMemoryConsentCacheService(),
            new GatewayOptions(),
            NullMandatoryRowFilterResolver.Instance,
            timeProvider: clock);

        var ownerQuery = CreateAccessQuery(OwnerUserSid, [OwnerGroupSid], table, protection);
        var ownerDecision = await policy.DecideAsync(ownerQuery, CancellationToken.None);
        ownerDecision.IsAllowed.ShouldBeTrue();
        ownerDecision.Grants.ShouldContain(g => g.Source == GrantSourceKind.Owner);
        ownerDecision.GetEffectiveColumnAccess("id", table).ShouldBe(ColumnAccessLevel.Clear);
        ownerDecision.GetEffectiveColumnAccess("email", table).ShouldBe(ColumnAccessLevel.Clear);
        ownerDecision.GetEffectiveColumnAccess("api_secret", table).ShouldBe(ColumnAccessLevel.Mask);

        var nonOwnerQuery = CreateAccessQuery(OtherUserSid, [], table, protection);
        var nonOwnerDecision = await policy.DecideAsync(nonOwnerQuery, CancellationToken.None);
        nonOwnerDecision.IsAllowed.ShouldBeTrue();
        nonOwnerDecision.GetEffectiveColumnAccess("email", table).ShouldBe(ColumnAccessLevel.Mask);
        nonOwnerDecision.GetEffectiveColumnAccess("api_secret", table).ShouldBe(ColumnAccessLevel.Mask);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OwnerGrant_OnPiiMaskedDataProduct_AllowsClearAccess_WhileNonOwnerGetsMask()
    {
        var clock = new FakeTimeProvider(T0);
        var products = new InMemoryDataProductRepository();
        var productObj = ProductSource.ObjectOf(TenantA, "sales", "customers_view");

        var product = new DataProduct(
            Id: Guid.NewGuid(),
            Tenant: TenantA,
            Schema: "sales",
            Name: "customers_view",
            Kind: DataProductKind.View,
            Definition: "SELECT id, email FROM crm.public.customers",
            DefinitionHash: "hash1",
            BaseObjects: [],
            Columns:
            [
                new DataProductColumn("id", "nvarchar", ProductColumnClass.NonPii, [], null, null),
                new DataProductColumn("email", "nvarchar", ProductColumnClass.PiiMasked, [], null, null)
            ],
            CreatedBy: OwnerUserSid,
            Authority: ProductCreatorAuthority.DataProductAdmin,
            Status: DataProductStatus.Active,
            ManagedBy: null,
            Load: LoadSettings.Default,
            Limits: ProductLimits.Default,
            Description: null,
            OwnerGroupSid: OwnerGroupSid,
            Version: 1,
            CreatedAt: T0,
            UpdatedAt: T0);
        await products.CreateProductAsync(
            product,
            new DataProductVersion(product.Id, 1, "hash1", product.Definition, OwnerUserSid, ProductCreatorAuthority.DataProductAdmin, T0));

        var productMeta = new TableMetadata
        {
            Identifier = productObj,
            OwnerTenantId = TenantA.Value,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = productObj.Domain,
                SchemaName = productObj.Schema,
                TableName = productObj.TableName,
                IsActive = true
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "nvarchar" },
                new TableColumn { ColumnName = "email", DataType = "nvarchar" }
            ]
        };

        var consents = new InMemoryConsentRepository(
            new Consent
            {
                Id = Guid.NewGuid(),
                TableId = productMeta.Table.Id,
                TableIdentifier = productObj,
                TenantId = TenantA,
                Effect = ConsentEffect.Allow,
                GrantSource = ConsentGrantSource.Owner,
                GrantKind = PermissionGrantKind.Data,
                GranteeType = GranteeType.Group,
                GranteeSid = OwnerGroupSid,
                ValidFrom = T0.AddMinutes(-1),
                ValidTo = OwnerGrantSynchronizer.OwnerGrantValidTo
            },
            new Consent
            {
                Id = Guid.NewGuid(),
                TableId = productMeta.Table.Id,
                TableIdentifier = productObj,
                TenantId = TenantA,
                Effect = ConsentEffect.Allow,
                GrantSource = ConsentGrantSource.ConsentRequest,
                GrantKind = PermissionGrantKind.Data,
                GranteeType = GranteeType.User,
                GranteeSid = OtherUserSid,
                ValidFrom = T0.AddMinutes(-1),
                ValidTo = T0.AddDays(30),
                ColumnRules =
                [
                    new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                    new ConsentColumnRule { ColumnName = "email", AccessLevel = ColumnAccessLevel.Clear }
                ]
            });

        var pdp = new AccessDecisionPoint(
            Options.Create(new GatewayOptions()),
            resolutionService: new ConsentResolutionService(),
            consentRepository: consents,
            cacheService: new InMemoryConsentCacheService(),
            mandatoryFilters: NullMandatoryRowFilterResolver.Instance,
            timeProvider: clock,
            productRepository: products);

        var ownerCtx = BuildSecurityContext(OwnerUserSid, [OwnerGroupSid]);
        var ownerDecision = await pdp.DecideAsync(new AccessRequest(ownerCtx, productMeta, AccessOperation.Read, AccessTransport.Rest));
        ownerDecision.IsAllowed.ShouldBeTrue();
        ownerDecision.Grants.ShouldContain(g => g.Source == GrantSourceKind.Owner);
        ownerDecision.GetEffectiveColumnAccess("email", productMeta).ShouldBe(ColumnAccessLevel.Clear);

        var nonOwnerCtx = BuildSecurityContext(OtherUserSid, []);
        var nonOwnerDecision = await pdp.DecideAsync(new AccessRequest(nonOwnerCtx, productMeta, AccessOperation.Read, AccessTransport.Rest));
        nonOwnerDecision.IsAllowed.ShouldBeTrue();
        nonOwnerDecision.GetEffectiveColumnAccess("email", productMeta).ShouldBe(ColumnAccessLevel.Mask);
    }

    [Fact]
    public async Task OAuth2_ForceRefresh_RespectsFailureBackoff_AndEnforcesFiveSecondCooldownOnContinuous401s()
    {
        var clock = new AdjustableClock(T0);
        var secrets = new LocalSecretProvider { ["datasource:ext:tenant-a:orders:oauth2"] = "top-secret-client-val" };
        int failCalls = 0;

        var failingHandler = new StubHttpHandler((_, _) =>
        {
            Interlocked.Increment(ref failCalls);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest)
            {
                Content = new StringContent("""{"error":"invalid_client"}""", Encoding.UTF8, "application/json")
            });
        });

        using var failingProvider = CreateOAuthProvider(failingHandler, secrets, clock);
        var descriptor = CreateOAuth2Descriptor("datasource:ext:tenant-a:orders:oauth2");

        await Should.ThrowAsync<HttpOAuth2TokenException>(() =>
            failingProvider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: false, requiredDomain: "ext"));
        failCalls.ShouldBe(1);

        // Even with forceRefresh=true, immediate calls are rejected by backoff without calling the IdP or extending the backoff delay.
        for (var i = 0; i < 10; i++)
        {
            var backoffEx = await Should.ThrowAsync<HttpOAuth2TokenException>(() =>
                failingProvider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: true, requiredDomain: "ext"));
            backoffEx.Message.ShouldContain("backoff");
        }
        failCalls.ShouldBe(1);

        // Advance past the initial 1s backoff (proving those 10 rejected forceRefresh calls did not escalate ConsecutiveFailures to 10 -> 30s).
        clock.Advance(TimeSpan.FromSeconds(2));
        await Should.ThrowAsync<HttpOAuth2TokenException>(() =>
            failingProvider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: true, requiredDomain: "ext"));
        failCalls.ShouldBe(2);

        // Cooldown scenario: upstream API always returns 401 while IdP returns 200.
        int okTokenCalls = 0;
        int apiCalls = 0;
        var okTokenHandler = new StubHttpHandler((_, _) =>
        {
            var n = Interlocked.Increment(ref okTokenCalls);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($$"""{"access_token":"tok-{{n}}","expires_in":300,"token_type":"Bearer"}""", Encoding.UTF8, "application/json")
            });
        });
        var always401Handler = new StubHttpHandler((_, _) =>
        {
            Interlocked.Increment(ref apiCalls);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
        });

        var factory = new LocalHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = okTokenHandler,
            [DeclarativeHttpDataSourceExecutor.HttpClientName] = always401Handler
        });
        using var okProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OAuth2EgressOptions()),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

        var executor = new DeclarativeHttpDataSourceExecutor(
            factory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            secrets,
            environment: new TestHostEnvironment("Development"),
            oauth2TokenProvider: okProvider);

        var meta = CreateHttpMetadata("ext", descriptor);
        var execCtx = CreateHttpContext("ext", meta);

        // Cold request acquires tok-1, first 401 forces refresh to tok-2; next 19 consecutive 401s hit the 5s cooldown without hammering IdP.
        for (var i = 0; i < 20; i++)
        {
            await Should.ThrowAsync<HttpRequestException>(() => executor.ExecuteAsync(execCtx));
        }

        okTokenCalls.ShouldBe(2);
        apiCalls.ShouldBe(40);

        // Advancing 6 seconds passes cooldown, allowing one more refresh.
        clock.Advance(TimeSpan.FromSeconds(6));
        await Should.ThrowAsync<HttpRequestException>(() => executor.ExecuteAsync(execCtx));
        okTokenCalls.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RuntimeSecretResolution_RejectsCrossDomainSecretRef_WithZeroSecretReads()
    {
        var clock = new AdjustableClock(T0);
        var secrets = new LocalSecretProvider
        {
            ["datasource:otherdomain:tenant-a:secret"] = "stolen-secret"
        };
        int tokenCalls = 0;
        var tokenHandler = new StubHttpHandler((_, _) =>
        {
            Interlocked.Increment(ref tokenCalls);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });
        var apiHandler = new StubHttpHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));

        var factory = new LocalHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler,
            [DeclarativeHttpDataSourceExecutor.HttpClientName] = apiHandler
        });

        using var provider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OAuth2EgressOptions()),
            environment: new TestHostEnvironment("Development"),
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

        var oauthDesc = CreateOAuth2Descriptor("datasource:otherdomain:tenant-a:secret");
        await Should.ThrowAsync<SecurityException>(() =>
            provider.GetAccessTokenAsync(oauthDesc, "tenant-a", forceRefresh: false, requiredDomain: "crm"));

        var executor = new DeclarativeHttpDataSourceExecutor(
            factory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            secrets,
            environment: new TestHostEnvironment("Development"),
            oauth2TokenProvider: provider);

        var apiKeyDesc = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.partner.example",
            PathTemplate = "/v1/items",
            AuthMode = HttpAuthMode.StaticApiKey,
            ApiKeyHeaderName = "X-Api-Key",
            ApiKeySecretName = "datasource:otherdomain:tenant-a:secret"
        };

        await Should.ThrowAsync<SecurityException>(() =>
            executor.ExecuteAsync(CreateHttpContext("crm", CreateHttpMetadata("crm", apiKeyDesc))));

        await Should.ThrowAsync<SecurityException>(() =>
            executor.ExecuteAsync(CreateHttpContext("crm", CreateHttpMetadata("crm", oauthDesc))));

        secrets.RequestedKeys.ShouldBeEmpty();
        tokenCalls.ShouldBe(0);
    }

    [Fact]
    public async Task OAuth2_ExpiresIn_ClampedTo24Hours_AndConcurrentLockCleanupSafeAcross1100FailingKeys()
    {
        var clock = new AdjustableClock(T0);
        var secrets = new LocalSecretProvider { ["datasource:ext:s1"] = "secret-val" };
        int calls = 0;

        var handler = new StubHttpHandler((req, _) =>
        {
            var n = Interlocked.Increment(ref calls);
            if (req.RequestUri!.AbsolutePath.EndsWith("/fail", StringComparison.Ordinal))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($$"""{"access_token":"tok-{{n}}","expires_in":2147483647,"token_type":"Bearer"}""", Encoding.UTF8, "application/json")
            });
        });

        using var provider = CreateOAuthProvider(handler, secrets, clock);
        var descriptor = CreateOAuth2Descriptor("datasource:ext:s1");

        var first = await provider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: false, requiredDomain: "ext");
        first.ShouldBe("tok-1");

        // Still cached at +23h (< 24h - skew).
        clock.Advance(TimeSpan.FromHours(23));
        (await provider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: false, requiredDomain: "ext")).ShouldBe("tok-1");

        // Expired after 24h despite int.MaxValue expires_in (~68 years unclamped).
        clock.Advance(TimeSpan.FromHours(1).Add(TimeSpan.FromSeconds(1)));
        (await provider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: false, requiredDomain: "ext")).ShouldBe("tok-2");

        // Concurrently exercise >1,100 distinct keys to verify bounded _backoffs & race-free KeyLock release without crashes.
        var parallelTasks = Enumerable.Range(0, 1_100).Select(async i =>
        {
            var d = new HttpEndpointDescriptor
            {
                Id = Guid.NewGuid(),
                Name = $"ep-{i}",
                BaseUrl = "https://api.partner.example",
                PathTemplate = "/v1/items",
                AuthMode = HttpAuthMode.OAuth2ClientCredentials,
                ApiKeySecretName = "datasource:ext:s1",
                OAuth2 = new HttpOAuth2Config("https://idp.partner.example/oauth2/fail", "gw", null, HttpOAuth2ClientAuthMethod.ClientSecretBasic)
            };
            await Should.ThrowAsync<HttpOAuth2TokenException>(() =>
                provider.GetAccessTokenAsync(d, "tenant-a", forceRefresh: false, requiredDomain: "ext"));
        });
        await Task.WhenAll(parallelTasks);
    }

    private static HttpOAuth2TokenProvider CreateOAuthProvider(
        HttpMessageHandler handler,
        IKeyVaultSecretProvider secrets,
        TimeProvider clock) =>
        new(
            new LocalHttpClientFactory(new Dictionary<string, HttpMessageHandler> { [HttpOAuth2TokenProvider.HttpClientName] = handler }),
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OAuth2EgressOptions()),
            environment: new TestHostEnvironment("Development"),
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

    private static GatewayOptions OAuth2EgressOptions() => new()
    {
        Egress = new OutboundEgressOptions
        {
            TrustedInternalHosts = ["idp.partner.example"],
            TrustedIntegrations = [EgressIntegrations.OAuth2TokenEndpoints]
        }
    };

    private static HttpEndpointDescriptor CreateOAuth2Descriptor(string secretRef) => new()
    {
        Id = Guid.NewGuid(),
        Name = "orders-api",
        BaseUrl = "https://api.partner.example",
        PathTemplate = "/v1/orders",
        Method = "GET",
        AuthMode = HttpAuthMode.OAuth2ClientCredentials,
        ApiKeyHeaderName = "Authorization",
        ApiKeySecretName = secretRef,
        OAuth2 = new HttpOAuth2Config("https://idp.partner.example/oauth2/token", "gw-client", "read", HttpOAuth2ClientAuthMethod.ClientSecretBasic)
    };

    private static TableMetadata CreateHttpMetadata(string domain, HttpEndpointDescriptor descriptor) => new()
    {
        Identifier = new TableIdentifier(domain, "api", "orders"),
        Table = new Table
        {
            SourceName = domain,
            SchemaName = "api",
            TableName = "orders",
            DataSourceType = DataSourceType.HttpDeclarative,
            HttpEndpoint = descriptor
        }
    };

    private static DataSourceExecutionContext CreateHttpContext(string domain, TableMetadata metadata)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("sid", "S-1-5-21-1000"),
            new Claim("tid", TenantA.Value)
        ], "TestAuth"));
        return new DataSourceExecutionContext(
            domain,
            metadata,
            principal,
            TableAccessDecision.Allowed(metadata.Identifier, new Dictionary<string, ColumnAccessLevel>()),
            new Dictionary<string, object?>(),
            ["id"],
            null,
            0,
            100,
            TenantA);
    }

    private static TableMetadata CreateSecretCustomersTable(Guid tableId)
    {
        var cols = new List<TableColumn>
        {
            new() { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "id", DataType = "nvarchar" },
            new() { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "email", DataType = "nvarchar" },
            new() { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "api_secret", DataType = "nvarchar" }
        };
        var byName = cols.ToDictionary(c => c.ColumnName, c => c.Id, StringComparer.OrdinalIgnoreCase);
        return new TableMetadata
        {
            Identifier = new TableIdentifier("crm", "public", "customers"),
            OwnerTenantId = TenantA.Value,
            Table = new Table { Id = tableId, SourceName = "crm", SchemaName = "public", TableName = "customers", IsActive = true },
            Columns = cols,
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
            {
                ["email"] = [new ColumnClassification { TableColumnId = byName["email"].ToString("D"), Code = ClassificationScopes.PiiCode, Source = "MANUAL" }],
                ["api_secret"] = [new ColumnClassification { TableColumnId = byName["api_secret"].ToString("D"), Code = ClassificationScopes.CredentialsCode, Source = "MANUAL" }]
            }
        };
    }

    private static SecurityPrincipalContext BuildSecurityContext(Sid sid, IEnumerable<Sid> groups)
    {
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, sid.Value), new("tenant_id", TenantA.Value) };
        foreach (var g in groups)
        {
            claims.Add(IdentityClaimIssuers.CreateGroupSidClaim(g.Value));
        }

        var principal = PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer")));
        return SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: TenantA) with
        {
            GroupSids = groups.ToHashSet(),
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
    }

    private static TableAccessQuery CreateAccessQuery(Sid userSid, IEnumerable<Sid> groups, TableMetadata meta, EffectiveProtection protection)
    {
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, userSid.Value), new("tenant_id", TenantA.Value) };
        foreach (var g in groups)
        {
            claims.Add(IdentityClaimIssuers.CreateGroupSidClaim(g.Value));
        }

        var principal = PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer")));
        return new TableAccessQuery(
            userSid,
            TenantA,
            groups.ToHashSet(),
            new HashSet<string>(),
            meta,
            principal.Claims,
            Principal: principal,
            Protection: protection);
    }

    private sealed class AdjustableClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }

    private sealed class LocalHttpClientFactory(Dictionary<string, HttpMessageHandler> handlers) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) =>
            handlers.TryGetValue(name, out var h)
                ? new HttpClient(h, disposeHandler: false)
                : new HttpClient(new StubHttpHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError))));
    }

    private sealed class LocalSecretProvider : Dictionary<string, string>, IKeyVaultSecretProvider
    {
        public List<string> RequestedKeys { get; } = [];
        public byte[] GetSecretBytes(string secretName)
        {
            RequestedKeys.Add(secretName);
            return TryGetValue(secretName, out var val) ? Encoding.UTF8.GetBytes(val) : [];
        }
        public void SetSecret(string secretName, byte[] value) => this[secretName] = Encoding.UTF8.GetString(value);
        public bool DeleteSecret(string secretName) => Remove(secretName);
    }

    private sealed class TestHostEnvironment(string envName) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = envName;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = "/";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }
}
