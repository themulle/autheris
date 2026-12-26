namespace Autheris.Tests.Unit.Identity;

using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Threading.Tasks;
using System.Linq;
using System.Threading;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Identity;
using Autheris.Domain.Identity;
using Autheris.Domain.Common;
using Autheris.Tests.Unit.Security;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class JwtSocketTokenValidatorTests
{
    private readonly SymmetricSecurityKey _signingKey = new(Encoding.UTF8.GetBytes("a-very-secret-test-key-of-at-least-256-bits-length!"));

    private static IIdentityRealmRegistry Registry(RealmGroupSource groupSource = RealmGroupSource.None)
    {
        var realm = new IdentityRealm(
            "test-realm",
            IdentityRealmKind.EntraWorkforce,
            groupSource: groupSource);
        return new Autheris.Tests.Unit.Security.FakeIdentityRealmRegistry(realm);
    }

    private (JwtSocketTokenValidator Validator, IHostEnvironment Env) CreateValidator(
        bool isDev = false,
        bool enableTestAuth = false,
        IIdentityPipeline? pipeline = null,
        AuthenticationOptions? authentication = null,
        GenericOidcSchemeMap? realms = null,
        JwtBearerOptions? bearer = null)
    {
        var jwtOptions = bearer ?? new JwtBearerOptions
        {
            TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = _signingKey,
                ValidateIssuer = false,
                ValidateAudience = false,
                ValidateLifetime = false
            }
        };

        var jwtOptionsMonitor = new Autheris.Tests.Unit.Security.FakeOptionsMonitor<JwtBearerOptions>(jwtOptions);

        var gatewayOptions = Options.Create(new GatewayOptions
        {
            Authentication = authentication ?? new AuthenticationOptions
            {
                EnableTestAuthHandler = enableTestAuth
            }
        });

        var env = new Autheris.Tests.Unit.Security.FakeHostEnvironment(isDev ? Environments.Development : Environments.Production);

        var validator = new JwtSocketTokenValidator(
            jwtOptionsMonitor,
            gatewayOptions,
            env,
            NullLogger<JwtSocketTokenValidator>.Instance,
            new Autheris.Tests.Unit.Security.FakeIdentitySubjectResolver(),
            pipeline ?? TestIdentityPipeline.Create(Registry(), options: gatewayOptions.Value),
            Autheris.Domain.Security.RestrictedScopePolicy.Default,
            realms ?? new GenericOidcSchemeMap());

        return (validator, env);
    }

    private string GenerateToken(string sub, SecurityKey? key = null, string? issuer = null, params Claim[] extra)
    {
        var keyToUse = key ?? _signingKey;
        var tokenHandler = new JwtSecurityTokenHandler();
        var descriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(
            [
                new Claim(ClaimTypes.NameIdentifier, sub),
                new Claim("sub", sub),
                .. extra
            ]),
            Issuer = issuer,
            SigningCredentials = new SigningCredentials(keyToUse, SecurityAlgorithms.HmacSha256Signature)
        };
        var token = tokenHandler.CreateToken(descriptor);
        return tokenHandler.WriteToken(token);
    }

    [Fact]
    public async Task ValidateTokenAsync_WithValidSignature_ReturnsValidPrincipal()
    {
        var (validator, _) = CreateValidator(isDev: false);
        var token = GenerateToken("user-alice");

        var (isValid, principal) = await validator.ValidateTokenAsync(token);

        isValid.ShouldBeTrue();
        principal.ShouldNotBeNull();
        principal.FindFirst("sub")?.Value.ShouldBe("user-alice");
    }

    [Fact]
    public async Task ValidateTokenAsync_WithForgedSignature_Fails()
    {
        var (validator, _) = CreateValidator(isDev: false);
        var forgedKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("an-entirely-different-secret-key-32-chars-long!"));
        var token = GenerateToken("user-alice", forgedKey);

        var (isValid, principal) = await validator.ValidateTokenAsync(token);

        isValid.ShouldBeFalse();
        principal.ShouldBeNull();
    }

    [Fact]
    public async Task ValidateTokenAsync_WithPrivilegedSid_IsRejected()
    {
        var (validator, _) = CreateValidator(isDev: false);
        var token = GenerateToken("S-1-5-32-544"); // Builtin Administrators

        var (isValid, principal) = await validator.ValidateTokenAsync(token);

        isValid.ShouldBeFalse();
        principal.ShouldBeNull();
    }

    [Fact]
    public async Task ValidateTokenAsync_EmptyOrWhitespaceToken_ReturnsInvalid()
    {
        var (validator, _) = CreateValidator(isDev: false);

        var (isValid, principal) = await validator.ValidateTokenAsync("");

        isValid.ShouldBeFalse();
        principal.ShouldBeNull();
    }

    [Fact]
    public async Task ValidateTokenAsync_InNonDev_WithoutSigningKeys_FailsClosed()
    {
        var jwtOptions = new JwtBearerOptions
        {
            TokenValidationParameters = new TokenValidationParameters()
        };

        var jwtOptionsMonitor = new Autheris.Tests.Unit.Security.FakeOptionsMonitor<JwtBearerOptions>(jwtOptions);

        var gatewayOptions = Options.Create(new GatewayOptions());
        var env = new Autheris.Tests.Unit.Security.FakeHostEnvironment(Environments.Production);

        var validator = new JwtSocketTokenValidator(
            jwtOptionsMonitor,
            gatewayOptions,
            env,
            NullLogger<JwtSocketTokenValidator>.Instance,
            new Autheris.Tests.Unit.Security.FakeIdentitySubjectResolver(),
            TestIdentityPipeline.Create(Registry()),
            Autheris.Domain.Security.RestrictedScopePolicy.Default,
            new Autheris.Api.Security.GenericOidcSchemeMap());

        var token = GenerateToken("user-bob");

        var (isValid, principal) = await validator.ValidateTokenAsync(token);

        isValid.ShouldBeFalse();
        principal.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Websocket_validator_requires_policy_and_pipeline_dependencies()
    {
        var ctor = typeof(JwtSocketTokenValidator).GetConstructors().Single();
        ctor.GetParameters().ShouldAllBe(p => !p.HasDefaultValue);
        ctor.GetParameters().Select(p => p.ParameterType).ShouldContain(typeof(IIdentitySubjectResolver));
        ctor.GetParameters().Select(p => p.ParameterType).ShouldContain(typeof(IIdentityPipeline));
        ctor.GetParameters().Select(p => p.ParameterType).ShouldContain(typeof(Autheris.Domain.Security.IRestrictedScopePolicy));

        var monitor = new Autheris.Tests.Unit.Security.FakeOptionsMonitor<JwtBearerOptions>(new JwtBearerOptions());
        var env = new Autheris.Tests.Unit.Security.FakeHostEnvironment();
        Should.Throw<ArgumentNullException>(() => new JwtSocketTokenValidator(monitor, Options.Create(new GatewayOptions()), env,
            NullLogger<JwtSocketTokenValidator>.Instance, null!, new Autheris.Tests.Unit.Security.FakeIdentityPipeline(), Autheris.Domain.Security.RestrictedScopePolicy.Default, new Autheris.Api.Security.GenericOidcSchemeMap()));
        Should.Throw<ArgumentNullException>(() => new JwtSocketTokenValidator(monitor, Options.Create(new GatewayOptions()), env,
            NullLogger<JwtSocketTokenValidator>.Instance, new Autheris.Tests.Unit.Security.FakeIdentitySubjectResolver(), null!, Autheris.Domain.Security.RestrictedScopePolicy.Default, new Autheris.Api.Security.GenericOidcSchemeMap()));
        Should.Throw<ArgumentNullException>(() => new JwtSocketTokenValidator(monitor, Options.Create(new GatewayOptions()), env,
            NullLogger<JwtSocketTokenValidator>.Instance, new Autheris.Tests.Unit.Security.FakeIdentitySubjectResolver(), new Autheris.Tests.Unit.Security.FakeIdentityPipeline(), null!, new Autheris.Api.Security.GenericOidcSchemeMap()));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Agent.Read", true)]
    [InlineData("Agent.Read Data.Write", false)]
    public async Task Websocket_realm_token_uses_the_key_resolver_and_scope_policy_of_its_realm(string scopes, bool readOnly)
    {
        const string issuer = "https://kubernetes.example.com";
        var scheme = GenericOidcSchemeMap.SchemeName("workload");
        var realms = new GenericOidcSchemeMap();
        realms.Add(issuer, scheme);
        realms.AddRealm(scheme, new Autheris.Domain.Options.Security.IdentityRealmConfigOptions { Kind = IdentityRealmKind.GenericOidc, ReadOnlyScopes = ["Agent.Read"] });
        var bearer = new JwtBearerOptions
        {
            TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = issuer,
                ValidateAudience = false,
                ValidateLifetime = false,
                IssuerSigningKeyResolver = (_, _, _, _) => [_signingKey]
            }
        };
        var (validator, _) = CreateValidator(realms: realms, bearer: bearer);

        var (isValid, principal) = await validator.ValidateTokenAsync(GenerateToken("job-1", issuer: issuer, extra: new Claim("scope", scopes)));

        isValid.ShouldBeTrue();
        principal!.IsReadOnly().ShouldBe(readOnly);
        var forged = GenerateToken("job-1", new SymmetricSecurityKey(Encoding.UTF8.GetBytes("an-entirely-different-secret-key-32-chars-long!")), issuer);
        (await validator.ValidateTokenAsync(forged)).IsValid.ShouldBeFalse();
    }

    /// <summary>A scope member that holds nothing still says that the token carries scopes.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("""{"sub":"job-1"}""", false)]
    [InlineData("""{"sub":"job-1","scp":[]}""", true)]
    [InlineData("""{"sub":"job-1","scope":null}""", true)]
    [InlineData("""{"sub":"job-1","scope":""}""", true)]
    [InlineData("""{"sub":"job-1","scope":{"value":"Sql.Write"}}""", true)]
    [InlineData("""{"sub":"job-1","scope":["openid","Sql.Write"]}""", false)]
    public async Task Websocket_token_with_an_empty_scope_member_lacks_the_write_scope(string payload, bool lacksWriteScope)
    {
        var (validator, _) = CreateValidator();
        var token = new Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }
            .CreateToken(payload, new SigningCredentials(_signingKey, SecurityAlgorithms.HmacSha256));

        var (isValid, principal) = await validator.ValidateTokenAsync(token);

        isValid.ShouldBeTrue();
        principal.LacksWriteScope().ShouldBe(lacksWriteScope);
    }

    private static AuthenticationOptions EntraAndAdfs() => new()
    {
        EntraId = new EntraIdAuthOptions { Enabled = true, TenantId = "tid-1", ClientId = "api-client" },
        Adfs = new AdfsAuthOptions { Enabled = true, Authority = "https://adfs.example.com/adfs", AllowedClientIds = ["adfs-client"] }
    };

    [Fact]
    [Trait("Category", "Security")]
    public async Task Websocket_selects_entra_policy_by_issuer()
    {
        var (validator, _) = CreateValidator(authentication: EntraAndAdfs());

        // An Entra-issued token without azp/appid is not an access token for the Entra policy.
        var (isValid, _) = await validator.ValidateTokenAsync(GenerateToken("user-1", issuer: "https://login.microsoftonline.com/tid-1/v2.0"));

        isValid.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Websocket_adfs_token_is_not_checked_against_entra_policy()
    {
        var (validator, _) = CreateValidator(authentication: EntraAndAdfs());

        // The same shape (no azp, no scopes) passes the AD FS policy when the client is on the AD FS allowlist.
        var (isValid, principal) = await validator.ValidateTokenAsync(
            GenerateToken("user-1", issuer: "https://adfs.example.com/adfs", extra: new Claim("appid", "adfs-client")));

        isValid.ShouldBeTrue();
        principal.ShouldNotBeNull();

        var (unlisted, _) = await validator.ValidateTokenAsync(
            GenerateToken("user-1", issuer: "https://adfs.example.com/adfs", extra: new Claim("appid", "other-client")));
        unlisted.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Websocket_closes_when_group_resolution_degrades()
    {
        // A token realm whose groups claim carries a value that is not a canonical SID resolves Degraded: the connection is refused.
        var options = new GatewayOptions();
        var validator = CreateValidator(pipeline: TestIdentityPipeline.Create(Registry(RealmGroupSource.Token), options: options)).Validator;

        var (isValid, principal) = await validator.ValidateTokenAsync(GenerateToken("user-1", extra: new Claim("groups", "not-a-sid")));

        isValid.ShouldBeFalse();
        principal.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Websocket_pipeline_exception_rejects_token()
    {
        var pipeline = new Autheris.Tests.Unit.Security.FakeIdentityPipeline
        {
            Handler = (_, _, _, _) => throw new InvalidOperationException("provider offline")
        };
        var (validator, _) = CreateValidator(pipeline: pipeline);

        var (isValid, principal) = await validator.ValidateTokenAsync(GenerateToken("user-1"));

        isValid.ShouldBeFalse();
        principal.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Websocket_entra_token_enforces_client_allowlist()
    {
        var auth = new AuthenticationOptions
        {
            EntraId = new EntraIdAuthOptions
            {
                Enabled = true,
                TenantId = "tid-1",
                ClientId = "api-client",
                AllowedClientIds = ["entra-allowed-client"]
            }
        };
        var (validator, _) = CreateValidator(authentication: auth);
        const string entraIssuer = "https://login.microsoftonline.com/tid-1/v2.0";

        var (unlistedAzp, _) = await validator.ValidateTokenAsync(
            GenerateToken("user-1", issuer: entraIssuer, extra: [new Claim("azp", "unlisted-client"), new Claim("scp", "access_as_user")]));
        unlistedAzp.ShouldBeFalse();

        var (unlistedAppIdOnly, _) = await validator.ValidateTokenAsync(
            GenerateToken("user-1", issuer: entraIssuer, extra: [new Claim("appid", "unlisted-v1-client"), new Claim("scp", "access_as_user")]));
        unlistedAppIdOnly.ShouldBeFalse();

        var (allowedAzp, allowedPrincipal) = await validator.ValidateTokenAsync(
            GenerateToken("user-1", issuer: entraIssuer, extra: [new Claim("azp", "entra-allowed-client"), new Claim("scp", "access_as_user")]));
        allowedAzp.ShouldBeTrue();
        allowedPrincipal.ShouldNotBeNull();
    }
}
