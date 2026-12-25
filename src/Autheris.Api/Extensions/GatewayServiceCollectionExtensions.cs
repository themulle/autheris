using System;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System.ComponentModel.DataAnnotations;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Api.Hosting;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Federation;
using Autheris.GraphQL.Types;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Health;
using Autheris.Infrastructure.Idempotency;
using Autheris.Infrastructure.Messaging;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.RateLimiting;
using Autheris.Infrastructure.Security;
using Autheris.Api.Security;
using Autheris.Application.Plugins;
using Autheris.Application.Governance;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Lineage;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Runtime.ResourceGroups;
using Autheris.Application.Observability;
using Autheris.Application.OData.Interfaces;
using Autheris.Application.OData.Services;
using Autheris.Infrastructure.Lineage;
using Autheris.Infrastructure.Plugins;
using Autheris.Domain.Diagnostics;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Infrastructure.Serialization;
using Autheris.Application.State.Caching.Services;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Streaming.Services;
using Autheris.Infrastructure.Streaming;
using Autheris.GraphQL.Subscriptions;
using Autheris.Application.Extensibility;
using Autheris.Application.Extensibility.Interceptors;
using Autheris.Application.Sql;
using Autheris.Application.Common.Serialization;
using System.Net.Http;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Trace;
using OpenTelemetry.Metrics;
using StackExchange.Redis;
using HotChocolate.Execution.Configuration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Autheris.Api.Configuration.Validation;

namespace Autheris.Api.Extensions;

public static partial class GatewayServiceCollectionExtensions
{
    public static IServiceCollection AddGatewayInfrastructure(
        this IServiceCollection services,
        GatewayOptions gatewayOptions,
        IHostEnvironment? environment = null,
        IConfiguration? configuration = null)
    {
        // explicit argument first, then a registered instance (unit callers), else null: the table cache stays off.
        // A factory registration is never invoked and no provider is built here.
        var hostConfiguration = configuration
            ?? (services.FirstOrDefault(d => d.ServiceType == typeof(IConfiguration))?.ImplementationInstance as IConfiguration);
        services.TryAddSingleton<IConfiguration>(static _ => new ConfigurationBuilder().Build());
        var hostEnv = environment ?? (services.FirstOrDefault(d => d.ServiceType == typeof(IHostEnvironment))?.ImplementationInstance as IHostEnvironment);

        // must stay the first hosted service so the governance schema is migrated before anything else starts.
        services.AddAutherisGovernanceMigrations();
        services.AddAutherisEvents(gatewayOptions);
        services.AddAutherisStorage(gatewayOptions, hostEnv);
        services.AddAutherisProvisioning();
        services.AddAutherisHealth();
        services.AddAutherisGovernance(gatewayOptions, hostEnv, hostConfiguration);

        // the governed table cache (and with it the data product loading) exists only where it is enabled
        if (IsTableCacheEnabled(hostConfiguration))
        {
            services.AddGovernedTableCache(hostConfiguration!);
        }

        services.AddAutherisSecurity(gatewayOptions, hostEnv);
        services.AddAutherisSqlEngine(gatewayOptions);
        services.AddAutherisExecution(gatewayOptions, hostEnv);
        services.AddAutherisDataApi();
        services.AddAutherisMcp(gatewayOptions);
        services.AddAutherisStartupWarmup();
        services.AddAutherisCore(gatewayOptions, hostEnv);

        return services;
    }

    public static IServiceCollection AddGatewayModules(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment,
        GatewayOptions gatewayOptions,
        ILoggerFactory? bootstrapLoggerFactory = null)
    {
        services.AddSingleton<Autheris.Modules.Abstractions.IModuleRequestContext, ModuleRequestContext>();
        var hostContext = new ModuleHostContext(TimeProvider.System, ModuleLoader.ResolveHostVersion());
        var logger = bootstrapLoggerFactory?.CreateLogger<ModuleLoader>();
        var loader = new ModuleLoader(logger: logger, ownerUidProbe: ModuleLoader.PlatformOwnerUidProbe);
        var moduleLoadResult = loader.LoadAndConfigureServices(services, configuration, environment, hostContext);
        Autheris.Api.Configuration.UnknownGatewayKeyGuard.ThrowIfUnknownKeys(
            configuration,
            moduleLoadResult,
            Autheris.Api.Configuration.GatewayConfigurationSchema.EnforcedModuleSections);
        ThrowIfWebhookSubscriptionsWithoutEventsModule(gatewayOptions, moduleLoadResult);
        return services;
    }
    /// <summary>
    /// Configured event webhook subscriptions are dispatched and delivered by the events module only. Without that module they would
    /// silently never fire, so startup fails (fail closed, independent of any module code, before any hosted service starts).
    /// </summary>
    internal static void ThrowIfWebhookSubscriptionsWithoutEventsModule(
        GatewayOptions gatewayOptions,
        ModuleLoadResult moduleLoadResult)
    {
        ArgumentNullException.ThrowIfNull(gatewayOptions);
        ArgumentNullException.ThrowIfNull(moduleLoadResult);

        if (gatewayOptions.Webhooks.Subscriptions.Count > 0 &&
            !moduleLoadResult.LoadedModuleIds.Contains("events", StringComparer.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "Gateway:Webhooks:Subscriptions is configured but module events (Autheris.Modules.Events) is not loaded. " +
                "Install and enable the events module (Gateway:Modules:Enabled) or remove the subscriptions.");
        }
    }

    public static IServiceCollection AddGatewayAuth(
        this IServiceCollection services,
        GatewayOptions gatewayOptions,
        IHostEnvironment environment,
        IConfiguration? configuration = null)
    {
        services.AddSingleton<ITrustedProxyValidator, TrustedProxyValidator>();
        services.AddSingleton<IIdentityPipeline, IdentityPipeline>();
        services.AddTransient<IClaimsTransformation, EnterpriseClaimsTransformation>();

        var authBuilder = services.AddAuthentication(options =>
        {
            options.DefaultScheme = GatewayAuthSchemes.DefaultScheme;
            options.DefaultChallengeScheme = GatewayAuthSchemes.DefaultScheme;
        });

        ConfigureBasicAndSessionAuth(authBuilder, services, gatewayOptions, environment, out var isBasicSessionAllowed, out var basicSessionCookieName);
        ConfigureForwardAuth(authBuilder, services);
        ConfigureNegotiateAndDevAuth(authBuilder, gatewayOptions, environment, out var isDevAuthAllowed);
        ConfigureJwtBearerAndMcpAuth(authBuilder, gatewayOptions, environment);
        var genericOidc = ConfigureGenericOidcRealmSchemes(authBuilder, services, environment, configuration);
        ConfigureDefaultPolicyScheme(authBuilder, gatewayOptions, isBasicSessionAllowed, basicSessionCookieName, isDevAuthAllowed, genericOidc);
        ConfigureAuthorizationAndErrorHandling(services, gatewayOptions, environment);

        return services;
    }

    internal static bool IsTableCacheEnabled(IConfiguration? configuration) =>
        configuration?.GetSection(Autheris.Domain.Options.TableCache.TableCacheOptions.SectionName)
            .Get<Autheris.Domain.Options.TableCache.TableCacheOptions>()?.Enabled == true;

    private static void ConfigureBasicAndSessionAuth(
        AuthenticationBuilder authBuilder,
        IServiceCollection services,
        GatewayOptions gatewayOptions,
        IHostEnvironment environment,
        out bool isBasicSessionAllowed,
        out string basicSessionCookieName)
    {
        // 1. Basic Authentication
        authBuilder.AddScheme<AuthenticationSchemeOptions, BasicAuthenticationHandler>(
            GatewayAuthSchemes.Basic, _ => { });

        // 1a. RejectScheme and Scim Authentication (Wave 2)
        authBuilder.AddScheme<AuthenticationSchemeOptions, RejectAuthenticationHandler>(
            GatewayAuthSchemes.RejectScheme, _ => { });
        authBuilder.AddScheme<AuthenticationSchemeOptions, ScimAuthenticationHandler>(
            GatewayAuthSchemes.Scim, _ => { });

        // 1b. F-AUTH-DX: cookie session after a successful Basic login (allowlisted non-production environments only)
        isBasicSessionAllowed = BasicAuthSession.IsAllowed(gatewayOptions, environment);
        basicSessionCookieName = gatewayOptions.Authentication.BasicAuth.Session.CookieName;
        if (isBasicSessionAllowed)
        {
            services.AddSingleton<BasicAuthSessionCookieEvents>();
            authBuilder.AddCookie(BasicAuthSession.SchemeName, cookie =>
                BasicAuthSession.ConfigureCookie(cookie, gatewayOptions.Authentication.BasicAuth.Session));
            Console.WriteLine(
                "[Autheris] WARNING: BasicAuth.Session is active (developer login cookie). Never enable it in Production.");
        }
        else if (BasicAuthSession.GetInactiveReason(gatewayOptions, environment) is { } inactiveReason)
        {
            Console.WriteLine($"[Autheris] WARNING: BasicAuth.Session is configured but inactive: {inactiveReason}.");
        }
    }

    private static void ConfigureForwardAuth(
        AuthenticationBuilder authBuilder,
        IServiceCollection services)
    {
        // 2. Traefik / Kubernetes Ingress ForwardAuth
        authBuilder.AddScheme<AuthenticationSchemeOptions, ForwardAuthAuthenticationHandler>(
            GatewayAuthSchemes.ForwardAuth, _ => { });
    }

    private static void ConfigureNegotiateAndDevAuth(
        AuthenticationBuilder authBuilder,
        GatewayOptions gatewayOptions,
        IHostEnvironment environment,
        out bool isDevAuthAllowed)
    {
        // 3. Windows Negotiate (Kerberos / NTLM) or Dev AuthHandler
#if AUTHERIS_TEST_AUTH
        isDevAuthAllowed = environment.IsDevelopment() &&
            (gatewayOptions.Authentication.EnableTestAuthHandler || gatewayOptions.IsAnonymousAccessAllowed);

        if (isDevAuthAllowed)
        {
            authBuilder.AddScheme<AuthenticationSchemeOptions, TestAuthHandler>(
                TestAuthHandler.SchemeName, _ => { });
        }
        else
#else
        isDevAuthAllowed = false;
#endif
        if (gatewayOptions.Authentication.IsKerberosConfigured)
        {
            // Review E-2: never persist credentials on the (possibly shared, reverse-proxied) upstream connection, and
            // with RequireKerberosOnly reject every Negotiate identity that is not Kerberos (e.g. NTLM).
            authBuilder.AddNegotiate(NegotiateDefaults.AuthenticationScheme, negotiate =>
                NegotiateHardening.Configure(negotiate, gatewayOptions.Authentication.RequireKerberosOnly));
        }
    }

    private static void ConfigureJwtBearerAndMcpAuth(
        AuthenticationBuilder authBuilder,
        GatewayOptions gatewayOptions,
        IHostEnvironment environment)
    {
        // 4. Microsoft Entra ID (Azure AD) and/or AD FS JWT Bearer
        var entraConfig = gatewayOptions.Authentication.EntraId;
        var adfsConfig = gatewayOptions.Authentication.Adfs;

        // with Entra ID and AD FS both enabled a single JwtBearer scheme could only load the signing keys of one
        // authority (Entra), so every AD FS token failed. Each IdP then gets its own scheme with its own metadata;
        // Bearer tokens are routed by their (unverified) issuer and fully validated by the selected scheme.
        bool splitJwtSchemes = entraConfig.Enabled && adfsConfig.Enabled;
        authBuilder.AddJwtBearer(GatewayAuthSchemes.JwtBearer, options => ConfigureJwtBearer(options, entraConfig, adfsConfig, environment, useEntra: entraConfig.Enabled, useAdfs: adfsConfig.Enabled && !splitJwtSchemes));
        // MCP OAuth discovery (RFC 9728 protected resource metadata) for the configured token issuers.
        Autheris.Api.Mcp.GatewayMcpOAuth.AddGatewayMcpOAuth(authBuilder, gatewayOptions);
        if (splitJwtSchemes)
        {
            authBuilder.AddJwtBearer(GatewayAuthSchemes.JwtBearerAdfs, options => ConfigureJwtBearer(options, entraConfig, adfsConfig, environment, useEntra: false, useAdfs: true));
        }
    }

    // One JwtBearer scheme per GenericOidc realm that lists issuers: issuers, audiences and signing keys (metadata or a static JWKS file)
    // come from the realm only. A token whose issuer no realm lists never selects such a scheme and is rejected by issuer validation.
    private static GenericOidcSchemeMap ConfigureGenericOidcRealmSchemes(AuthenticationBuilder authBuilder, IServiceCollection services, IHostEnvironment environment, IConfiguration? configuration)
    {
        var map = new GenericOidcSchemeMap();
        services.AddSingleton(map);
        // Startup fails when a realm that needs a scheme has none (for example when the registration-time configuration was not available).
        services.AddSingleton<Microsoft.Extensions.Options.IValidateOptions<Autheris.Domain.Options.Security.IdentityRealmsOptions>, GenericOidcSchemeCoverageValidator>();
        var realms = (configuration ?? services.FirstOrDefault(d => d.ServiceType == typeof(IConfiguration))?.ImplementationInstance as IConfiguration)
            ?.GetSection(Autheris.Domain.Options.Security.IdentityRealmsOptions.SectionName)
            .Get<Autheris.Domain.Options.Security.IdentityRealmsOptions>()?.Realms;
        if (realms is null)
        {
            return map;
        }

        var any = false;
        foreach (var (realmId, realm) in realms)
        {
            // Only realms that opt in (workload subject roles or a static JWKS) get their own scheme; every other GenericOidc realm keeps its current path.
            if (realm.Kind != Autheris.Domain.Identity.IdentityRealmKind.GenericOidc || realm.Issuers is not { Count: > 0 }
                || (realm.SubjectRoles is not { Count: > 0 } && realm.Jwks is null))
            {
                continue;
            }

            var scheme = GenericOidcSchemeMap.SchemeName(realmId);
            foreach (var issuer in realm.Issuers)
            {
                if (!string.IsNullOrWhiteSpace(issuer))
                {
                    map.Add(issuer, scheme);
                }
            }

            map.AddRealm(scheme, realm);
            var captured = realm;
            var capturedId = realmId;
            authBuilder.AddJwtBearer(scheme, _ => { });
            services.AddOptions<Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerOptions>(scheme)
                .Configure<StaticJwksKeySources>((options, sources) => ConfigureGenericOidcJwtBearer(options, captured, sources.Get(capturedId), environment));
            any = true;
        }

        if (any)
        {
            services.AddSingleton<StaticJwksKeySources>();
            services.AddHostedService<StaticJwksStartupLoader>();
        }

        return map;
    }

    internal static void ConfigureGenericOidcJwtBearer(
        Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerOptions options,
        Autheris.Domain.Options.Security.IdentityRealmConfigOptions realm,
        StaticJwksKeySource? staticKeys,
        IHostEnvironment environment)
    {
        // sub and iss keep their JWT names (no inbound mapping): the subject mapping reads the validated sub claim as is.
        options.MapInboundClaims = false;
        options.RequireHttpsMetadata = !environment.IsDevelopment();
        options.IncludeErrorDetails = false;
        if (staticKeys is null && !string.IsNullOrWhiteSpace(realm.MetadataAddress))
        {
            options.MetadataAddress = realm.MetadataAddress;
        }

        // Issuer, audience, lifetime and signature are always validated; empty issuers or audiences accept no token.
        var parameters = new Microsoft.IdentityModel.Tokens.TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuers = realm.Issuers.Count > 0 ? [.. realm.Issuers] : null,
            ValidateAudience = true,
            ValidAudiences = realm.Audiences.Count > 0 ? [.. realm.Audiences] : null,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            RequireSignedTokens = true,
            ClockSkew = TimeSpan.FromMinutes(2)
        };
        if (staticKeys is not null)
        {
            parameters.ValidAlgorithms = StaticJwksKeySource.AllowedAlgorithms;
            parameters.IssuerSigningKeyResolver = (_, _, kid, _) => staticKeys.ResolveKeys(kid);
        }

        options.TokenValidationParameters = parameters;
        options.Events ??= new Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerEvents();
        options.Events.OnTokenValidated = ctx =>
        {
            RealmTokenScopePolicy.Apply(ctx.Principal, realm);
            return Task.CompletedTask;
        };
    }

    private static void ConfigureJwtBearer(
        Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerOptions options,
        EntraIdAuthOptions entraConfig,
        AdfsAuthOptions adfsConfig,
        IHostEnvironment environment,
        bool useEntra,
        bool useAdfs)
    {
        // Review E-1: JwtBearer keeps the default inbound claim mapping (sub -> NameIdentifier, oid -> objectidentifier
        // URI); revocation lookups (GetLookupKeys) accept both spellings.
        // SEC SG-37: RequireHttpsMetadata must always be true outside Development.
        options.RequireHttpsMetadata = !environment.IsDevelopment() ||
                                       (useEntra && entraConfig.RequireHttpsMetadata) ||
                                       (useAdfs && adfsConfig.RequireHttpsMetadata);

        if (useEntra && !string.IsNullOrWhiteSpace(entraConfig.TenantId))
        {
            var instance = string.IsNullOrWhiteSpace(entraConfig.Instance)
                ? "https://login.microsoftonline.com/"
                : entraConfig.Instance.TrimEnd('/') + "/";
            options.Authority = $"{instance}{entraConfig.TenantId}/v2.0";
        }
        else if (useAdfs && !string.IsNullOrWhiteSpace(adfsConfig.Authority))
        {
            options.Authority = adfsConfig.Authority.TrimEnd('/');
            if (!string.IsNullOrWhiteSpace(adfsConfig.MetadataAddress))
            {
                options.MetadataAddress = adfsConfig.MetadataAddress;
            }
        }

        var validIssuers = new List<string>();
        var validAudiences = new List<string>();
        var entraIssuers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (useEntra)
        {
            if (!string.IsNullOrWhiteSpace(entraConfig.TenantId))
            {
                foreach (var entraIssuer in TokenPolicySelector.EntraIssuers(entraConfig))
                {
                    entraIssuers.Add(entraIssuer);
                }

                validIssuers.AddRange(entraIssuers);
            }
            if (!string.IsNullOrWhiteSpace(entraConfig.Audience)) validAudiences.Add(entraConfig.Audience);
            if (!string.IsNullOrWhiteSpace(entraConfig.ClientId)) validAudiences.Add(entraConfig.ClientId);
        }

        if (useAdfs)
        {
            if (!string.IsNullOrWhiteSpace(adfsConfig.Authority))
            {
                validIssuers.Add(adfsConfig.Authority.TrimEnd('/'));
                validIssuers.Add($"{adfsConfig.Authority.TrimEnd('/')}/services/trust");
            }
            if (!string.IsNullOrWhiteSpace(adfsConfig.Audience)) validAudiences.Add(adfsConfig.Audience);
        }

        // SEC M-02: Issuer and audience are ALWAYS validated (fail-closed). If no issuer/audience is
        // configured, no token can pass validation; outside Development startup is aborted beforehand.
        options.TokenValidationParameters = new Microsoft.IdentityModel.Tokens.TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuers = validIssuers.Count > 0 ? validIssuers : null,
            ValidateAudience = true,
            ValidAudiences = validAudiences.Count > 0 ? validAudiences : null,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ClockSkew = TimeSpan.FromMinutes(2)
        };
        options.IncludeErrorDetails = false;

        if (useEntra || useAdfs)
        {
            // Finding 3.3 / R13: scope and token-kind rules apply to Entra tokens only (AD FS may share this scheme);
            // AD FS tokens are checked against the AD FS client allowlist.
            IReadOnlySet<string> adfsIssuers = useAdfs ? TokenPolicySelector.AdfsIssuers(adfsConfig) : new HashSet<string>();

            options.Events ??= new Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerEvents();
            options.Events.OnTokenValidated = ctx =>
            {
                var issuer = ctx.SecurityToken?.Issuer ?? string.Empty;
                if (ctx.Principal == null)
                {
                    return Task.CompletedTask;
                }

                string? failure = null;
                if (useEntra && entraIssuers.Contains(issuer))
                {
                    var resolver = ctx.HttpContext.RequestServices.GetRequiredService<IIdentitySubjectResolver>();
                    var restrictedScopes = ctx.HttpContext.RequestServices.GetService<Autheris.Domain.Security.IRestrictedScopePolicy>();
                    failure = EntraTokenPolicy.Apply(ctx.Principal, entraConfig, resolver, restrictedScopes);
                }
                else if (useAdfs && adfsIssuers.Contains(issuer))
                {
                    failure = AdfsTokenPolicy.Apply(ctx.Principal, adfsConfig);
                }

                if (failure != null)
                {
                    ctx.Fail(failure);
                }

                return Task.CompletedTask;
            };
        }
    }

    private static void ConfigureDefaultPolicyScheme(
        AuthenticationBuilder authBuilder,
        GatewayOptions gatewayOptions,
        bool isBasicSessionAllowed,
        string basicSessionCookieName,
        bool isDevAuthAllowed,
        GenericOidcSchemeMap? genericOidc = null)
    {
        // 5. Smart Dynamic Policy Scheme: Route requests based on Authorization header or ForwardAuth
        authBuilder.AddPolicyScheme(GatewayAuthSchemes.DefaultScheme, "Gateway Smart Authentication", options =>
        {
            options.ForwardDefaultSelector = context => GatewayAuthSchemeSelector.Select(
                context, gatewayOptions, isBasicSessionAllowed, basicSessionCookieName, isDevAuthAllowed, genericOidc);
        });
    }

    internal static void ConfigureAuthorizationAndErrorHandling(
        IServiceCollection services,
        GatewayOptions gatewayOptions,
        IHostEnvironment environment)
    {
        // SEC M-03: Authenticated-user fallback policy and named role policies.
        services.AddAuthorization(GatewayPolicies.Configure);
        if (DevFeatures.Resolve(gatewayOptions, environment.IsDevelopment()).VerboseErrors)
        {
            // F-AUTH-DX: explain policy 403s and give JSON clients structured exception details (traceId)
            services.AddSingleton<Microsoft.AspNetCore.Authorization.IAuthorizationMiddlewareResultHandler, DevAuthorizationResultHandler>();
            services.AddProblemDetails();
        }
        else
        {
            services.AddSingleton<Microsoft.AspNetCore.Authorization.IAuthorizationMiddlewareResultHandler, GatewayAuthorizationResultHandler>();
        }
        // O9: every unhandled exception becomes application/problem+json without details (all environments)
        services.AddProblemDetails();
        services.AddExceptionHandler<Autheris.Api.Middleware.GatewayExceptionHandler>();
        services.AddSingleton<Autheris.Application.Common.Interfaces.IGatewayRoleEvaluator, Autheris.Application.Security.GatewayRoleEvaluator>();
        services.AddHttpContextAccessor();
    }

    internal static void ValidateGatewayOptions(
        GatewayOptions options,
        IHostEnvironment environment,
        Autheris.Domain.Options.Observability.TelemetryOptions? telemetry = null,
        Microsoft.Extensions.Logging.ILogger? logger = null)
        => ValidateGatewayOptions(options, environment, System.Environment.GetEnvironmentVariable, telemetry, logger);

    internal static void ValidateGatewayOptions(
        GatewayOptions options,
        IHostEnvironment environment,
        Func<string, string?> getEnvironmentVariable,
        Autheris.Domain.Options.Observability.TelemetryOptions? telemetry = null,
        Microsoft.Extensions.Logging.ILogger? logger = null)
    {
        GatewayStartupValidator.ValidateStartup(options, environment, getEnvironmentVariable, logger, telemetry: telemetry);
    }

    internal static bool IsSupportedGovernanceDbProvider(string? provider)
        => GatewayStartupValidator.IsSupportedGovernanceDbProvider(provider);
}
