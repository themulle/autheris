namespace Autheris.GraphQL.Subscriptions;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using HotChocolate.AspNetCore;
using HotChocolate.AspNetCore.Subscriptions;
using HotChocolate.AspNetCore.Subscriptions.Protocols;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public sealed class WebSocketAuthInterceptor : DefaultSocketSessionInterceptor
{
    /// <summary>
    /// M-14: Maximum lifetime for a WebSocket session when no token expiration is known
    /// (e.g. Kerberos/Negotiate). Clients must reconnect and re-authenticate afterwards.
    /// </summary>
    public static readonly TimeSpan DefaultMaxSessionLifetime = TimeSpan.FromHours(8);

    internal const string SessionExpiresAtItemKey = "Autheris.WebSocket.SessionExpiresAt";
    internal const string RevocationWatchItemKey = "Autheris.WebSocket.RevocationWatch";

    /// <summary>
    /// SEC M-14 (GAP-B): Default interval for re-checking token revocation on open WebSocket sessions.
    /// </summary>
    public static readonly TimeSpan DefaultRevalidationInterval = TimeSpan.FromSeconds(60);

    private static readonly GatewayOptions DefaultGatewayOptions = new();

    private static readonly string[] TokenKeys = ["authorization", "Authorization", "token", "Token", "x-api-key", "X-API-Key"];

    private readonly ILogger<WebSocketAuthInterceptor> _logger;
    private readonly ISocketTokenValidator? _tokenValidator;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _maxSessionLifetime;
    private readonly ITokenRevocationService? _revocationService;
    private readonly TimeSpan _revalidationInterval;
    private readonly GatewayOptions? _gatewayOptions;
    private readonly RevocationWatchPolicy _revocationWatchPolicy;
    private readonly Autheris.Application.Identity.IIdentityRealmRegistry? _realmRegistry;
    private readonly IOptions<Autheris.Domain.Options.Security.IdentityRealmsOptions>? _realmOptions;
    private readonly Autheris.Application.Identity.IGroupSidResolver? _groupSidResolver;


    public WebSocketAuthInterceptor(
        ILogger<WebSocketAuthInterceptor> logger,
        ISocketTokenValidator? tokenValidator = null,
        TimeProvider? timeProvider = null,
        TimeSpan? maxSessionLifetime = null,
        ITokenRevocationService? revocationService = null,
        IOptions<GatewayOptions>? options = null,
        IOptions<RevocationWatchOptions>? revocationWatchOptions = null,
        Autheris.Application.Identity.IIdentityRealmRegistry? realmRegistry = null,
        IOptions<Autheris.Domain.Options.Security.IdentityRealmsOptions>? realmOptions = null,
        Autheris.Application.Identity.IGroupSidResolver? groupSidResolver = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _tokenValidator = tokenValidator;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _maxSessionLifetime = maxSessionLifetime is { } lifetime && lifetime > TimeSpan.Zero ? lifetime : DefaultMaxSessionLifetime;
        _revocationService = revocationService;
        _gatewayOptions = options?.Value;
        _revocationWatchPolicy = RevocationWatchPolicy.From(revocationWatchOptions);
        var seconds = options?.Value?.GraphQL?.SubscriptionRevalidationSeconds ?? 0;
        _revalidationInterval = seconds > 0 ? TimeSpan.FromSeconds(seconds) : DefaultRevalidationInterval;
        _realmRegistry = realmRegistry;
        _realmOptions = realmOptions;
        _groupSidResolver = groupSidResolver;
    }

    public override async ValueTask<ConnectionStatus> OnConnectAsync(
        ISocketSession session,
        IOperationMessagePayload connectionInitMessage,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var httpContext = session.Connection.HttpContext;
            var httpUser = httpContext?.User;
            var isHttpAuthenticated = httpUser?.Identity?.IsAuthenticated == true;

            // Read connection_init payload: {"authorization": "Bearer ..."} or {"x-api-key": "..."}
            // M-14: Read payload via IOperationMessagePayload.As<T>() (previous IReadOnlyDictionary check never matched).
            var token = ExtractTokenFromPayload(connectionInitMessage);
            var stepUpTicket = connectionInitMessage is IReadOnlyDictionary<string, object?> initDict
                ? SubscriptionStepUpGuard.ReadTicket(initDict)
                : connectionInitMessage.Payload is { } initElement ? SubscriptionStepUpGuard.ReadTicket(initElement) : null;
            if (stepUpTicket is not null && httpContext is not null)
            {
                httpContext.Items[SubscriptionStepUpGuard.ConnectionTicketItemKey] = stepUpTicket;
            }
            if (!string.IsNullOrWhiteSpace(token))
            {
                var validator = _tokenValidator ?? httpContext?.RequestServices.GetService<ISocketTokenValidator>();
                if (validator == null)
                {
                    _logger.LogWarning("WebSocket connection_init rejected: No ISocketTokenValidator registered.");
                    return ConnectionStatus.Reject("Authentication validator unavailable");
                }

                var (isValid, validatedPrincipal) = await validator.ValidateTokenAsync(token, cancellationToken).ConfigureAwait(false);
                if (!isValid || validatedPrincipal == null)
                {
                    _logger.LogWarning("WebSocket connection_init rejected: Cryptographic token validation failed.");
                    return ConnectionStatus.Reject("Invalid authentication token");
                }

                var tokenExpiry = ResolveSessionExpiry(validatedPrincipal, null, _timeProvider.GetUtcNow(), _maxSessionLifetime);
                if (tokenExpiry <= _timeProvider.GetUtcNow())
                {
                    _logger.LogWarning("WebSocket connection_init rejected: Token already expired.");
                    return ConnectionStatus.Reject("Authentication token expired");
                }

                // SEC M-14 (GAP-B): Revoked tokens are rejected at connect time and re-checked periodically.
                var revocationService = ResolveRevocationService(httpContext);
                if (revocationService != null)
                {
                    var revocationCheck = await CheckRevocationAtConnectAsync(revocationService, validatedPrincipal, cancellationToken).ConfigureAwait(false);
                    if (revocationCheck == ConnectRevocationState.Unavailable)
                    {
                        _logger.LogWarning("WebSocket connection_init rejected: Token revocation status unavailable (fail-closed).");
                        return ConnectionStatus.Reject("Authentication token revocation status unavailable");
                    }

                    if (revocationCheck == ConnectRevocationState.Revoked)
                    {
                        _logger.LogWarning("WebSocket connection_init rejected: Token revoked.");
                        return ConnectionStatus.Reject("Authentication token revoked");
                    }
                }

                // DT-SC-10: connection_init applies the same tenant gate as HTTP: the claims transformation stamped the resolved tenant; an
                // invalid claim, or no tenant for a principal that is not a canonical ClusterAdmin, is rejected (both deployment shapes).
                var tokenClaim = Autheris.Domain.Tenancy.TenantClaimReader.Read(validatedPrincipal);
                TenantId? tokenTenant = tokenClaim.Kind == Autheris.Domain.Tenancy.ClaimTenantKind.Valid ? (TenantId?)tokenClaim.Tenant : null;
                if (tokenClaim.Kind == Autheris.Domain.Tenancy.ClaimTenantKind.Invalid ||
                    (tokenTenant is null && !Autheris.Domain.Security.ClusterAdminPolicy.IsCanonicalClusterAdmin(validatedPrincipal)))
                {
                    _logger.LogWarning("WebSocket connection_init rejected: Token tenant unresolved or invalid.");
                    return ConnectionStatus.Reject("Token tenant unresolved");
                }

                // A deprovisioned subject is refused on connection_init as on every HTTP request: the upgrade may have been anonymous,
                // so the subject lock middleware never saw this principal. Store failures fail closed.
                if (await IsSubjectLockedAtConnectAsync(httpContext, validatedPrincipal, tokenTenant, cancellationToken).ConfigureAwait(false)
                    is { } lockRejection)
                {
                    return lockRejection;
                }

                // The agent output guard cannot inspect a subscription stream, so an upgrade with an agent token is refused before it reaches
                // the socket. The session's effective principal is the connection_init token: an agent token there is refused the same way,
                // whatever credential authenticated the upgrade (without gateway options the default agent scopes apply).
                if (AgentCallerClassifier.IsAgentCaller(validatedPrincipal, _gatewayOptions ?? DefaultGatewayOptions))
                {
                    _logger.LogWarning("WebSocket connection_init rejected: agent tokens cannot open subscriptions.");
                    return ConnectionStatus.Reject("Agent tokens cannot open subscriptions");
                }

                if (httpContext != null)
                {
                    // GQL-1: Prevent mixed identities between upgrade handshake and connection_init token
                    TenantId? upgradeTenant = httpContext.Items.TryGetValue("TenantId", out var tidObj) && tidObj is TenantId tid
                        ? tid
                        : (httpUser != null && Autheris.Domain.Tenancy.TenantClaimReader.Read(httpUser) is { Kind: Autheris.Domain.Tenancy.ClaimTenantKind.Valid } upgradeClaim
                            ? (TenantId?)upgradeClaim.Tenant
                            : null);

                    if (isHttpAuthenticated && upgradeTenant != tokenTenant)
                    {
                        _logger.LogWarning(
                            "WebSocket connection_init rejected: Token tenant '{TokenTenant}' does not match upgrade tenant '{UpgradeTenant}'.",
                            tokenTenant, upgradeTenant);
                        return ConnectionStatus.Reject("Cross-tenant token mismatch");
                    }

                    var upgradeSid = httpUser?.GetUserSid();
                    var tokenSid = validatedPrincipal.GetUserSid();

                    // R-GQL-8: Every WebSocket token must contain a valid user SID (fail-closed)
                    if (tokenSid == null || string.IsNullOrWhiteSpace(tokenSid.Value.Value))
                    {
                        _logger.LogWarning("WebSocket connection_init rejected: Token does not contain a valid SID claim.");
                        return ConnectionStatus.Reject("Token missing subject identifier (SID)");
                    }

                    // R-GQL-8: If HTTP upgrade was authenticated, token subject must match upgrade subject (regardless of tenant)
                    if (isHttpAuthenticated && upgradeSid != null && !string.Equals(upgradeSid.Value.Value, tokenSid.Value.Value, StringComparison.OrdinalIgnoreCase))
                    {
                        _logger.LogWarning(
                            "WebSocket connection_init rejected: Token subject '{TokenSubject}' does not match upgrade subject '{UpgradeSubject}'.",
                            tokenSid, upgradeSid);
                        return ConnectionStatus.Reject("Cross-subject identity mismatch");
                    }

                    // SR15-03: Inherit read-only access mode from upgrade request or token
                    if (isHttpAuthenticated && httpUser.IsReadOnly() && !validatedPrincipal.IsReadOnly())
                    {
                        if (validatedPrincipal.Identity is ClaimsIdentity id)
                        {
                            TokenAccessScope.MarkReadOnly(id);
                        }
                    }

                    httpContext.User = validatedPrincipal;
                    if (tokenTenant is { } itemTenant)
                    {
                        httpContext.Items["TenantId"] = itemTenant;
                    }

                    httpContext.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(
                        validatedPrincipal,
                        overrideTenant: tokenTenant,
                        clientIp: httpContext.Connection.RemoteIpAddress);

                    ScheduleSessionExpiry(httpContext, tokenExpiry);
                    ScheduleRevocationChecks(httpContext, validatedPrincipal, revocationService);
                }

                if (session is HotChocolate.IHasContextData sessionHasContext)
                {
                    sessionHasContext.ContextData["TenantId"] = tokenTenant;
                    sessionHasContext.ContextData[nameof(ClaimsPrincipal)] = validatedPrincipal;
                }
                if (session.Connection is HotChocolate.IHasContextData connHasContext)
                {
                    connHasContext.ContextData["TenantId"] = tokenTenant;
                    connHasContext.ContextData[nameof(ClaimsPrincipal)] = validatedPrincipal;
                }

                return ConnectionStatus.Accept();
            }

            // Fallback: If session already has an authenticated HttpContext user (from HTTP Upgrade handshake)
            if (isHttpAuthenticated && httpContext != null && httpUser != null)
            {
                // SEC H-2: Cross-Site WebSocket Hijacking defense:
                // If an Origin header is present on the HTTP upgrade handshake, ambient HTTP credentials
                // (Cookie, Negotiate/Kerberos, Basic, ForwardAuth) cannot be used alone without an explicit token in connection_init.
                // F-AUTH-DX: exception for the SameSite=Strict session cookie when the Origin is the gateway itself or
                // an explicitly trusted origin (never with wildcard CORS).
                if (httpContext.Request.Headers.ContainsKey("Origin") &&
                    !IsSessionCookieFromTrustedOrigin(httpContext, httpUser, _gatewayOptions))
                {
                    _logger.LogWarning("WebSocket connection_init rejected: Origin header present on ambient credentials without connection_init token.");
                    return ConnectionStatus.Reject("Cross-site WebSocket protection: token required in connection_init when Origin is present.");
                }

                var authExpiresUtc = httpContext.Features.Get<IAuthenticateResultFeature>()?.AuthenticateResult?.Properties?.ExpiresUtc;
                var expiry = ResolveSessionExpiry(httpUser, authExpiresUtc, _timeProvider.GetUtcNow(), _maxSessionLifetime);
                if (expiry <= _timeProvider.GetUtcNow())
                {
                    _logger.LogWarning("WebSocket connection_init rejected: HTTP authentication already expired.");
                    return ConnectionStatus.Reject("Authentication token expired");
                }

                var revocationService = ResolveRevocationService(httpContext);
                if (revocationService != null)
                {
                    var revocationCheck = await CheckRevocationAtConnectAsync(revocationService, httpUser, cancellationToken).ConfigureAwait(false);
                    if (revocationCheck == ConnectRevocationState.Unavailable)
                    {
                        _logger.LogWarning("WebSocket connection_init rejected: HTTP authentication revocation status unavailable (fail-closed).");
                        return ConnectionStatus.Reject("Authentication token revocation status unavailable");
                    }

                    if (revocationCheck == ConnectRevocationState.Revoked)
                    {
                        _logger.LogWarning("WebSocket connection_init rejected: HTTP authentication token revoked.");
                        return ConnectionStatus.Reject("Authentication token revoked");
                    }
                }

                ScheduleSessionExpiry(httpContext, expiry);
                ScheduleRevocationChecks(httpContext, httpUser, revocationService);

                if (session is HotChocolate.IHasContextData sessionHasContextFallback)
                {
                    sessionHasContextFallback.ContextData[nameof(ClaimsPrincipal)] = httpUser;
                }
                if (session.Connection is HotChocolate.IHasContextData connHasContextFallback)
                {
                    connHasContextFallback.ContextData[nameof(ClaimsPrincipal)] = httpUser;
                }

                return ConnectionStatus.Accept();
            }

            _logger.LogWarning("WebSocket connection_init rejected: Missing or invalid authentication payload");
            return ConnectionStatus.Reject("Unauthorized connection_init payload");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error processing WebSocket connection_init");
            return ConnectionStatus.Reject("Internal server error during handshake");
        }
    }

    /// <summary>
    /// F-AUTH-DX: True when the upgrade was authenticated by the Basic session cookie and the Origin is the gateway
    /// host itself or listed in <c>GraphQL.TrustedOrigins</c> (scheme and authority must match; '*' is ignored).
    /// </summary>
    internal static bool IsSessionCookieFromTrustedOrigin(HttpContext httpContext, ClaimsPrincipal principal, GatewayOptions? options)
    {
        if (options == null || options.IsWildcardCors ||
            !string.Equals(principal.Identity?.AuthenticationType, BasicAuthSessionOptions.SchemeName, StringComparison.Ordinal))
        {
            return false;
        }

        var origin = httpContext.Request.Headers.Origin.ToString();
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var originUri))
        {
            return false;
        }

        if (string.Equals(originUri.Scheme, httpContext.Request.Scheme, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(originUri.Authority, httpContext.Request.Host.Value, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var trusted in options.GraphQL.TrustedOrigins)
        {
            if (!string.Equals(trusted, "*", StringComparison.Ordinal) &&
                Uri.TryCreate(trusted, UriKind.Absolute, out var trustedUri) &&
                string.Equals(trustedUri.Scheme, originUri.Scheme, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(trustedUri.Authority, originUri.Authority, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// M-14: Resolves the session expiration timestamp as the minimum of the <c>exp</c> claim,
    /// <see cref="AuthenticationProperties.ExpiresUtc"/>, and <paramref name="now"/> + <paramref name="maxLifetime"/>.
    /// </summary>
    public static DateTimeOffset ResolveSessionExpiry(
        ClaimsPrincipal? principal,
        DateTimeOffset? authPropertiesExpiresUtc,
        DateTimeOffset now,
        TimeSpan maxLifetime)
    {
        var expiry = now + maxLifetime;

        var expClaim = principal?.FindFirst("exp")?.Value;
        if (!string.IsNullOrWhiteSpace(expClaim) &&
            long.TryParse(expClaim, NumberStyles.Integer, CultureInfo.InvariantCulture, out var expSeconds) &&
            expSeconds >= DateTimeOffset.MinValue.ToUnixTimeSeconds() &&
            expSeconds <= DateTimeOffset.MaxValue.ToUnixTimeSeconds())
        {
            var exp = DateTimeOffset.FromUnixTimeSeconds(expSeconds);
            if (exp < expiry)
            {
                expiry = exp;
            }
        }

        // The groups of the connection are valid until the pipeline resolution expires; the connection closes then and the client
        // reconnects (a new handshake re-resolves). The previous groups are never kept.
        if (Autheris.Domain.Identity.GroupResolutionClaims.ReadExpiresAt(principal) is { } groupsExpiry && groupsExpiry < expiry)
        {
            expiry = groupsExpiry;
        }

        if (authPropertiesExpiresUtc is { } propertiesExpiry && propertiesExpiry < expiry)
        {
            expiry = propertiesExpiry;
        }

        return expiry;
    }

    private void ScheduleSessionExpiry(HttpContext httpContext, DateTimeOffset expiresAt)
    {
        httpContext.Items[SessionExpiresAtItemKey] = expiresAt;

        var delay = expiresAt - _timeProvider.GetUtcNow();
        if (delay <= TimeSpan.Zero)
        {
            httpContext.Abort();
            return;
        }

        // M-14: On token expiration, terminate the underlying connection (including all active subscriptions).
        var expiryCts = new CancellationTokenSource(delay, _timeProvider);
        var registration = expiryCts.Token.Register(static state =>
        {
            if (state is HttpContext ctx)
            {
                ctx.Abort();
            }
        }, httpContext);

        httpContext.Response.RegisterForDispose(registration);
        httpContext.Response.RegisterForDispose(expiryCts);
    }

    private enum ConnectRevocationState
    {
        NotRevoked,
        Revoked,
        Unavailable
    }

    private static async Task<ConnectRevocationState> CheckRevocationAtConnectAsync(
        ITokenRevocationService revocationService, ClaimsPrincipal principal, CancellationToken cancellationToken)
    {
        try
        {
            return await revocationService.IsRevokedAsync(principal, cancellationToken).ConfigureAwait(false)
                ? ConnectRevocationState.Revoked
                : ConnectRevocationState.NotRevoked;
        }
        catch (TokenRevocationUnavailableException)
        {
            return ConnectRevocationState.Unavailable;
        }
    }

    private async Task<ConnectionStatus?> IsSubjectLockedAtConnectAsync(
        HttpContext? httpContext, ClaimsPrincipal principal, TenantId? tokenTenant, CancellationToken cancellationToken)
    {
        var identityStore = httpContext?.RequestServices?.GetService<Autheris.Domain.Interfaces.IIdentityStoreRepository>();
        if (identityStore is null)
        {
            return null;
        }

        var realmId = principal.FindFirst("autheris:realm")?.Value ?? "default";
        var realmRegistry = _realmRegistry ?? httpContext?.RequestServices?.GetService<Autheris.Application.Identity.IIdentityRealmRegistry>();
        var candidateKeys = Autheris.Application.Identity.SubjectLockLookup.CandidateKeys(principal, realmRegistry?.GetRealm(realmId), realmId);
        if (candidateKeys.Count == 0)
        {
            return null;
        }

        try
        {
            if (await Autheris.Application.Identity.SubjectLockLookup.IsLockedAsync(
                    identityStore, tokenTenant ?? TenantId.Platform, realmId, candidateKeys, cancellationToken).ConfigureAwait(false))
            {
                _logger.LogWarning("WebSocket connection_init rejected: Subject is administratively locked.");
                return ConnectionStatus.Reject("Subject locked");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "WebSocket connection_init rejected: Subject lock status unavailable (fail-closed).");
            return ConnectionStatus.Reject("Subject lock status unavailable");
        }

        return null;
    }

    private ITokenRevocationService? ResolveRevocationService(HttpContext? httpContext)
        => _revocationService ?? httpContext?.RequestServices?.GetService<ITokenRevocationService>();

    private Autheris.Application.Identity.IGroupSidResolver? ResolveGroupSidResolver(HttpContext? httpContext)
        => _groupSidResolver ?? httpContext?.RequestServices?.GetService<Autheris.Application.Identity.IGroupSidResolver>();

    private Autheris.Application.Identity.IIdentityRealmRegistry? ResolveRealmRegistry(HttpContext? httpContext)
        => _realmRegistry ?? httpContext?.RequestServices?.GetService<Autheris.Application.Identity.IIdentityRealmRegistry>();

    private void ScheduleRevocationChecks(HttpContext httpContext, ClaimsPrincipal principal, ITokenRevocationService? revocationService)
    {
        var groupSidResolver = ResolveGroupSidResolver(httpContext);
        if (revocationService == null && groupSidResolver == null)
        {
            return;
        }

        var realmRegistry = ResolveRealmRegistry(httpContext);
        var initialGroupSids = principal.GetGroupSids();

        // SEC M-14 (GAP-B): Periodic revocation and group membership revalidation; on revocation, group change, or failure
        // the connection (incl. all subscriptions) is aborted. The watch is disposed together with the request.
        var watch = new RevocationWatch(
            httpContext,
            principal,
            revocationService,
            _logger,
            _revocationWatchPolicy,
            groupSidResolver,
            realmRegistry,
            initialGroupSids);
        httpContext.Items[RevocationWatchItemKey] = watch;
        httpContext.Response.RegisterForDispose(watch);
        watch.Start(_timeProvider, _revalidationInterval);
    }

    /// <summary>
    /// SEC M-14 (GAP-B): Re-checks token revocation and canonical effective group SIDs for an open WebSocket session
    /// and aborts the connection fail-closed when the token is revoked, group membership changed, or resolution fails.
    /// </summary>
    internal sealed class RevocationWatch : IDisposable
    {
        private readonly HttpContext _httpContext;
        private readonly ClaimsPrincipal _principal;
        private readonly ITokenRevocationService? _revocationService;
        private readonly ILogger _logger;
        private readonly Autheris.Application.Identity.IGroupSidResolver? _groupSidResolver;
        private readonly Autheris.Application.Identity.IIdentityRealmRegistry? _realmRegistry;
        private readonly HashSet<Sid> _initialGroupSids;
        private readonly CancellationTokenSource _cts = new();
        private readonly CancellationToken _token;
        private ITimer? _timer;
        private readonly RevocationFailureCounter _failures;
        private int _checking;
        private volatile bool _disposed;

        public RevocationWatch(
            HttpContext httpContext,
            ClaimsPrincipal principal,
            ITokenRevocationService? revocationService,
            ILogger logger,
            RevocationWatchPolicy? policy = null,
            Autheris.Application.Identity.IGroupSidResolver? groupSidResolver = null,
            Autheris.Application.Identity.IIdentityRealmRegistry? realmRegistry = null,
            IReadOnlySet<Sid>? initialGroupSids = null)
        {
            _failures = new RevocationFailureCounter(policy);
            _httpContext = httpContext;
            _principal = principal;
            _revocationService = revocationService;
            _logger = logger;
            _groupSidResolver = groupSidResolver;
            _realmRegistry = realmRegistry;
            _initialGroupSids = initialGroupSids != null ? new HashSet<Sid>(initialGroupSids) : principal.GetGroupSids();
            _token = _cts.Token;
        }

        public bool IsDisposed => _disposed;

        public void Start(TimeProvider timeProvider, TimeSpan interval)
        {
            _timer = timeProvider.CreateTimer(static state =>
            {
                if (state is RevocationWatch watch)
                {
                    _ = watch.CheckAsync();
                }
            }, this, interval, interval);
        }

        /// <summary>
        /// Returns true if the session was closed (token revoked, group membership changed, or fail-closed check failure).
        /// </summary>
        public async Task<bool> CheckAsync()
        {
            if (_disposed || Interlocked.Exchange(ref _checking, 1) == 1)
            {
                return false;
            }

            try
            {
                if (await CheckTokenRevocationAsync().ConfigureAwait(false))
                {
                    return true;
                }

                if (await CheckGroupMembershipAsync().ConfigureAwait(false))
                {
                    return true;
                }
            }
            catch (OperationCanceledException) when (_token.IsCancellationRequested)
            {
                // Connection closed while checking.
            }
            finally
            {
                Volatile.Write(ref _checking, 0);
            }

            return false;
        }

        private async Task<bool> CheckTokenRevocationAsync()
        {
            if (_revocationService == null)
            {
                return false;
            }

            try
            {
                var revoked = await _revocationService.IsRevokedAsync(_principal, _token).ConfigureAwait(false);
                _failures.RecordSuccess();
                if (revoked && !_disposed)
                {
                    _logger.LogWarning("WebSocket session closed: authentication token was revoked.");
                    _httpContext.Abort();
                    return true;
                }
            }
            catch (OperationCanceledException) when (_token.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                // SR-L-18: a revocation status that cannot be verified must not keep the session alive indefinitely.
                // Terminate after the configured number of consecutive failures (fail-closed).
                if (!_disposed && _failures.RecordFailure())
                {
                    var correlationId = Guid.NewGuid().ToString("N");
                    _logger.LogWarning(
                        ex,
                        "WebSocket session closed: token revocation status could not be verified ({Failures} consecutive failures, fail-closed). CorrelationId={CorrelationId}",
                        _failures.ConsecutiveFailures,
                        correlationId);
                    _httpContext.Abort();
                    return true;
                }

                _logger.LogWarning(ex, "WebSocket token revocation check failed ({Failures} consecutive).", _failures.ConsecutiveFailures);
            }

            return false;
        }

        private async Task<bool> CheckGroupMembershipAsync()
        {
            if (_groupSidResolver == null)
            {
                return false;
            }

            var realmId = _principal.FindFirst("autheris:realm")?.Value;
            var issuer = _principal.FindFirst("iss")?.Value;
            var scheme = _principal.Identity?.AuthenticationType ?? "Bearer";
            var realm = (!string.IsNullOrWhiteSpace(realmId) ? _realmRegistry?.GetRealm(realmId) : null)
                ?? (!string.IsNullOrWhiteSpace(issuer) ? _realmRegistry?.ResolveRealmByIssuer(issuer) : null)
                ?? _realmRegistry?.ResolveRealmForScheme(issuer, scheme)
                ?? _realmRegistry?.GetDefaultRealm();
            if (realm == null)
            {
                if (!_disposed)
                {
                    _logger.LogWarning("WebSocket session closed: identity realm could not be resolved during group revalidation (fail-closed).");
                    _httpContext.Abort();
                    return true;
                }

                return false;
            }

            var tenantClaim = Autheris.Domain.Tenancy.TenantClaimReader.Read(_principal);
            if (tenantClaim.Kind == Autheris.Domain.Tenancy.ClaimTenantKind.Invalid)
            {
                if (!_disposed)
                {
                    _logger.LogWarning("WebSocket session closed: tenant claim invalid during group revalidation (fail-closed).");
                    _httpContext.Abort();
                    return true;
                }

                return false;
            }

            var tenant = tenantClaim.Kind == Autheris.Domain.Tenancy.ClaimTenantKind.Valid ? tenantClaim.Tenant : default;

            Autheris.Application.Identity.GroupResolution resolution;
            try
            {
                resolution = await _groupSidResolver.ResolveAsync(_principal, realm, tenant, scheme, _token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_token.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                if (!_disposed)
                {
                    _logger.LogWarning("WebSocket session closed: group SID revalidation failed ({ExceptionType}, fail-closed).", ex.GetType().Name);
                    _httpContext.Abort();
                    return true;
                }

                return false;
            }

            if (resolution == null || resolution.Status != Autheris.Domain.Identity.GroupResolutionStatus.Complete)
            {
                if (!_disposed)
                {
                    _logger.LogWarning("WebSocket session closed: group SID revalidation returned degraded status (fail-closed).");
                    _httpContext.Abort();
                    return true;
                }

                return false;
            }

            var currentGroups = new HashSet<Sid>();
            foreach (var sid in resolution.GroupSids)
            {
                if (string.IsNullOrWhiteSpace(sid.Value) || !SidFormat.IsGroupSid(sid.Value))
                {
                    if (!_disposed)
                    {
                        _logger.LogWarning("WebSocket session closed: group SID revalidation returned non-canonical SID (fail-closed).");
                        _httpContext.Abort();
                        return true;
                    }

                    return false;
                }

                currentGroups.Add(sid);
            }

            if (!_initialGroupSids.SetEquals(currentGroups))
            {
                if (!_disposed)
                {
                    _logger.LogWarning(
                        "WebSocket session closed: effective group membership changed during session ({InitialCount} -> {CurrentCount}).",
                        _initialGroupSids.Count,
                        currentGroups.Count);
                    _httpContext.Abort();
                    return true;
                }

                return false;
            }

            return false;
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _timer?.Dispose();
            _cts.Cancel();
            _cts.Dispose();
        }
    }

    private static string? ExtractTokenFromPayload(IOperationMessagePayload connectionInitMessage)
    {
        if (connectionInitMessage is IReadOnlyDictionary<string, object?> payloadDict)
        {
            return ExtractToken(payloadDict);
        }

        if (connectionInitMessage.Payload is { } element && element.ValueKind == JsonValueKind.Object)
        {
            foreach (var key in TokenKeys)
            {
                if (element.TryGetProperty(key, out var prop) && prop.ValueKind == JsonValueKind.String)
                {
                    var strVal = prop.GetString();
                    if (!string.IsNullOrWhiteSpace(strVal))
                    {
                        return NormalizeToken(strVal);
                    }
                }
            }
        }

        return null;
    }

    public static string? ExtractToken(IReadOnlyDictionary<string, object?> dict)
    {
        foreach (var key in TokenKeys)
        {
            if (dict.TryGetValue(key, out var val) && val is string strVal && !string.IsNullOrWhiteSpace(strVal))
            {
                return NormalizeToken(strVal);
            }
        }
        return null;
    }

    public static string? ExtractToken(IReadOnlyDictionary<string, JsonElement> dict)
    {
        foreach (var key in TokenKeys)
        {
            if (dict.TryGetValue(key, out var val) && val.ValueKind == JsonValueKind.String)
            {
                var strVal = val.GetString();
                if (!string.IsNullOrWhiteSpace(strVal))
                {
                    return NormalizeToken(strVal);
                }
            }
        }
        return null;
    }

    private static string NormalizeToken(string value) =>
        value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            ? value["Bearer ".Length..].Trim()
            : value.Trim();
}
