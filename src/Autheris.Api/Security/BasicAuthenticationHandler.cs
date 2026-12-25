using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Api.Security;

public sealed class BasicAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public const string SchemeName = "Basic";
    private readonly GatewayOptions _gatewayOptions;

    // Constant dummy values for timing attack mitigation when username is not found
    private static readonly byte[] DummySalt = "AutherisTimingDefenseSalt2026!"u8.ToArray();
    private static readonly byte[] DummyTargetHash = new byte[32];

    private readonly bool _isDevelopment;
    private readonly bool _hasArgon2Users;
    private readonly int _dummyArgon2MemoryKb;
    private readonly int _dummyArgon2Iterations;
    private readonly int _dummyArgon2Parallelism;
    private readonly int _dummyPbkdf2Iterations;
    private readonly string _dummyStoredHash;
    private readonly Autheris.Application.Common.Interfaces.IClientIpResolver? _clientIpResolver;

    private static readonly System.Diagnostics.Metrics.Meter Meter = new("Autheris.Core");
    private static readonly System.Diagnostics.Metrics.Counter<long> PasswordHashRejectedTotal = Meter.CreateCounter<long>(
        "autheris.auth.password_hash.rejections", description: "Number of password hashing requests rejected due to concurrency saturation");

    private static SemaphoreSlim? _hashSemaphore;
    private static readonly object _semaphoreLock = new();
    private static int _lastConfiguredMaxConcurrency = -1;

    internal static SemaphoreSlim GetOrCreateSemaphore(int maxConcurrency)
    {
        if (maxConcurrency <= 0)
        {
            maxConcurrency = Math.Max(1, Environment.ProcessorCount);
        }

        lock (_semaphoreLock)
        {
            if (_hashSemaphore == null || _lastConfiguredMaxConcurrency != maxConcurrency)
            {
                // Do not dispose the previous SemaphoreSlim while in-flight callers may still hold a reference to it.
                // AvailableWaitHandle is never accessed, so no unmanaged OS handle is allocated and GC reclaims it safely.
                _hashSemaphore = new SemaphoreSlim(maxConcurrency, maxConcurrency);
                _lastConfiguredMaxConcurrency = maxConcurrency;
            }
            return _hashSemaphore;
        }
    }

    public BasicAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IOptions<GatewayOptions> gatewayOptions,
        Microsoft.AspNetCore.Hosting.IWebHostEnvironment? environment = null,
        Autheris.Application.Common.Interfaces.IClientIpResolver? clientIpResolver = null)
        : base(options, logger, encoder)
    {
        _gatewayOptions = gatewayOptions?.Value ?? new GatewayOptions();
        _isDevelopment = string.Equals(environment?.EnvironmentName, "Development", StringComparison.OrdinalIgnoreCase);
        _clientIpResolver = clientIpResolver;

        ConfigureDummyCost(
            _gatewayOptions.Authentication.BasicAuth.Users,
            _gatewayOptions.Authentication.BasicAuth.MinimumPbkdf2Iterations,
            out _hasArgon2Users,
            out _dummyArgon2MemoryKb,
            out _dummyArgon2Iterations,
            out _dummyArgon2Parallelism,
            out _dummyPbkdf2Iterations);

        // SR15-38: Precompute a canonical dummy stored hash to route unknown users through the exact same
        // PasswordHasher.VerifyPassword pipeline, ensuring identical timing characteristics.
        _dummyStoredHash = _hasArgon2Users
            ? $"$argon2id$v=19$m={_dummyArgon2MemoryKb},t={_dummyArgon2Iterations},p={_dummyArgon2Parallelism}${Convert.ToBase64String(DummySalt)}${Convert.ToBase64String(DummyTargetHash)}"
            : $"$pbkdf2${_dummyPbkdf2Iterations}${Convert.ToBase64String(DummySalt)}${Convert.ToBase64String(DummyTargetHash)}";

        var maxConcurrency = _gatewayOptions.Authentication.BasicAuth.MaxConcurrentPasswordHashes > 0
            ? _gatewayOptions.Authentication.BasicAuth.MaxConcurrentPasswordHashes
            : Math.Max(1, Environment.ProcessorCount);
        var memoryBudgetKb = maxConcurrency * _dummyArgon2MemoryKb;
        Logger.LogInformation("BasicAuth: Configured MaxConcurrentPasswordHashes={MaxConcurrency}, Argon2 memory budget={BudgetKb} KB.", maxConcurrency, memoryBudgetKb);
    }

    private static void ConfigureDummyCost(
        IEnumerable<BasicAuthUserConfig> users,
        int minimumPbkdf2Iterations,
        out bool hasArgon2,
        out int argon2Mem,
        out int argon2Iters,
        out int argon2Par,
        out int pbkdf2Iters)
    {
        hasArgon2 = false;
        argon2Mem = PasswordHasher.DefaultArgon2MemorySizeKb;
        argon2Iters = PasswordHasher.DefaultArgon2Iterations;
        argon2Par = PasswordHasher.DefaultArgon2Parallelism;
        pbkdf2Iters = Math.Max(PasswordHasher.DefaultPbkdf2Iterations, minimumPbkdf2Iterations);

        foreach (var user in users)
        {
            if (string.IsNullOrWhiteSpace(user.Password))
            {
                continue;
            }

            if (user.Password.StartsWith("$argon2id$", StringComparison.OrdinalIgnoreCase))
            {
                hasArgon2 = true;
                var parts = user.Password.Split('$');
                if (parts.Length == 6)
                {
                    foreach (var pair in parts[3].Split(','))
                    {
                        var kv = pair.Split('=');
                        if (kv.Length == 2)
                        {
                            // Review A-6: the dummy hash for unknown users copies the configured cost, but never above the limits the
                            // verifier itself accepts - a wrong value in the configuration must not let anonymous requests allocate gigabytes.
                            if (kv[0] == "m" && int.TryParse(kv[1], out int m)) argon2Mem = Math.Max(argon2Mem, Math.Min(m, PasswordHasher.MaxArgon2MemorySizeKb));
                            else if (kv[0] == "t" && int.TryParse(kv[1], out int t)) argon2Iters = Math.Max(argon2Iters, Math.Min(t, PasswordHasher.MaxArgon2Iterations));
                            else if (kv[0] == "p" && int.TryParse(kv[1], out int p)) argon2Par = Math.Max(argon2Par, Math.Min(p, PasswordHasher.MaxArgon2Parallelism));
                        }
                    }
                }
            }
            else if (user.Password.StartsWith("$pbkdf2$", StringComparison.OrdinalIgnoreCase))
            {
                var parts = user.Password.Split('$');
                if (parts.Length == 5 && int.TryParse(parts[2], out var iters) && iters > 0)
                {
                    pbkdf2Iters = Math.Max(pbkdf2Iters, Math.Min(iters, PasswordHasher.MaxPbkdf2Iterations));
                }
            }
        }
    }

    private string ResolveClientIp()
    {
        var ipResolver = _clientIpResolver ?? Context.RequestServices?.GetService<Autheris.Application.Common.Interfaces.IClientIpResolver>();
        var ip = ipResolver?.ResolveClientIp();
        if (ip != null && !ip.Equals(System.Net.IPAddress.None))
        {
            return ip.ToString();
        }

        return Context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    /// <summary>The shared marker key; a key below the minimum length leaves the marker disabled (every replica verifies itself).</summary>
    private byte[]? ResolveMarkerKey(string secretRef)
    {
        var key = (Context.RequestServices?.GetService(typeof(Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider)) as Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider)
            ?.GetSecretBytes(secretRef);
        return _isDevelopment || key is { Length: >= Autheris.Application.Security.SecretKeyRequirements.MinimumKeyBytes } ? key : null;
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!_gatewayOptions.Authentication.BasicAuth.Enabled)
        {
            return AuthenticateResult.NoResult();
        }

        // E-13: anonymous probes never pay for cryptographic hashing (and cannot be used as a password oracle).
        if (GatewayEndpointMetadata.IsHealthProbe(Context))
        {
            return AuthenticateResult.NoResult();
        }

        var authHeader = Request.Headers.Authorization.ToString();
        if (string.IsNullOrWhiteSpace(authHeader) ||
            !authHeader.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.NoResult();
        }

        // Zero-allocation Base64 decoding directly from header span
        var encodedSpan = authHeader.AsSpan("Basic ".Length).Trim();
        if (encodedSpan.IsEmpty || encodedSpan.Length > 2048)
        {
            return AuthenticateResult.Fail("Invalid Basic authorization header length.");
        }

        Span<byte> decodedBytes = stackalloc byte[2048];
        if (!Convert.TryFromBase64Chars(encodedSpan, decodedBytes, out int bytesWritten))
        {
            return AuthenticateResult.Fail("Invalid Base64 encoding in Basic authorization header.");
        }

        var credentials = decodedBytes[..bytesWritten];
        int colonIndex = credentials.IndexOf((byte)':');
        if (colonIndex <= 0)
        {
            return AuthenticateResult.Fail("Invalid Basic authorization format. Expected 'username:password'.");
        }

        var username = Encoding.UTF8.GetString(credentials[..colonIndex]);
        var password = Encoding.UTF8.GetString(credentials[(colonIndex + 1)..]);

        var distCache = Context.RequestServices?.GetService(typeof(Microsoft.Extensions.Caching.Distributed.IDistributedCache)) as Microsoft.Extensions.Caching.Distributed.IDistributedCache;
        var redis = Context.RequestServices?.GetService(typeof(StackExchange.Redis.IConnectionMultiplexer)) as StackExchange.Redis.IConnectionMultiplexer;
        var guard = BasicAuthAttemptGuard.For(_gatewayOptions.Authentication.BasicAuth, distCache, redis);
        var clientIp = ResolveClientIp();
        var attemptKey = BasicAuthAttemptGuard.BuildAttemptKey(username, clientIp);
        var ipKey = BasicAuthAttemptGuard.BuildIpKey(clientIp);

        // RR-L2-03: locked-out (user, IP) pairs are rejected before any cryptographic work (no CPU amplification).
        // Review E-13: so are addresses with too many failures over all user names (password spraying).
        if (await guard.IsLockedOutAsync(attemptKey, Context.RequestAborted).ConfigureAwait(false) ||
            await guard.IsLockedOutAsync(ipKey, Context.RequestAborted).ConfigureAwait(false))
        {
            return AuthenticateResult.Fail("Invalid username or password.");
        }

        var configuredUser = _gatewayOptions.Authentication.BasicAuth.Users
            .FirstOrDefault(u => string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase));

        var stopwatch = System.Diagnostics.Stopwatch.StartNew();

        // RR-L2-03: recently verified identical credentials skip the cryptographic computation.
        bool isCached = configuredUser != null &&
            guard.TryGetCachedSuccess(authHeader, out var cachedUser) &&
            string.Equals(cachedUser, configuredUser.Username, StringComparison.Ordinal);

        // cluster-shared marker (keyed HMAC bound to the credential version). Lock-outs were checked above, a removed user has no
        // configuredUser and a changed password has another credential version, so none of them can be revived by a marker.
        string? credentialVersion = null;
        if (configuredUser != null)
        {
            guard.ConfigureSharedMarker(ResolveMarkerKey);
            credentialVersion = BasicAuthAttemptGuard.CredentialVersion(configuredUser.Password);
            if (!isCached)
            {
                var sharedUser = await guard.TryGetSharedSuccessAsync(authHeader, credentialVersion, Context.RequestAborted).ConfigureAwait(false);
                isCached = string.Equals(sharedUser, configuredUser.Username, StringComparison.Ordinal);
            }
        }

        bool passwordVerified = false;
        if (!isCached)
        {
            var maxConcurrency = _gatewayOptions.Authentication.BasicAuth.MaxConcurrentPasswordHashes;
            var semaphore = GetOrCreateSemaphore(maxConcurrency);

            if (!await semaphore.WaitAsync(TimeSpan.FromSeconds(2), Context.RequestAborted).ConfigureAwait(false))
            {
                PasswordHashRejectedTotal.Add(1);
                Logger.LogWarning("Password hash verification concurrency limit ({Limit}) exceeded; rejecting request.", maxConcurrency);
                return AuthenticateResult.Fail("Password verification queue full.");
            }

            try
            {
                // SR15-38 / SG-35: Always execute the exact same PasswordHasher.VerifyPassword pipeline with dummyStoredHash
                // when the user is not found, ensuring uniform parsing, base64 decoding and cryptographic hashing times
                // to defeat timing-based user enumeration.
                var storedHashToVerify = configuredUser?.Password ?? _dummyStoredHash;
                passwordVerified = PasswordHasher.VerifyPassword(password, storedHashToVerify, username, _isDevelopment, diag =>
                {
                    switch (diag)
                    {
                        case PasswordVerificationDiagnostic.PlaintextOrUnsaltedProhibitedInProduction:
                            Logger.LogError("Basic authentication rejected user: Plaintext or unsalted passwords are strictly prohibited outside of Development.");
                            break;
                        case PasswordVerificationDiagnostic.Argon2idParametersOutsideBounds:
                            Logger.LogError("Basic authentication rejected user: Argon2id cost parameters outside permitted bounds.");
                            break;
                        case PasswordVerificationDiagnostic.Pbkdf2IterationsOutsideBounds:
                            Logger.LogError("Basic authentication rejected user: PBKDF2 iteration count outside permitted range.");
                            break;
                    }
                });
            }
            finally
            {
                semaphore.Release();
            }
        }

        bool passwordMatches = configuredUser != null && (isCached || passwordVerified);

        if (!passwordMatches || configuredUser == null)
        {
            await guard.RecordFailureAsync(attemptKey, null, Context.RequestAborted).ConfigureAwait(false);
            await guard.RecordFailureAsync(ipKey, guard.MaxFailedAttemptsPerIp, Context.RequestAborted).ConfigureAwait(false);

            if (!_isDevelopment)
            {
                var remaining = TimeSpan.FromMilliseconds(50) - stopwatch.Elapsed;
                if (remaining > TimeSpan.Zero)
                {
                    await Task.Delay(remaining, Context.RequestAborted).ConfigureAwait(false);
                }
            }

            return AuthenticateResult.Fail("Invalid username or password.");
        }

        await guard.RecordSuccessAsync(attemptKey, Context.RequestAborted).ConfigureAwait(false);
        guard.CacheSuccess(authHeader, configuredUser!.Username);
        if (credentialVersion != null)
        {
            await guard.CacheSharedSuccessAsync(authHeader, credentialVersion, configuredUser.Username, Context.RequestAborted).ConfigureAwait(false);
        }

        // F-AUTH-DX: claims come from the shared factory so header login and cookie session are identical.
        var claims = BasicAuthPrincipalFactory.BuildClaims(configuredUser!);
        claims.Add(new Claim(BasicAuthSession.AuthMethodClaimType, BasicAuthSession.AuthMethodBasic));

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, Scheme.Name);

        return AuthenticateResult.Success(ticket);
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        // Headers and status code cannot be changed once the response has started.
        if (Response.HasStarted)
        {
            return;
        }

        var realm = string.IsNullOrWhiteSpace(_gatewayOptions.Authentication.BasicAuth.Realm)
            ? "Autheris"
            : _gatewayOptions.Authentication.BasicAuth.Realm;

        // F-AUTH-DX: script requests (fetch/XHR from Nitro, Swagger) get a plain 401 without the
        // Basic challenge so the browser does not pop up its native login dialog in the middle of a page.
        if (!Request.Headers.ContainsKey("X-Requested-With"))
        {
            // Appended: other schemes of the same request (e.g. the MCP OAuth challenge) may add their own challenge.
            Response.Headers.Append("WWW-Authenticate", $"Basic realm=\"{realm}\"");
        }

        Response.StatusCode = Microsoft.AspNetCore.Http.StatusCodes.Status401Unauthorized;

        if (Response.HasStarted)
        {
            return;
        }

        // OData v4 Protocol Compliance:
        // Requests under /odata MUST return an OData-compliant JSON error payload with OData-Version: 4.0,
        // NEVER HTML. When Microsoft Excel / Power Query encounters an HTML response to an unauthenticated
        // challenge, it fails with "The feed's metadata document appears to be invalid" / "We couldn't parse
        // OData response result" and refuses to prompt the user for HTTP Basic credentials.
        if (GatewayEndpointMetadata.HasTransport(Context, DataSourceTransportFlags.OData) ||
            Request.Path.StartsWithSegments("/odata", StringComparison.OrdinalIgnoreCase))
        {
            Response.Headers["OData-Version"] = "4.0";
            Response.ContentType = "application/json;odata.metadata=minimal;charset=utf-8";
            var odataError = new
            {
                error = new
                {
                    code = "UNAUTHORIZED",
                    message = "Authentication required. Provide HTTP Basic credentials."
                }
            };
            await Response.WriteAsJsonAsync(odataError, options: null, contentType: "application/json;odata.metadata=minimal;charset=utf-8");
            return;
        }

        var acceptsHtml = Request.Headers.Accept.Any(a => a != null && a.Contains("text/html", StringComparison.OrdinalIgnoreCase));
        if (acceptsHtml)
        {
            Response.ContentType = "text/html; charset=utf-8";
            var encodedRealm = System.Net.WebUtility.HtmlEncode(realm);
            var devTip = _isDevelopment
                ? "<p><strong>Development Tip:</strong> Provide HTTP Basic credentials (e.g. <code>Authorization: Basic ...</code>). With <code>BasicAuth.Session</code> enabled, one login is enough: the gateway then issues a session cookie.</p>"
                : string.Empty;

            var html = $$"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="utf-8" />
                <title>401 Unauthorized - Autheris Gateway</title>
                <style>
                    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; margin: 40px; line-height: 1.6; color: #333; }
                    .box { max-width: 600px; margin: 0 auto; border: 1px solid #e1e4e8; border-radius: 6px; padding: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.05); }
                    h1 { color: #d73a49; font-size: 20px; margin-top: 0; }
                    code { background-color: #f6f8fa; padding: 2px 6px; border-radius: 3px; font-size: 85%; }
                </style>
            </head>
            <body>
                <div class="box">
                    <h1>401 Unauthorized</h1>
                    <p>Authentication is required to access this endpoint.</p>
                    <p>Realm: <code>{{encodedRealm}}</code></p>
                    {{devTip}}
                </div>
            </body>
            </html>
            """;
            await Response.WriteAsync(html);
        }
        else if (_isDevelopment)
        {
            Response.ContentType = "application/problem+json; charset=utf-8";
            var activeSchemes = new List<string>();
            if (_gatewayOptions.Authentication.BasicAuth.Enabled) activeSchemes.Add("Basic");
            if (_gatewayOptions.Authentication.EntraId.Enabled) activeSchemes.Add("Bearer (EntraId)");
            if (_gatewayOptions.Authentication.Adfs.Enabled) activeSchemes.Add("Bearer (ADFS)");
            if (_gatewayOptions.Authentication.ForwardAuth.Enabled) activeSchemes.Add("ForwardAuth");
            if (!_gatewayOptions.Authentication.RequireKerberosOnly) activeSchemes.Add("Negotiate");

            var diagnosticObj = new
            {
                type = "https://tools.ietf.org/html/rfc7235#section-3.1",
                title = "Unauthorized",
                status = 401,
                detail = "Authentication required. No valid credentials provided in Authorization header.",
                realm,
                active_schemes = activeSchemes,
                hint = "Include an 'Authorization: Basic <base64(user:pass)>' or 'Authorization: Bearer <token>' header."
            };
            await Response.WriteAsJsonAsync(diagnosticObj, options: null, contentType: "application/problem+json; charset=utf-8");
        }
    }
}
