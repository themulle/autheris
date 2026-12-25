namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Autheris.Domain.Options;

public sealed class DatasourceTestingService : IDatasourceTestingService
{
    private static readonly HashSet<string> ForbiddenProbeHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie",
        "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Transfer-Encoding", "Connection"
    };

    private readonly ITableMetadataRepository _metadataRepository;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IAuditWriter _auditWriter;
    private readonly IKeyVaultSecretProvider? _secretProvider;
    private readonly IHostEnvironment? _environment;
    private readonly ILogger<DatasourceTestingService> _logger;
    private readonly ISqlConnectionFactory? _sqlConnectionFactory;
    private readonly IOptions<GatewayOptions>? _gateway;
    private readonly ISqlSourceDescriber? _sqlSourceDescriber;
    private readonly IHttpOAuth2TokenProvider? _oauth2TokenProvider;

    public DatasourceTestingService(
        ITableMetadataRepository metadataRepository,
        IHttpClientFactory httpClientFactory,
        IAuditWriter auditWriter,
        IKeyVaultSecretProvider? secretProvider = null,
        IHostEnvironment? environment = null,
        ILogger<DatasourceTestingService>? logger = null,
        ISqlConnectionFactory? sqlConnectionFactory = null,
        IOptions<GatewayOptions>? gateway = null,
        ISqlSourceDescriber? sqlSourceDescriber = null,
        IHttpOAuth2TokenProvider? oauth2TokenProvider = null)
    {
        _sqlConnectionFactory = sqlConnectionFactory;
        _gateway = gateway;
        _sqlSourceDescriber = sqlSourceDescriber;
        _oauth2TokenProvider = oauth2TokenProvider;
        _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _auditWriter = auditWriter ?? throw new ArgumentNullException(nameof(auditWriter));
        _secretProvider = secretProvider;
        _environment = environment;
        _logger = logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger<DatasourceTestingService>.Instance;
    }

    public static bool IsValidDatasourceId(string id)
    {
        if (string.IsNullOrWhiteSpace(id) || id.Length > 128)
        {
            return false;
        }

        if (id.IndexOfAny(['\0', '\r', '\n', '/', '\\']) >= 0 || id.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        return id.All(c => char.IsLetterOrDigit(c) || c is '_' or '-' or '.' or ':' or '#' or '$');
    }

    public async Task<DatasourceTestResult> TestDatasourceAsync(
        string datasourceId,
        DatasourceTestRequest request,
        ClaimsPrincipal user,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(datasourceId);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);
        ct.ThrowIfCancellationRequested();

        if (!IsValidDatasourceId(datasourceId))
        {
            throw new ArgumentException("Invalid datasource identifier format.", nameof(datasourceId));
        }

        // 1. Resolve Datasource Metadata
        var matchedTable = await CatalogTablePageReader.FindFirstAsync(
            _metadataRepository,
            new CatalogTableQuery(IncludeInactive: false),
            t =>
            {
                if (!t.Table.IsActive)
                {
                    return false;
                }

                var domain = t.Identifier.Domain;
                var endpoint = t.Table.HttpEndpoint;
                var compositeKey = endpoint != null && !string.IsNullOrWhiteSpace(endpoint.BaseUrl)
                    ? $"{domain}:{endpoint.BaseUrl}"
                    : $"{domain}:{t.Table.DataSourceType}";

                return string.Equals(t.Identifier.ToString(), datasourceId, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(compositeKey, datasourceId, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(t.Identifier.TableName, datasourceId, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(domain, datasourceId, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(endpoint?.Name, datasourceId, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(endpoint?.Id.ToString(), datasourceId, StringComparison.OrdinalIgnoreCase);
            },
            ct: ct).ConfigureAwait(false);

        if (matchedTable != null)
        {
            var dsType = matchedTable.Table.DataSourceType;

            await AppendAuditAsync(AuditEventTypes.DatasourceTestRequested, datasourceId, user, isSuccess: true, null, ct).ConfigureAwait(false);

            if (dsType == DataSourceType.HttpDeclarative || dsType == DataSourceType.HttpPlugin)
            {
                return await TestHttpDatasourceAsync(datasourceId, matchedTable, request, user, ct).ConfigureAwait(false);
            }

            // Fallback for SQL or other types
            return await TestSqlDatasourceAsync(datasourceId, matchedTable, request, user, ct).ConfigureAwait(false);
        }

        // 2. Pre-flight connectivity testing when catalog tables have not yet been populated
        if (_gateway?.Value.DataSources?.Connections is { } connections)
        {
            DataSourceConnectionOptions? configuredConnection = null;
            if (connections.TryGetValue(datasourceId, out configuredConnection))
            {
            }
            else
            {
                foreach (var (key, conn) in connections)
                {
                    if (string.Equals(key, datasourceId, StringComparison.OrdinalIgnoreCase))
                    {
                        configuredConnection = conn;
                        break;
                    }
                }
            }

            if (configuredConnection != null)
            {
                await AppendAuditAsync(AuditEventTypes.DatasourceTestRequested, datasourceId, user, isSuccess: true, null, ct).ConfigureAwait(false);
                return await TestSqlDatasourceAsync(datasourceId, null, request, user, ct).ConfigureAwait(false);
            }
        }

        throw new KeyNotFoundException($"Datasource '{datasourceId}' was not found in catalog or configuration.");
    }

    private async Task<DatasourceTestResult> TestHttpDatasourceAsync(
        string datasourceId,
        TableMetadata table,
        DatasourceTestRequest request,
        ClaimsPrincipal user,
        CancellationToken ct)
    {
        var endpoint = table.Table.HttpEndpoint;
        if (endpoint == null || string.IsNullOrWhiteSpace(endpoint.BaseUrl))
        {
            var msg = "Datasource has no configured HTTP endpoint or BaseUrl.";
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, msg, ct).ConfigureAwait(false);
            return new DatasourceTestResult(
                DatasourceId: datasourceId,
                Type: table.Table.DataSourceType,
                IsSuccess: false,
                HttpStatusCode: null,
                LatencyMs: 0,
                ErrorMessage: msg,
                Diagnostics: new DatasourceDiagnostics(
                    TargetHost: string.Empty,
                    TargetPort: 0,
                    DnsResolutionSuccess: false,
                    TlsHandshakeSuccess: false,
                    TlsProtocolVersion: null,
                    AuthHeaderApplied: false,
                    SecretResolutionStatus: "None",
                    ProbeDetails: new Dictionary<string, string>()));
        }

        if (!Uri.TryCreate(endpoint.BaseUrl, UriKind.Absolute, out var baseUri))
        {
            var msg = $"Datasource BaseUrl '{endpoint.BaseUrl}' is not a valid absolute URI.";
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, msg, ct).ConfigureAwait(false);
            return new DatasourceTestResult(
                DatasourceId: datasourceId,
                Type: table.Table.DataSourceType,
                IsSuccess: false,
                HttpStatusCode: null,
                LatencyMs: 0,
                ErrorMessage: msg,
                Diagnostics: new DatasourceDiagnostics(
                    TargetHost: string.Empty,
                    TargetPort: 0,
                    DnsResolutionSuccess: false,
                    TlsHandshakeSuccess: false,
                    TlsProtocolVersion: null,
                    AuthHeaderApplied: false,
                    SecretResolutionStatus: "None",
                    ProbeDetails: new Dictionary<string, string>()));
        }

        var relativePath = request.RelativeProbePath ?? endpoint.PathTemplate ?? "/";
        // SR-M-14: fail closed on anything that could re-target the probe (and the vaulted API key) to another
        // scheme/host/port: backslashes, schemes, network-path references, userinfo, control characters, traversal.
        if (!OutboundPathPolicy.TryBuild(baseUri, relativePath, preserveBasePath: true, allowDotSegments: false, out var probeUri, out var pathError))
        {
            var ssrfError = "Invalid relative probe path. Absolute URLs, backslashes, network-path references and path traversal sequences are rejected.";
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, ssrfError, ct).ConfigureAwait(false);
            return new DatasourceTestResult(
                DatasourceId: datasourceId,
                Type: table.Table.DataSourceType,
                IsSuccess: false,
                HttpStatusCode: null,
                LatencyMs: 0,
                ErrorMessage: ssrfError,
                Diagnostics: new DatasourceDiagnostics(
                    TargetHost: baseUri.Host,
                    TargetPort: baseUri.Port,
                    DnsResolutionSuccess: false,
                    TlsHandshakeSuccess: false,
                    TlsProtocolVersion: null,
                    AuthHeaderApplied: false,
                    SecretResolutionStatus: "Rejected",
                    ProbeDetails: new Dictionary<string, string> { ["Error"] = ssrfError, ["Reason"] = pathError ?? string.Empty }));
        }

        bool isDev = _environment?.IsDevelopment() ?? false;

        // SSRF Check
        try
        {
            await EgressUrlPolicy.ValidateResolvedAsync(probeUri, isDev, ct).ConfigureAwait(false);
        }
        catch (SecurityException secEx)
        {
            _logger.LogWarning(secEx, "SSRF attempt blocked for datasource test on {Uri}", LogSanitizer.Sanitize(probeUri.ToString()));
            var redactedMsg = SecretScrubber.Redact(secEx.Message);
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, redactedMsg, ct).ConfigureAwait(false);
            return new DatasourceTestResult(
                DatasourceId: datasourceId,
                Type: table.Table.DataSourceType,
                IsSuccess: false,
                HttpStatusCode: null,
                LatencyMs: 0,
                ErrorMessage: redactedMsg,
                Diagnostics: new DatasourceDiagnostics(
                    TargetHost: probeUri.Host,
                    TargetPort: probeUri.Port,
                    DnsResolutionSuccess: false,
                    TlsHandshakeSuccess: false,
                    TlsProtocolVersion: null,
                    AuthHeaderApplied: false,
                    SecretResolutionStatus: "BlockedBySsrfFilter",
                    ProbeDetails: new Dictionary<string, string> { ["SsrfBlocked"] = "true" }));
        }

        var client = _httpClientFactory.CreateClient("DeclarativeHttp");
        var timeout = request.Timeout ?? TimeSpan.FromSeconds(5);
        if (timeout > TimeSpan.FromSeconds(15))
        {
            timeout = TimeSpan.FromSeconds(15);
        }

        bool authApplied = false;
        string secretStatus = "None";
        string? tokenAcquisitionStatus = null;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        var sw = Stopwatch.StartNew();
        try
        {
            using var reqMsg = new HttpRequestMessage(HttpMethod.Head, probeUri);

            // Apply auth
            if (endpoint.AuthMode is HttpAuthMode.OAuth2ClientCredentials or HttpAuthMode.OAuth2Password)
            {
                if (_oauth2TokenProvider == null)
                {
                    sw.Stop();
                    const string noProviderMsg = "OAuth2 token provider is not configured.";
                    await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, noProviderMsg, ct).ConfigureAwait(false);
                    return new DatasourceTestResult(
                        DatasourceId: datasourceId,
                        Type: table.Table.DataSourceType,
                        IsSuccess: false,
                        HttpStatusCode: null,
                        LatencyMs: sw.ElapsedMilliseconds,
                        ErrorMessage: noProviderMsg,
                        Diagnostics: new DatasourceDiagnostics(
                            TargetHost: probeUri.Host,
                            TargetPort: probeUri.Port,
                            DnsResolutionSuccess: true,
                            TlsHandshakeSuccess: false,
                            TlsProtocolVersion: null,
                            AuthHeaderApplied: false,
                            SecretResolutionStatus: "TokenProviderNotConfigured",
                            ProbeDetails: new Dictionary<string, string>
                            {
                                ["FailedStep"] = "token_acquisition",
                                ["TokenAcquisition"] = "Failed"
                            }));
                }

                try
                {
                    var accessToken = await _oauth2TokenProvider.GetAccessTokenAsync(
                        endpoint,
                        forceRefresh: true,
                        requiredDomain: table.Identifier.Domain,
                        ct: cts.Token).ConfigureAwait(false);
                    reqMsg.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
                    authApplied = true;
                    secretStatus = "TokenAcquired";
                    tokenAcquisitionStatus = "Success";
                }
                catch (Exception tokenEx) when (tokenEx is not AuditUnavailableException)
                {
                    sw.Stop();
                    var redactedTokenErr = SecretScrubber.Redact(tokenEx.Message);
                    var tokenDetails = new Dictionary<string, string>
                    {
                        ["FailedStep"] = "token_acquisition",
                        ["TokenAcquisition"] = "Failed"
                    };
                    if (tokenEx is HttpOAuth2TokenException { OAuthErrorCode: { } oauthCode })
                    {
                        tokenDetails["OAuthErrorCode"] = oauthCode;
                    }

                    await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, $"Token acquisition failed: {redactedTokenErr}", ct).ConfigureAwait(false);
                    return new DatasourceTestResult(
                        DatasourceId: datasourceId,
                        Type: table.Table.DataSourceType,
                        IsSuccess: false,
                        HttpStatusCode: tokenEx is HttpOAuth2TokenException oauthEx ? oauthEx.StatusCode : null,
                        LatencyMs: sw.ElapsedMilliseconds,
                        ErrorMessage: $"Token acquisition failed: {redactedTokenErr}",
                        Diagnostics: new DatasourceDiagnostics(
                            TargetHost: probeUri.Host,
                            TargetPort: probeUri.Port,
                            DnsResolutionSuccess: true,
                            TlsHandshakeSuccess: false,
                            TlsProtocolVersion: null,
                            AuthHeaderApplied: false,
                            SecretResolutionStatus: tokenEx is SecurityException ? "BlockedBySsrfFilter" : "TokenAcquisitionFailed",
                            ProbeDetails: tokenDetails));
                }
            }
            else if (endpoint.AuthMode == HttpAuthMode.ClientCredentials &&
                     !string.IsNullOrWhiteSpace(endpoint.ApiKeySecretName))
            {
                if (!IsInOwnDomainNamespace(endpoint.ApiKeySecretName, table.Identifier.Domain))
                {
                    secretStatus = "SecretRefRejected";
                }
                else if (_secretProvider != null)
                {
                    try
                    {
                        var bytes = _secretProvider.GetSecretBytes(endpoint.ApiKeySecretName);
                        if (bytes != null && bytes.Length > 0)
                        {
                            var tokenStr = Encoding.UTF8.GetString(bytes).Trim();
                            reqMsg.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", tokenStr);
                            authApplied = true;
                            secretStatus = "Resolved";
                        }
                        else
                        {
                            secretStatus = "SecretEmptyOrNotFound";
                        }
                    }
                    catch
                    {
                        secretStatus = "SecretNotFound";
                    }
                }
            }
            else if (endpoint.AuthMode == HttpAuthMode.StaticApiKey &&
                     !string.IsNullOrWhiteSpace(endpoint.ApiKeyHeaderName) &&
                     !string.IsNullOrWhiteSpace(endpoint.ApiKeySecretName))
            {
                (authApplied, secretStatus) = TryApplyStaticApiKey(reqMsg, endpoint, table.Identifier.Domain);
            }
            else if (endpoint.AuthMode == HttpAuthMode.Basic && !string.IsNullOrWhiteSpace(endpoint.ApiKeySecretName))
            {
                (authApplied, secretStatus) = TryApplyBasicCredential(reqMsg, endpoint, table.Identifier.Domain);
            }

            if (request.AdditionalHeaders != null)
            {
                foreach (var (k, v) in request.AdditionalHeaders)
                {
                    if (string.IsNullOrWhiteSpace(k) || ForbiddenProbeHeaders.Contains(k) || DeclarativeHttpDataSourceExecutor.IsDisallowedForwardHeader(k))
                    {
                        continue;
                    }

                    // CRLF injection prevention
                    if (k.Contains('\r', StringComparison.Ordinal) || k.Contains('\n', StringComparison.Ordinal) || (v != null && (v.Contains('\r', StringComparison.Ordinal) || v.Contains('\n', StringComparison.Ordinal))))
                    {
                        continue;
                    }

                    reqMsg.Headers.TryAddWithoutValidation(k, v);
                }
            }

            HttpResponseMessage response;
            try
            {
                response = await client.SendAsync(reqMsg, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            }
            catch (HttpRequestException) when (cts.IsCancellationRequested)
            {
                throw new TimeoutException($"Connection probe timed out after {timeout.TotalSeconds} seconds.");
            }

            // Fallback if HEAD is 405 Method Not Allowed
            if (response.StatusCode == System.Net.HttpStatusCode.MethodNotAllowed)
            {
                using var getMsg = new HttpRequestMessage(HttpMethod.Get, probeUri);
                getMsg.Headers.TryAddWithoutValidation("Range", "bytes=0-0");
                if (authApplied && reqMsg.Headers.Authorization != null)
                {
                    getMsg.Headers.Authorization = reqMsg.Headers.Authorization;
                }
                if (authApplied && endpoint.ApiKeyHeaderName != null &&
                    !string.Equals(endpoint.ApiKeyHeaderName, "Authorization", StringComparison.OrdinalIgnoreCase))
                {
                    reqMsg.Headers.TryGetValues(endpoint.ApiKeyHeaderName, out var vals);
                    if (vals != null)
                    {
                        getMsg.Headers.TryAddWithoutValidation(endpoint.ApiKeyHeaderName, vals);
                    }
                }
                response = await client.SendAsync(getMsg, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            }

            sw.Stop();
            int statusCode = (int)response.StatusCode;
            bool isSuccess = response.IsSuccessStatusCode;

            var details = new Dictionary<string, string>
            {
                ["StatusCode"] = statusCode.ToString(),
                ["Method"] = response.RequestMessage?.Method.Method ?? "HEAD",
                ["Scheme"] = probeUri.Scheme
            };
            if (tokenAcquisitionStatus != null)
            {
                details["TokenAcquisition"] = tokenAcquisitionStatus;
            }
            if (!isSuccess)
            {
                details["FailedStep"] = "upstream_probe";
            }

            var diagnostics = new DatasourceDiagnostics(
                TargetHost: probeUri.Host,
                TargetPort: probeUri.Port,
                DnsResolutionSuccess: true,
                TlsHandshakeSuccess: probeUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase),
                TlsProtocolVersion: probeUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ? "TLS 1.2/1.3" : null,
                AuthHeaderApplied: authApplied,
                SecretResolutionStatus: secretStatus,
                ProbeDetails: details);

            string? errorMsg = isSuccess ? null : $"Target returned HTTP {statusCode} ({response.ReasonPhrase})";

            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess, errorMsg, ct).ConfigureAwait(false);

            return new DatasourceTestResult(
                DatasourceId: datasourceId,
                Type: table.Table.DataSourceType,
                IsSuccess: isSuccess,
                HttpStatusCode: statusCode,
                LatencyMs: sw.ElapsedMilliseconds,
                ErrorMessage: errorMsg != null ? SecretScrubber.Redact(errorMsg) : null,
                Diagnostics: diagnostics);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            sw.Stop();
            var timeoutMsg = $"Connection probe timed out after {timeout.TotalSeconds}s.";
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, timeoutMsg, ct).ConfigureAwait(false);

            return new DatasourceTestResult(
                DatasourceId: datasourceId,
                Type: table.Table.DataSourceType,
                IsSuccess: false,
                HttpStatusCode: 504,
                LatencyMs: sw.ElapsedMilliseconds,
                ErrorMessage: timeoutMsg,
                Diagnostics: new DatasourceDiagnostics(
                    TargetHost: probeUri.Host,
                    TargetPort: probeUri.Port,
                    DnsResolutionSuccess: true,
                    TlsHandshakeSuccess: false,
                    TlsProtocolVersion: null,
                    AuthHeaderApplied: authApplied,
                    SecretResolutionStatus: secretStatus,
                    ProbeDetails: new Dictionary<string, string> { ["Timeout"] = $"{timeout.TotalSeconds}s" }));
        }
        catch (Exception ex) when (ex is not AuditUnavailableException)
        {
            sw.Stop();
            var sanitized = SecretScrubber.Redact(ex.Message);
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, sanitized, ct).ConfigureAwait(false);

            return new DatasourceTestResult(
                DatasourceId: datasourceId,
                Type: table.Table.DataSourceType,
                IsSuccess: false,
                HttpStatusCode: null,
                LatencyMs: sw.ElapsedMilliseconds,
                ErrorMessage: sanitized,
                Diagnostics: new DatasourceDiagnostics(
                    TargetHost: probeUri.Host,
                    TargetPort: probeUri.Port,
                    DnsResolutionSuccess: false,
                    TlsHandshakeSuccess: false,
                    TlsProtocolVersion: null,
                    AuthHeaderApplied: authApplied,
                    SecretResolutionStatus: secretStatus,
                    ProbeDetails: new Dictionary<string, string> { ["Exception"] = ex.GetType().Name }));
        }
    }

    private async Task<DatasourceTestResult> TestSqlDatasourceAsync(
        string datasourceId,
        TableMetadata? table,
        DatasourceTestRequest request,
        ClaimsPrincipal user,
        CancellationToken ct)
    {
        string? sourceName = table?.Table.SourceName;
        DataSourceConnectionOptions? connection = null;
        if (_gateway?.Value.DataSources?.Connections is { } connections)
        {
            if (!string.IsNullOrWhiteSpace(sourceName) && connections.TryGetValue(sourceName, out connection))
            {
            }
            else if (connections.TryGetValue(datasourceId, out connection))
            {
            }
            else
            {
                foreach (var (key, conn) in connections)
                {
                    if (string.Equals(key, datasourceId, StringComparison.OrdinalIgnoreCase) ||
                        (!string.IsNullOrWhiteSpace(sourceName) && string.Equals(key, sourceName, StringComparison.OrdinalIgnoreCase)))
                    {
                        connection = conn;
                        break;
                    }
                }
            }
        }

        var dsType = table?.Table.DataSourceType ?? DataSourceType.Sql;

        if (_sqlConnectionFactory is null || connection is null)
        {
            const string notConfigured = "The data source has no configured connection; nothing was tested.";
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, notConfigured, ct).ConfigureAwait(false);
            return new DatasourceTestResult(
                DatasourceId: datasourceId,
                Type: dsType,
                IsSuccess: false,
                HttpStatusCode: null,
                LatencyMs: 0,
                ErrorMessage: notConfigured,
                Diagnostics: new DatasourceDiagnostics(
                    TargetHost: string.Empty,
                    TargetPort: 0,
                    DnsResolutionSuccess: false,
                    TlsHandshakeSuccess: false,
                    TlsProtocolVersion: null,
                    AuthHeaderApplied: false,
                    SecretResolutionStatus: "Unknown",
                    ProbeDetails: new Dictionary<string, string> { ["Category"] = "NotConfigured" }));
        }

        var description = _sqlSourceDescriber?.Describe(connection)
            ?? new SqlSourceDescription(string.Empty, null, connection.Provider, "Unknown");
        var details = new Dictionary<string, string>
        {
            ["Dialect"] = description.Dialect,
            ["AuthPath"] = description.AuthPath
        };
        if (description.LoginName is not null)
        {
            details["LoginName"] = description.LoginName;
        }

        var timeout = request.Timeout ?? TimeSpan.FromSeconds(5);
        if (timeout > TimeSpan.FromSeconds(15))
        {
            timeout = TimeSpan.FromSeconds(15);
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var sw = Stopwatch.StartNew();
        try
        {
            await using var opened = await _sqlConnectionFactory.CreateOpenConnectionAsync(connection, cts.Token).ConfigureAwait(false);
            sw.Stop();
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: true, null, ct).ConfigureAwait(false);

            return new DatasourceTestResult(
                DatasourceId: datasourceId,
                Type: dsType,
                IsSuccess: true,
                HttpStatusCode: null,
                LatencyMs: Math.Max(1, sw.ElapsedMilliseconds),
                ErrorMessage: null,
                Diagnostics: BuildSqlDiagnostics(description, connected: true, details));
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            sw.Stop();
            string timeoutMsg = $"Connection probe timed out after {timeout.TotalSeconds}s.";
            details["Category"] = "Timeout";
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, timeoutMsg, ct).ConfigureAwait(false);
            return SqlFailure(datasourceId, dsType, sw, timeoutMsg, description, details);
        }
        catch (Exception ex) when (ex is not (OperationCanceledException or AuditUnavailableException))
        {
            sw.Stop();
            // Classified exceptions carry a credential-free message; any other driver message is redacted and only the type is reported.
            var diagnostic = FindDiagnostic(ex);
            string message;
            if (diagnostic is Exception diagnosticException)
            {
                message = SecretScrubber.Redact(diagnosticException.Message);
                details["Category"] = diagnostic.CategoryName;
                foreach (var (key, value) in diagnostic.DiagnosticFields)
                {
                    details[key] = value;
                }
            }
            else
            {
                message = SecretScrubber.Redact(ex.Message);
                details["Category"] = "ConnectionFailed";
                details["Exception"] = ex.GetType().Name;
            }

            // The id comes from the route: strip line breaks so it cannot forge log entries (CodeQL log injection).
            var safeDatasourceId = LogSanitizer.Sanitize(datasourceId);
            _logger.LogWarning("Datasource test failed for {DatasourceId} ({Category}, {ExceptionType}).", safeDatasourceId, details["Category"], ex.GetType().Name);
            await AppendAuditAsync(AuditEventTypes.DatasourceTested, datasourceId, user, isSuccess: false, message, ct).ConfigureAwait(false);
            return SqlFailure(datasourceId, dsType, sw, message, description, details);
        }
    }

    private static ISqlSourceDiagnosticException? FindDiagnostic(Exception ex)
    {
        for (var current = ex; current is not null; current = current.InnerException)
        {
            if (current is ISqlSourceDiagnosticException diagnostic)
            {
                return diagnostic;
            }
        }

        return null;
    }

    private static DatasourceDiagnostics BuildSqlDiagnostics(SqlSourceDescription description, bool connected, Dictionary<string, string> details) =>
        new(
            TargetHost: description.Host,
            TargetPort: description.Port ?? 0,
            DnsResolutionSuccess: connected,
            TlsHandshakeSuccess: false, // not observable through the driver abstraction; reported as unknown (false, no protocol version)
            TlsProtocolVersion: null,
            AuthHeaderApplied: false,
            SecretResolutionStatus: connected ? "Resolved" : "Unknown",
            ProbeDetails: details);

    private static DatasourceTestResult SqlFailure(
        string datasourceId, DataSourceType dsType, Stopwatch sw, string message, SqlSourceDescription description, Dictionary<string, string> details) =>
        new(
            DatasourceId: datasourceId,
            Type: dsType,
            IsSuccess: false,
            HttpStatusCode: null,
            LatencyMs: sw.ElapsedMilliseconds,
            ErrorMessage: message,
            Diagnostics: BuildSqlDiagnostics(description, connected: false, details));

    private async Task AppendAuditAsync(string eventType, string datasourceId, ClaimsPrincipal user, bool isSuccess, string? error, CancellationToken ct)
    {
        var sidStr = user.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? "system";

        var entry = new AuditLogEntry
        {
            Id = Guid.NewGuid(),
            OccurredAt = DateTimeOffset.UtcNow,
            EventType = eventType,
            ActorSid = new Sid(sidStr),
            TargetTable = $"datasource:{datasourceId}",
            Decision = isSuccess ? "ALLOW" : "DENY",
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                DatasourceId = datasourceId,
                Success = isSuccess,
                Error = error
            })
        };

        await _auditWriter.RecordRequiredAsync(entry, ct).ConfigureAwait(false);
    }

    /// <summary>A vaulted reference is only used when it lies in the secret namespace of the datasource's own domain, as at execution.</summary>
    private static bool IsInOwnDomainNamespace(string? secretRef, string domain)
    {
        if (!Autheris.Application.Security.DatasourceSecretRefPolicy.IsInDatasourceNamespace(secretRef) || string.IsNullOrWhiteSpace(domain))
        {
            return false;
        }

        try
        {
            Autheris.Application.Security.DatasourceSecretRefPolicy.ValidateClientRef(
                secretRef, Autheris.Application.Security.DatasourceSecretRefPolicy.DomainPrefix(domain.Trim()));
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    /// <summary>Applies the vaulted API key of a <see cref="HttpAuthMode.StaticApiKey"/> endpoint to the probe; the status names the outcome only.</summary>
    private (bool Applied, string Status) TryApplyStaticApiKey(HttpRequestMessage request, HttpEndpointDescriptor endpoint, string domain)
    {
        if (!IsInOwnDomainNamespace(endpoint.ApiKeySecretName, domain))
        {
            // Never resolve references outside the datasource namespace (config keys, env vars, files).
            return (false, "SecretRefRejected");
        }

        if (_secretProvider == null)
        {
            return (false, "None");
        }

        try
        {
            var bytes = _secretProvider.GetSecretBytes(endpoint.ApiKeySecretName!);
            if (bytes != null && bytes.Length > 0)
            {
                request.Headers.TryAddWithoutValidation(endpoint.ApiKeyHeaderName!, Encoding.UTF8.GetString(bytes).Trim());
                return (true, "Resolved");
            }

            return (false, "SecretEmptyOrNotFound");
        }
        catch
        {
            return (false, "SecretNotFound");
        }
    }

    /// <summary>
    /// Applies the Basic credential of a <see cref="HttpAuthMode.Basic"/> endpoint to the probe. The status names the outcome only; the
    /// secret and the encoded credential never reach the result, the audit record or a log entry (#1924).
    /// </summary>
    private (bool Applied, string Status) TryApplyBasicCredential(HttpRequestMessage request, HttpEndpointDescriptor endpoint, string domain)
    {
        if (!IsInOwnDomainNamespace(endpoint.ApiKeySecretName, domain))
        {
            return (false, "SecretRefRejected");
        }

        if (_secretProvider == null)
        {
            return (false, "None");
        }

        try
        {
            var bytes = _secretProvider.GetSecretBytes(endpoint.ApiKeySecretName!);
            if (bytes == null || bytes.Length == 0)
            {
                return (false, "SecretEmptyOrNotFound");
            }

            var encoded = Autheris.Application.Services.HttpBasicCredential.Encode(endpoint.BasicUsername, Encoding.UTF8.GetString(bytes));
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", encoded);
            return (true, "Resolved");
        }
        catch (System.Security.SecurityException)
        {
            return (false, "SecretInvalid");
        }
        catch
        {
            return (false, "SecretNotFound");
        }
    }
}
