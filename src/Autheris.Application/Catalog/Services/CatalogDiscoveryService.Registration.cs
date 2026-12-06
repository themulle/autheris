namespace Autheris.Application.Catalog.Services;

using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;

public sealed partial class CatalogDiscoveryService
{
    public async Task<DatasourceRegistrationResult> RegisterDatasourceAsync(DatasourceRegistrationRequest request, RequestContext context, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);
        ct.ThrowIfCancellationRequested();

        if (_openApiIngestionService == null)
        {
            throw new InvalidOperationException("OpenApiIngestionService is not available.");
        }

        var specContent = request.SpecContent;
        if (string.IsNullOrWhiteSpace(specContent) && !string.IsNullOrWhiteSpace(request.SpecUrl))
        {
            if (!Uri.TryCreate(request.SpecUrl, UriKind.Absolute, out var specUri))
            {
                throw new ArgumentException($"Invalid spec URL: {request.SpecUrl}", nameof(request));
            }

            await EgressUrlPolicy.ValidateResolvedAsync(specUri, isDev: false, ct).ConfigureAwait(false);
            specContent = await FetchRemoteOpenApiSpecAsync(specUri, ct).ConfigureAwait(false);
        }

        if (string.IsNullOrWhiteSpace(specContent))
        {
            throw new ArgumentException("Either SpecContent or SpecUrl must be provided.", nameof(request));
        }

        // SR-H-03: a client-supplied SecretRef is never trusted as vault key; it must lie inside the datasource's own namespace.
        // GHSA-v5c2: the namespace carries the owning tenant, so a ref can never address another tenant's secret.
        var secretNamespace = $"{DatasourceSecretRefPolicy.DomainPrefix(request.Domain)}{context.TenantId.Value.ToLowerInvariant()}:{request.Name.ToLowerInvariant()}:";
        DatasourceSecretRefPolicy.ValidateApiClientRef(request.Auth?.SecretRef, secretNamespace);

        if (!HttpEndpointConfigRules.TryBuildIngestionHttpOptions(request, out var httpOptions, out var httpOptionsError))
        {
            throw new ArgumentException(httpOptionsError ?? "Invalid HTTP configuration.", nameof(request));
        }

        var isConfigured = request.Auth != null &&
            (!string.IsNullOrEmpty(request.Auth.Value) ||
             !string.IsNullOrEmpty(request.Auth.ClientSecret) ||
             !string.IsNullOrEmpty(request.Auth.SecretRef));

        var datasourceId = $"ds-{Guid.NewGuid():N}";

        var resolvedConn = Autheris.Application.Sql.Services.SqlDataSourceResolver.ResolveConnectionOptions(_gatewayOptions, request.Domain)
            ?? Autheris.Application.Sql.Services.SqlDataSourceResolver.ResolveConnectionOptions(_gatewayOptions, request.Name);
        if (resolvedConn is { EnforcementMode: EnforcementMode.Delegated })
        {
            var effectiveDefault = ProtectionClass.Confidential;
            var probeSchema = string.IsNullOrWhiteSpace(resolvedConn.DefaultSchema) ? "default" : resolvedConn.DefaultSchema;
            if (_protectionProvider is not null &&
                TableIdentifier.TryCreate(request.Domain, probeSchema, request.Name, out var candidateTable))
            {
                var snap = await _protectionProvider.GetAsync(context.TenantId, candidateTable, ct).ConfigureAwait(false);
                Autheris.Application.Governance.Protection.DelegatedProtectionValidator.Validate(resolvedConn.EnforcementMode, request.Name, snap);
            }
            else
            {
                Autheris.Application.Governance.Protection.DelegatedProtectionValidator.Validate(resolvedConn.EnforcementMode, request.Name, effectiveDefault, null);
            }
        }

        if (!request.DryRun)
        {
            // Write-ahead: the required record exists before the secret is stored and the spec is ingested.
            // R-55: Never leak raw secrets in AuditLog.
            var auditEntry = new AuditLogEntry
            {
                TenantId = context.TenantId,
                ActorSid = context.SubjectId,
                EventType = AuditEventTypes.DatasourceRegistered,
                TargetTable = $"{request.Domain}.*",
                Decision = "ALLOW",
                TraceId = context.CorrelationId ?? Guid.NewGuid().ToString("N"),
                DetailsJson = JsonSerializer.Serialize(new
                {
                    DatasourceId = datasourceId,
                    DatasourceName = request.Name,
                    Domain = request.Domain,
                    IsConfigured = isConfigured,
                    AuthType = request.Auth?.Type
                })
            };

            await _auditWriter.RecordRequiredAsync(auditEntry, ct).ConfigureAwait(false);
        }

        // R-55: Securely vault credentials in IKeyVaultSecretProvider and strip plaintext.
        var effectiveAuth = request.Auth;
        if (!request.DryRun && request.Auth != null && _secretProvider != null)
        {
            var rawSecret = request.Auth.Value ?? request.Auth.ClientSecret;
            if (!string.IsNullOrEmpty(rawSecret))
            {
                var secretRef = request.Auth.SecretRef ?? $"{secretNamespace}secret";
                DatasourceSecretRefPolicy.ThrowIfExists(_secretProvider, secretRef);

                _secretProvider.SetSecret(secretRef, System.Text.Encoding.UTF8.GetBytes(rawSecret));
                effectiveAuth = request.Auth with { SecretRef = secretRef, Value = null, ClientSecret = null };
            }
        }

        // Forward to OpenApiIngestionService with stripped credentials
        var ingestionResult = httpOptions is null
            ? await _openApiIngestionService.IngestOpenApiJsonAsync(
                openApiJson: specContent,
                domain: request.Domain,
                defaultBaseUrl: request.BaseUrl,
                auth: effectiveAuth,
                dryRun: request.DryRun,
                ct: ct
            ).ConfigureAwait(false)
            : await _openApiIngestionService.IngestOpenApiJsonAsync(
                openApiJson: specContent,
                domain: request.Domain,
                defaultBaseUrl: request.BaseUrl,
                auth: effectiveAuth,
                dryRun: request.DryRun,
                httpOptions: httpOptions,
                ct: ct
            ).ConfigureAwait(false);

        return new DatasourceRegistrationResult(
            DatasourceId: datasourceId,
            Name: request.Name,
            Domain: request.Domain,
            Success: ingestionResult.Success,
            DryRun: request.DryRun,
            CreatedDatasetsCount: ingestionResult.IngestedTablesCount,
            CreatedDatasets: ingestionResult.IngestedTableNames,
            SkippedDatasets: ingestionResult.SkippedTableNames ?? [],
            Warnings: ingestionResult.Warnings,
            IsConfigured: isConfigured,
            ErrorMessage: ingestionResult.ErrorMessage
        );
    }
}
