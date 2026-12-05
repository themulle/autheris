namespace Autheris.Application.Governance.Services;

using Autheris.Application.Governance.Ownership;
using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Application.Events;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Identity;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.Security.Totp.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Events;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>
/// Two-phase access planning and administrative control plane service.
/// Implements ADR-03 (Two-Phase Confirmation), ADR-05 (RFC 6238 TOTP Step-Up),
/// SEC M-30 (Inactive Datasource Onboarding), and R-60 to R-64.
/// </summary>
public class AccessPlanningService : IAccessPlanningService
{
    private readonly AccessPlanTokenSigner _tokenSigner;
    private readonly bool _isDev;
    private readonly IAccessPlanStore _store;

    private readonly ITableMetadataRepository _tableRepo;
    private readonly IConsentRepository? _consentRepository;
    private readonly IAuditWriter _audit;
    private readonly ITotpVerificationService? _totpService;
    private readonly ITotpSecretStore? _totpSecretStore;
    private readonly IKeyVaultSecretProvider? _secretProvider;
    private readonly IPolicyEpochRepository? _policyEpochRepo;
    private readonly IContainerOwnership? _dataOwnershipRepo;
    private readonly ILogger<AccessPlanningService> _logger;
    private readonly IGatewayEventBus? _eventBus;
    private readonly AccessPlanOptions _planOptions;
    private readonly TimeProvider _time;
    private readonly bool _allowDemoDirectory;
    private readonly IGrantPolicy _grantPolicy;
    private readonly ISeparationOfDutiesService _separationOfDuties;
    private readonly GatewayOptions? _gatewayOptions;
    private readonly IProtectionSnapshotProvider? _protectionProvider;

    private async Task<IReadOnlyList<DateTimeOffset?>> EnsureGrantsAllowedAsync(
        TenantId tenantId,
        ClaimsPrincipal? caller,
        Sid actorSid,
        AdminPlanAccessRequest request,
        TableMetadata? meta,
        IReadOnlyList<AccessPlanDiffItem> diffs,
        DateTimeOffset now,
        HashSet<string> actorIdentifiers,
        bool isApply,
        CancellationToken ct)
    {
        var maxValidTo = new List<DateTimeOffset?>(request.Grants.Count);

        // Issue #1121/#1132: a grant on secret data needs two distinct approvals; the single-administrator plan never grants it (plan and apply).
        // Every other grant is a single decision (non-secret sensitive data and clear PII columns included). Without a protection provider the
        // effective class is unknown, so the apply treats a table the metadata classifies as sensitive as possibly secret (fail closed).
        if (request.Grants.Count > 0 && meta is not null)
        {
            var possiblySecret = _protectionProvider is not null
                ? SecretFourEyesRule.MaxEffectiveClass(await _protectionProvider.GetAsync(tenantId, meta.Identifier, ct).ConfigureAwait(false)) == ProtectionClass.Secret
                : isApply && GrantClassifier.Classify([meta]) == GrantSensitivity.Sensitive;
            if (possiblySecret)
            {
                throw SecretFourEyesRule.DeclarativeRefusal(meta.Identifier.ToString());
            }
        }

        foreach (var grant in request.Grants)
        {
            var hasParsedGrantee = AccessGrantRecords.TryParseGrantee(grant.Principal, out var granteeType, out var granteeId);
            if (ActorIdentifiers.IsActorSubject(actorIdentifiers, grant.Principal) ||
                (hasParsedGrantee && ActorIdentifiers.IsActorSubject(actorIdentifiers, granteeId)))
            {
                throw new SecurityException("Self-grant is not allowed: an administrator cannot grant access to themselves.");
            }

            if (hasParsedGrantee && granteeType == GranteeType.Group)
            {
                var sod = await _separationOfDuties.CheckGroupMembershipAsync(
                    tenantId, caller, actorSid, null, null, granteeId, ct).ConfigureAwait(false);
                if (!sod.Allowed)
                {
                    throw new SecurityException($"Self-grant is not allowed: {sod.Reason}");
                }
            }

            var clearPii = diffs.Any(d => d.IsPii
                && string.Equals(d.Principal, grant.Principal, StringComparison.Ordinal)
                && string.Equals(d.AfterState, "clear", StringComparison.OrdinalIgnoreCase));
            var sensitivity = clearPii || meta is null
                ? GrantSensitivity.Sensitive
                : GrantClassifier.Classify([meta]);
            var decision = _grantPolicy.Evaluate(new GrantRequest(
                GranteeType.User,
                grant.Principal,
                GrantKind.McpAdminGrant,
                grant.ValidUntil,
                now,
                sensitivity,
                Justification: request.Reason));
            GrantPolicyViolationException.ThrowIfDenied(decision);
            maxValidTo.Add(decision.MaxValidTo);
        }

        return maxValidTo;
    }

    private static string? NormalizeTenant(string? tenantId)
        => string.IsNullOrWhiteSpace(tenantId) ? null : tenantId;

    private static readonly HashSet<string> PiiKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "email", "mail", "ssn", "iban", "phone", "mobile", "tel", "name",
        "firstname", "lastname", "surname", "salary", "wage", "tax",
        "credit", "card", "passport", "birth", "dob", "address", "street", "zip"
    };

    private static readonly List<PrincipalResolutionItem> DefaultDirectory =
    [
        new("S-1-5-21-1001", "David Miller", "User", false, ["Engineers", "DataStewards"]),
        new("S-1-5-21-1002", "Philipp Meier", "User", false, ["Compliance", "Auditors"]),
        new("S-1-5-21-1003", "Alice Analyst", "User", false, ["Analytics"]),
        new("S-1-5-21-1004", "Bob Manager", "User", false, ["Management"]),
        new("S-1-5-21-2001", "Data Engineering", "Group", false, []),
        new("S-1-5-21-3001", "sp_lakehouse_sync", "ServicePrincipal", false, [])
    ];

    public AccessPlanningService(
        IAuditWriter auditWriter,
        ITableMetadataRepository? tableMetadataRepository = null,
        IConsentRepository? consentRepository = null,
        ITotpVerificationService? totpVerificationService = null,
        ITotpSecretStore? totpSecretStore = null,
        IKeyVaultSecretProvider? secretProvider = null,
        IPolicyEpochRepository? policyEpochRepository = null,
        IContainerOwnership? dataOwnershipRepository = null,
        IOptions<GatewayOptions>? options = null,
        ILogger<AccessPlanningService>? logger = null,
        IGatewayEventBus? eventBus = null,
        IOptions<AccessPlanOptions>? planOptions = null,
        IHostEnvironment? hostEnvironment = null,
        TimeProvider? timeProvider = null,
        IAccessPlanStore? accessPlanStore = null,
        IClusterStateTopology? clusterTopology = null,
        IGrantPolicy? grantPolicy = null,
        IScimGroupStore? groupStore = null,
        IIdentityRealmRegistry? realmRegistry = null,
        ISeparationOfDutiesService? separationOfDutiesService = null,
        IProtectionSnapshotProvider? protectionProvider = null)
    {
        _grantPolicy = grantPolicy ?? new GrantPolicy();
        _separationOfDuties = separationOfDutiesService ?? new SeparationOfDutiesService(groupStore, realmRegistry);
        _gatewayOptions = options?.Value;
        _protectionProvider = protectionProvider;
        _audit = auditWriter ?? throw new ArgumentNullException(nameof(auditWriter));
        _tableRepo = tableMetadataRepository ?? new NullTableMetadataRepository();
        _consentRepository = consentRepository;
        _totpService = totpVerificationService;
        _totpSecretStore = totpSecretStore;
        _secretProvider = secretProvider;
        _policyEpochRepo = policyEpochRepository;
        _dataOwnershipRepo = dataOwnershipRepository;
        _logger = logger ?? NullLogger<AccessPlanningService>.Instance;
        _eventBus = eventBus;
        _planOptions = planOptions?.Value ?? new AccessPlanOptions();
        _time = timeProvider ?? TimeProvider.System;
        _store = accessPlanStore
            ?? new InMemoryAccessPlanStore(_time, TimeSpan.FromSeconds(_planOptions.SweepIntervalSeconds));
        _tokenSigner = new AccessPlanTokenSigner(_secretProvider, _planOptions.SigningKeyRef, clusterTopology?.IsClusterWide == true);
        _isDev = hostEnvironment?.IsDevelopment() == true;
        // SR-L-06 Part D: the demo directory is only exposed when the host is explicitly a Development host.
        _allowDemoDirectory = _isDev;
    }

    public async Task<AdminPlanAccessResult> PlanAccessAsync(
        AdminPlanAccessRequest request,
        string adminSid,
        string? tenantId = null,
        ClaimsPrincipal? caller = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(adminSid);

        var normalizedTenant = NormalizeTenant(tenantId);
        var claimTenant = caller is not null && normalizedTenant is null
            ? TenantClaimReader.Read(caller)
            : default;
        var planTenant = normalizedTenant is not null
            ? new TenantId(normalizedTenant)
            : claimTenant.Kind == ClaimTenantKind.Valid ? claimTenant.Tenant : default;

        var tableId = ParseTableIdentifier(request.DatasetId);
        var meta = await _tableRepo.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
        if (!Autheris.Application.Catalog.CatalogTenantOwnership.IsEligibleTargetInTenant(meta, planTenant, allowDiscoveryHidden: true))
        {
            meta = null;
        }

        var diffs = new List<AccessPlanDiffItem>();
        var warnings = new List<string>();

        foreach (var grant in request.Grants)
        {
            foreach (var (column, requestedLevel) in grant.Columns)
            {
                var colMeta = meta?.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, column, StringComparison.OrdinalIgnoreCase));
                bool isPii = ClassificationMetadata.IsColumnSensitive(meta, colMeta, column) ||
                             PiiKeywords.Any(k => column.Contains(k, StringComparison.OrdinalIgnoreCase));

                string beforeState = "none";
                if (meta is not null && ClassificationMetadata.IsColumnSensitive(meta, colMeta, column))
                {
                    beforeState = meta.ColumnMaskingRules.TryGetValue(column, out var rule) &&
                                  string.Equals(rule.RuleType, "CLEAR", StringComparison.OrdinalIgnoreCase)
                        ? "clear"
                        : "mask";
                }

                diffs.Add(new AccessPlanDiffItem(
                    Principal: grant.Principal,
                    Column: column,
                    BeforeState: beforeState,
                    AfterState: requestedLevel,
                    IsPii: isPii));

                if (isPii && string.Equals(requestedLevel, "clear", StringComparison.OrdinalIgnoreCase))
                {
                    warnings.Add($"Column '{column}' for principal '{grant.Principal}' contains sensitive PII but requested clear-text access.");
                }
            }
        }

        var now = _time.GetUtcNow();
        var actorSid = new Sid(adminSid);

        // every individual (user) principal needs a mandatory, class-bounded validUntil already at planning time.
        await EnsureGrantsAllowedAsync(
            planTenant, caller, actorSid, request, meta, diffs, now,
            ActorIdentifiers.Collect(caller, actorSid, null), isApply: false, ct).ConfigureAwait(false);

        var planId = $"plan_{Guid.NewGuid():N}";
        var planTtl = TimeSpan.FromMinutes(_planOptions.PlanTtlMinutes);
        var expiresAt = now.Add(planTtl);
        var result = new AdminPlanAccessResult(planId, request.DatasetId, diffs, warnings, expiresAt);

        // ARC-C-05: plans live in the shared store with a TTL; an unavailable store fails the operation.
        var saved = await _store.TrySavePlanAsync(
            new StoredAccessPlan(result, request, adminSid, TenantId: NormalizeTenant(tenantId)),
            planTtl,
            _planOptions.MaxPendingPlansPerAdmin,
            ct).ConfigureAwait(false);
        if (!saved)
        {
            throw new SecurityException(
                $"Too many pending access plans for this administrator (limit {_planOptions.MaxPendingPlansPerAdmin}). Apply or wait for existing plans to expire.");
        }

        if (_eventBus != null)
        {
            await _eventBus.PublishAsync(new AccessPlanCreatedEvent(
                EventId: Guid.NewGuid().ToString("N"),
                PlanId: planId,
                DatasetId: request.DatasetId,
                RequesterSid: adminSid,
                GrantCount: request.Grants.Count,
                Timestamp: DateTimeOffset.UtcNow,
                TenantId: NormalizeTenant(tenantId)), ct).ConfigureAwait(false);
        }

        return result;
    }

    public async Task<AdminConfirmPlanResult> ConfirmPlanAsync(
        string planId,
        string totpCode,
        string adminSid,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(planId);
        ArgumentException.ThrowIfNullOrWhiteSpace(totpCode);
        ArgumentException.ThrowIfNullOrWhiteSpace(adminSid);

        var stored = await _store.GetPlanAsync(planId, ct).ConfigureAwait(false);
        if (stored == null || stored.Result.ExpiresAt <= _time.GetUtcNow())
        {
            throw new SecurityException($"Plan '{planId}' does not exist or has expired.");
        }

        if (!string.Equals(stored.AdminSid, adminSid, StringComparison.OrdinalIgnoreCase))
        {
            throw new SecurityException("Plan confirmation must be performed by the initiating administrator.");
        }

        if (_totpService == null || _totpSecretStore == null)
        {
            throw new SecurityException("Two-factor authentication (TOTP) service is required to confirm access plans (ADR-03 / ADR-05).");
        }

        var secret = await _totpSecretStore.GetSecretAsync(adminSid, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(secret))
        {
            throw new SecurityException("No 2FA secret enrolled for administrator. Step-up verification required.");
        }

        var isValidTotp = await _totpService.VerifyAndConsumeTotpAsync(adminSid, secret, totpCode, ct).ConfigureAwait(false);
        if (!isValidTotp)
        {
            throw new SecurityException("Invalid or already consumed TOTP verification code.");
        }

        var tokenExpiresAt = _time.GetUtcNow().AddMinutes(_planOptions.ConfirmationTokenTtlMinutes);
        var token = _tokenSigner.GenerateConfirmationToken(planId, adminSid, tokenExpiresAt);

        if (!await _store.SetConfirmedTokenAsync(planId, AccessPlanTokenSigner.HashToken(token), ct).ConfigureAwait(false))
        {
            throw new SecurityException($"Plan '{planId}' does not exist or has expired.");
        }

        return new AdminConfirmPlanResult(token, tokenExpiresAt);
    }

    public async Task<AdminApplyAccessResult> ApplyAccessAsync(
        AdminApplyAccessRequest request,
        string adminSid,
        TenantId tenantId,
        ClaimsPrincipal? caller = null,
        CancellationToken ct = default)
    {
        // GOV-04: the tuples are scoped to the caller tenant only; a missing tenant is never replaced by a domain or default.
        if (string.IsNullOrWhiteSpace(tenantId.Value))
        {
            throw new SecurityException("A tenant is required to apply an access plan.");
        }

        var consentRepository = _consentRepository
            ?? throw new SecurityException("Access plans are applied as grant records; no grant store is available.");

        var actorSid = new Sid(adminSid);
        TableIdentifier tableId = default;
        IReadOnlyList<Consent> consents = [];
        DateTimeOffset now = default;

        var stored = await ConsumeConfirmedPlanAsync(request, adminSid, tenantId.Value, AccessPlanKind.Access, async (plan, innerCt) =>
        {
            foreach (var grant in plan.Request.Grants)
            {
                if (!AccessGrantRecords.TryParseGrantee(grant.Principal, out _, out _))
                {
                    throw new SecurityException($"Invalid principal '{grant.Principal}' in access plan.");
                }
            }

            tableId = ParseTableIdentifier(plan.Request.DatasetId);

            // Re-evaluated at apply time before consuming the confirmation token so stale or invalid plans do not burn it.
            var applyMeta = await _tableRepo.GetTableMetadataAsync(tableId, innerCt).ConfigureAwait(false);
            if (!Autheris.Application.Catalog.CatalogTenantOwnership.IsEligibleTargetInTenant(applyMeta, tenantId, allowDiscoveryHidden: true))
            {
                applyMeta = null;
            }
            now = _time.GetUtcNow();
            var maxValidTo = await EnsureGrantsAllowedAsync(
                tenantId, caller, actorSid, plan.Request, applyMeta, plan.Result.Diffs, now,
                ActorIdentifiers.Collect(caller, actorSid, null), isApply: true, innerCt).ConfigureAwait(false);
            if (applyMeta is null)
            {
                throw new SecurityException($"Table '{plan.Request.DatasetId}' does not exist; a grant record needs a registered table.");
            }

            consents = AccessGrantRecords.Build(plan.Request.Grants, applyMeta, tableId, tenantId, adminSid, now, maxValidTo);
            foreach (var consent in consents)
            {
                consent.Validate();
            }
        }, ct).ConfigureAwait(false);

        var auditEntry = new AuditLogEntry
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            OccurredAt = now,
            EventType = AuditEventTypes.AdminApplyAccess,
            ActorSid = actorSid,
            TargetTable = stored.Request.DatasetId,
            Decision = "ALLOW",
            TraceId = stored.Request.DatasetId,
            DetailsJson = JsonSerializer.Serialize(new
            {
                channel = "mcp",
                planId = request.PlanId,
                diffs = stored.Result.Diffs,
                reason = stored.Request.Reason,
                appliedGrantCount = consents.Count,
                wormSignature = Guid.NewGuid().ToString("N")
            })
        };

        await consentRepository.ReplaceConsentsAsync(
            [],
            consents,
            actorSid,
            $"Access plan '{request.PlanId}' applied.",
            ConsentRevocationAuthority.FromPrincipal(caller),
            [auditEntry],
            ct).ConfigureAwait(false);

        if (_policyEpochRepo != null && !ReferenceEquals(_policyEpochRepo, consentRepository))
        {
            await _policyEpochRepo.IncrementTableEpochAsync(tableId, ct).ConfigureAwait(false);
        }

        if (_eventBus != null)
        {
            await _eventBus.PublishAsync(new AccessPlanAppliedEvent(
                EventId: Guid.NewGuid().ToString("N"),
                PlanId: request.PlanId,
                DatasetId: stored.Request.DatasetId,
                ApproverSid: adminSid,
                AppliedGrantCount: consents.Count,
                Timestamp: _time.GetUtcNow(),
                TenantId: NormalizeTenant(tenantId) ?? stored.TenantId), ct).ConfigureAwait(false);
        }

        return new AdminApplyAccessResult(true, request.PlanId, consents.Count, "Access applied successfully as grant records.");
    }

    /// <summary>
    /// The checks every apply shares (SR-L-06, ADR-03): the plan exists, has the expected kind, is unexpired, belongs to the confirming
    /// administrator and tenant, the confirmation token matches the confirmed token, is valid and unexpired, and is consumed once cluster-wide.
    /// </summary>
    private async Task<StoredAccessPlan> ConsumeConfirmedPlanAsync(
        AdminApplyAccessRequest request,
        string adminSid,
        string? tenantId,
        AccessPlanKind expectedKind,
        Func<StoredAccessPlan, CancellationToken, Task>? beforeConsume,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(adminSid);

        if (string.IsNullOrWhiteSpace(request.ConfirmationToken))
        {
            throw new SecurityException("Confirmation token is required to apply access changes (ADR-03).");
        }

        var stored = await _store.GetPlanAsync(request.PlanId, ct).ConfigureAwait(false);
        if (stored == null)
        {
            throw new SecurityException($"Plan '{request.PlanId}' was not found.");
        }

        // Issue #107 (14c): every apply path accepts only plans of its own kind, in both directions.
        if (stored.PlanKind != expectedKind)
        {
            throw new SecurityException("The plan is not of the kind this operation applies.");
        }

        if (stored.Result.ExpiresAt <= _time.GetUtcNow())
        {
            throw new SecurityException($"Plan '{request.PlanId}' has expired.");
        }

        // SR-L-06: apply is bound to the confirming administrator and the planning tenant.
        if (!string.Equals(stored.AdminSid, adminSid, StringComparison.OrdinalIgnoreCase))
        {
            throw new SecurityException("Plan confirmation must be performed by the initiating administrator.");
        }

        var callerTenant = NormalizeTenant(tenantId);
        if (stored.TenantId == null || callerTenant == null ||
            !string.Equals(stored.TenantId, callerTenant, StringComparison.Ordinal))
        {
            throw new SecurityException("Plan belongs to a different tenant.");
        }

        if (string.IsNullOrWhiteSpace(stored.ConfirmedTokenHash) ||
            !CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(AccessPlanTokenSigner.HashToken(request.ConfirmationToken)),
                Encoding.UTF8.GetBytes(stored.ConfirmedTokenHash)))
        {
            throw new SecurityException("Confirmation token does not match the confirmed plan token.");
        }

        if (!_tokenSigner.ValidateConfirmationToken(request.ConfirmationToken, request.PlanId, adminSid, out var tokenExpiry))
        {
            throw new SecurityException("Invalid or malformed confirmation token.");
        }

        if (tokenExpiry <= _time.GetUtcNow())
        {
            throw new SecurityException("Confirmation token has expired.");
        }

        // Kind specific checks run before the token is consumed, so a stale or invalid plan does not burn the confirmation.
        if (beforeConsume != null)
        {
            await beforeConsume(stored, ct).ConfigureAwait(false);
        }

        // Cluster-wide single use: the first caller wins; an unavailable store throws (no apply).
        var consumeTtl = stored.Result.ExpiresAt - _time.GetUtcNow();
        if (!await _store.TryConsumeTokenAsync(AccessPlanTokenSigner.HashToken(request.ConfirmationToken), consumeTtl, ct).ConfigureAwait(false))
        {
            throw new SecurityException("Confirmation token has already been consumed (replay prevention).");
        }

        return stored;
    }

    // ---- Mutating MCP administrator operations (two-phase confirmation, ADR-03) ----

    public async Task<AdminPlanAccessResult> PlanAdminOperationAsync(
        string operation,
        string target,
        string argumentsDigest,
        string adminSid,
        string? tenantId = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operation);
        ArgumentException.ThrowIfNullOrWhiteSpace(target);
        ArgumentException.ThrowIfNullOrWhiteSpace(argumentsDigest);
        ArgumentException.ThrowIfNullOrWhiteSpace(adminSid);

        var now = _time.GetUtcNow();
        var planId = $"plan_{Guid.NewGuid():N}";
        var planTtl = TimeSpan.FromMinutes(_planOptions.PlanTtlMinutes);
        var result = new AdminPlanAccessResult(
            planId,
            target,
            [],
            [$"Confirms the administrator operation '{operation}' on '{target}'. Confirm with TOTP, then repeat the call with the same arguments, the planId and the confirmation token."],
            now.Add(planTtl));

        // The plan carries no grants: ApplyAccessAsync rejects it by its kind, and the operation runs only through ConsumeAdminOperationAsync.
        var stored = new StoredAccessPlan(
            result,
            new AdminPlanAccessRequest(target, [], string.Empty),
            adminSid,
            TenantId: NormalizeTenant(tenantId),
            PlanKind: AccessPlanKind.AdminOperation,
            AdminOperation: new AdminOperationPlan(operation, argumentsDigest));

        if (!await _store.TrySavePlanAsync(stored, planTtl, _planOptions.MaxPendingPlansPerAdmin, ct).ConfigureAwait(false))
        {
            throw new SecurityException(
                $"Too many pending access plans for this administrator (limit {_planOptions.MaxPendingPlansPerAdmin}). Apply or wait for existing plans to expire.");
        }

        return result;
    }

    public async Task ConsumeAdminOperationAsync(
        AdminApplyAccessRequest request,
        string operation,
        string argumentsDigest,
        string adminSid,
        string? tenantId = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operation);
        ArgumentException.ThrowIfNullOrWhiteSpace(argumentsDigest);

        // The binding is checked before the token is consumed, so a mismatched call does not burn the confirmation.
        await ConsumeConfirmedPlanAsync(request, adminSid, tenantId, AccessPlanKind.AdminOperation, (plan, _) =>
        {
            var bound = plan.AdminOperation;
            if (bound is null ||
                !string.Equals(bound.Operation, operation, StringComparison.Ordinal) ||
                !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(bound.ArgumentsDigest ?? string.Empty), Encoding.UTF8.GetBytes(argumentsDigest)))
            {
                throw new SecurityException("The confirmed plan does not match this operation and its arguments.");
            }

            return Task.CompletedTask;
        }, ct).ConfigureAwait(false);
    }

    private Task RecordAdminAuditAsync(string eventType, TenantId tenant, string adminSid, string target, object details, CancellationToken ct) =>
        _audit.RecordRequiredAsync(new AuditLogEntry
        {
            Id = Guid.NewGuid(),
            TenantId = tenant,
            OccurredAt = DateTimeOffset.UtcNow,
            EventType = eventType,
            ActorSid = new Sid(adminSid),
            TargetTable = target,
            Decision = "ALLOW",
            TraceId = target,
            DetailsJson = JsonSerializer.Serialize(details)
        }, ct);

    public async Task<AdminRegisterDatasourceResult> RegisterDatasourceAsync(
        AdminRegisterDatasourceRequest request,
        string adminSid,
        string? tenantId = null,
        bool isClusterAdmin = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(adminSid);

        DatasourceSecretRefPolicy.RequireOwnDomain(request.Domain, NormalizeTenant(tenantId), isClusterAdmin);
        var datasourceId = $"{request.Domain.ToLowerInvariant()}.{request.Name.ToLowerInvariant()}";
        string? secretRef = null;
        IKeyVaultSecretProvider? inlineStore = null;
        var domainPrefix = DatasourceSecretRefPolicy.DomainPrefix(request.Domain.ToLowerInvariant());

        // SR-H-03: a client-supplied SecretRef must lie inside this domain's datasource namespace.
        DatasourceSecretRefPolicy.ValidateApiClientRef(request.Auth?.SecretRef, domainPrefix);

        if (!string.IsNullOrWhiteSpace(request.BaseUrl))
        {
            if (!Uri.TryCreate(request.BaseUrl, UriKind.Absolute, out var baseUri))
            {
                throw new ArgumentException($"BaseUrl '{request.BaseUrl}' must be a valid absolute URI.", nameof(request));
            }

            EgressUrlPolicy.ValidateStatic(baseUri, isDev: _isDev);
        }

        if (_gatewayOptions is not null)
        {
            var resolvedConn = SqlDataSourceResolver.ResolveConnectionOptions(_gatewayOptions, request.Domain)
                ?? SqlDataSourceResolver.ResolveConnectionOptions(_gatewayOptions, request.Name);
            if (resolvedConn is { EnforcementMode: EnforcementMode.Delegated })
            {
                var probeSchema = string.IsNullOrWhiteSpace(resolvedConn.DefaultSchema) ? "default" : resolvedConn.DefaultSchema;
                if (_protectionProvider is not null &&
                    TenantId.TryParse(tenantId, out var resolvedTenant) &&
                    TableIdentifier.TryCreate(request.Domain, probeSchema, request.Name, out var candidateTable))
                {
                    var snap = await _protectionProvider.GetAsync(resolvedTenant, candidateTable, ct).ConfigureAwait(false);
                    DelegatedProtectionValidator.Validate(resolvedConn.EnforcementMode, request.Name, snap);
                }
                else
                {
                    DelegatedProtectionValidator.Validate(resolvedConn.EnforcementMode, request.Name, ProtectionClass.Confidential, maskCategory: null);
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(request.Auth?.Secret))
        {
            // ARC-C-05: no plaintext copy in process memory; the secret goes to the secret provider or the request fails.
            if (_secretProvider == null)
            {
                throw new InvalidOperationException(
                    "Inline datasource secrets require a writable IKeyVaultSecretProvider; supply Auth.SecretRef instead.");
            }

            secretRef = DatasourceSecretRefPolicy.NewAuthSecretRef(_secretProvider, request.Domain, NormalizeTenant(tenantId), request.Name);
            inlineStore = _secretProvider;
        }
        else if (!string.IsNullOrWhiteSpace(request.Auth?.SecretRef))
        {
            secretRef = request.Auth.SecretRef;
        }

        var auditedBaseUrl = StripUserInfo(request.BaseUrl);

        // Write-ahead: the required record exists before the secret is stored.
        await RecordAdminAuditAsync(
            AuditEventTypes.AdminRegisterDatasource, TenantId.TryParse(tenantId, out var auditTenant) ? auditTenant : TenantId.Platform, adminSid, datasourceId,
            new
            {
                datasourceId,
                name = request.Name,
                domain = request.Domain,
                status = "inactive",
                isConfigured = true,
                secretRef,
                baseUrl = auditedBaseUrl,
                dryRun = request.DryRun
            }, ct).ConfigureAwait(false);

        if (inlineStore != null)
        {
            try
            {
                inlineStore.SetSecret(secretRef!, Encoding.UTF8.GetBytes(request.Auth!.Secret!));
            }
            catch (NotSupportedException ex)
            {
                throw new InvalidOperationException(
                    "The configured secret provider is read-only and cannot store inline datasource secrets; supply Auth.SecretRef instead.", ex);
            }
        }

        return new AdminRegisterDatasourceResult(
            DatasourceId: datasourceId,
            Name: request.Name,
            Domain: request.Domain,
            Status: "inactive",
            IsConfigured: true,
            SecretRef: secretRef,
            Message: "Datasource registered in inactive status (SEC M-30).");
    }

    internal const string LifecycleStateSourceMetaKey = "autheris.lifecycle_state";

    public async Task<AdminSetDatasetStateResult> SetDatasetStateAsync(
        AdminSetDatasetStateRequest request,
        string adminSid,
        string? tenantId = null,
        TenantId? restrictToTenant = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(adminSid);

        var validStates = new[] { "active", "quarantined", "deprecated", "inactive" };
        var newState = request.State.ToLowerInvariant();
        if (!validStates.Contains(newState))
        {
            throw new ArgumentException($"Invalid dataset state '{request.State}'. Must be one of: {string.Join(", ", validStates)}", nameof(request));
        }

        var tableId = ParseTableIdentifier(request.DatasetId);
        var existing = await FindTableIncludingInactiveAsync(tableId, ct).ConfigureAwait(false);

        // GHSA-9229: a missing table, or one owned by another tenant than the confined caller, is "not found" (no write, no audit).
        if (existing == null ||
            (restrictToTenant is { } owner && !string.Equals(existing.OwnerTenantId, owner.Value, StringComparison.OrdinalIgnoreCase)))
        {
            return new AdminSetDatasetStateResult(request.DatasetId, "unknown", newState, false);
        }

        var previousState = ResolveDatasetLifecycleState(existing.Table);
        var updatedTable = WithLifecycleState(existing.Table, newState);

        // Write-ahead: the required record exists before the state change.
        await RecordAdminAuditAsync(
            AuditEventTypes.AdminSetDatasetState, TenantId.TryParse(tenantId, out var auditTenant) ? auditTenant : TenantId.Platform, adminSid, request.DatasetId,
            new
            {
                datasetId = request.DatasetId,
                previousState,
                newState,
                reason = request.Reason
            }, ct).ConfigureAwait(false);

        await _tableRepo.UpsertTableMetadataAsync(existing with { Table = updatedTable }, ct).ConfigureAwait(false);

        if (_eventBus != null)
        {
            await _eventBus.PublishAsync(new DatasetStateChangedEvent(
                EventId: Guid.NewGuid().ToString("N"),
                DatasetId: request.DatasetId,
                OldState: existing.Table.IsActive,
                NewState: updatedTable.IsActive,
                ChangedBySid: adminSid,
                Reason: request.Reason,
                Timestamp: DateTimeOffset.UtcNow,
                TenantId: NormalizeTenant(tenantId)), ct).ConfigureAwait(false);
        }

        return new AdminSetDatasetStateResult(request.DatasetId, previousState, newState, true);
    }

    private async Task<TableMetadata?> FindTableIncludingInactiveAsync(TableIdentifier tableId, CancellationToken ct)
    {
        if (_tableRepo is null)
        {
            return null;
        }

        var active = await _tableRepo.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
        if (active is not null)
        {
            return active;
        }

        string? after = null;
        for (var page = 0; page < 5; page++)
        {
            var result = await _tableRepo.QueryTablesAsync(
                new Autheris.Application.Catalog.CatalogTableQuery(
                    DataSource: tableId.Domain,
                    Schema: tableId.Schema,
                    NamePrefix: tableId.TableName,
                    IncludeInactive: true,
                    Limit: Autheris.Application.Catalog.CatalogTableQuery.MaxLimit,
                    After: after),
                ct).ConfigureAwait(false);

            if (result is null || result.Items.Count == 0)
            {
                break;
            }

            foreach (var item in result.Items)
            {
                if (item.Identifier == tableId)
                {
                    return item;
                }
            }

            if (string.IsNullOrEmpty(result.NextAfter) || string.Equals(result.NextAfter, after, StringComparison.Ordinal))
            {
                break;
            }

            after = result.NextAfter;
        }

        return null;
    }

    internal static string ResolveDatasetLifecycleState(Table table)
    {
        ArgumentNullException.ThrowIfNull(table);
        if (table.SourceMeta is not null &&
            table.SourceMeta.TryGetValue(LifecycleStateSourceMetaKey, out var stored) &&
            !string.IsNullOrWhiteSpace(stored))
        {
            var normalized = stored.Trim().ToLowerInvariant();
            if (!table.IsActive && normalized is "quarantined" or "inactive")
            {
                return normalized;
            }

            if (table.IsActive && normalized is "deprecated" or "active")
            {
                return normalized;
            }
        }

        return table.IsActive ? "active" : "inactive";
    }

    private static Table WithLifecycleState(Table table, string newState)
    {
        // Deprecated datasets stay queryable (IsActive = true) and retain their lifecycle marker in reserved SourceMeta;
        // quarantined and inactive datasets are disabled (IsActive = false) with distinct persisted lifecycle markers.
        var isActive = newState is "active" or "deprecated";
        IReadOnlyDictionary<string, string>? updatedMeta = table.SourceMeta;
        if (newState is "quarantined" or "deprecated")
        {
            var copy = table.SourceMeta is not null
                ? new Dictionary<string, string>(table.SourceMeta, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            copy[LifecycleStateSourceMetaKey] = newState;
            updatedMeta = copy;
        }
        else if (table.SourceMeta is not null && table.SourceMeta.ContainsKey(LifecycleStateSourceMetaKey))
        {
            var copy = new Dictionary<string, string>(table.SourceMeta, StringComparer.OrdinalIgnoreCase);
            copy.Remove(LifecycleStateSourceMetaKey);
            updatedMeta = copy.Count > 0 ? copy : null;
        }

        return table with
        {
            IsActive = isActive,
            SourceMeta = updatedMeta
        };
    }

    public async Task<AdminResolvePrincipalResult> ResolvePrincipalAsync(
        AdminResolvePrincipalRequest request,
        string adminSid,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var query = request.Query.Trim();

        // SR-L-06 Part D: demo SIDs and the hard-coded sample table owner lookup exist only in Development.
        var candidates = _allowDemoDirectory
            ? new List<PrincipalResolutionItem>(DefaultDirectory)
            : new List<PrincipalResolutionItem>();

        if (_allowDemoDirectory && _dataOwnershipRepo != null)
        {
            try
            {
                var owners = await _dataOwnershipRepo.GetDataOwnersForTableAsync(new TableIdentifier("sales", "public", "orders"), ct).ConfigureAwait(false);
                foreach (var owner in owners)
                {
                    candidates.Add(new PrincipalResolutionItem(
                        owner.AdSid.Value,
                        string.IsNullOrWhiteSpace(owner.DisplayName) ? owner.AdSid.Value : owner.DisplayName,
                        "User",
                        false,
                        []));
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Could not fetch data owners for principal resolution.");
            }
        }

        var matches = candidates
            .Where(c => c.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                        c.Sid.Contains(query, StringComparison.OrdinalIgnoreCase))
            .Select(c => c with
            {
                ExactMatch = string.Equals(c.DisplayName, query, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(c.Sid, query, StringComparison.OrdinalIgnoreCase)
            })
            .ToList();

        return new AdminResolvePrincipalResult(matches);
    }

    public async Task<AdminPlanAccessResult?> GetPlanAsync(string planId, CancellationToken ct = default)
    {
        var stored = await _store.GetPlanAsync(planId, ct).ConfigureAwait(false);
        return stored is null ? null : stored.Result with { TenantId = stored.TenantId, AdminSid = stored.AdminSid };
    }

    internal void SweepExpired(bool force) => (_store as InMemoryAccessPlanStore)?.Sweep(force);

    internal int PlanCount => (_store as InMemoryAccessPlanStore)?.PlanCount ?? 0;

    internal int ConsumedTokenCount => (_store as InMemoryAccessPlanStore)?.ConsumedTokenCount ?? 0;

    private static string? StripUserInfo(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return url;
        }

        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.UserInfo))
        {
            return uri.GetComponents(UriComponents.AbsoluteUri & ~UriComponents.UserInfo, UriFormat.UriEscaped);
        }

        return url;
    }

    private static TableIdentifier ParseTableIdentifier(string datasetId)
    {
        var parts = datasetId.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.Length switch
        {
            >= 3 => new TableIdentifier(parts[0], parts[1], parts[2]),
            2 => new TableIdentifier(parts[0], "public", parts[1]),
            1 => new TableIdentifier("default", "public", parts[0]),
            _ => new TableIdentifier("default", "public", "unknown")
        };
    }
}
