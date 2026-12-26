namespace Autheris.Application.Governance.Services;

using System;
using System.Collections.Generic;
using System.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using Autheris.Application.Security.Totp.Interfaces;

/// <summary>
/// Implements the classification workflow state machine with SoD enforcement, Step-Up MFA validation,
/// protection-class / mask-category persistence, and zero-touch auto-approvals.
/// </summary>
public sealed class ClassificationWorkflowStateMachine : IClassificationWorkflowStateMachine
{
    private readonly IOptionsMonitor<GatewayOptions> _gatewayOptions;
    private readonly IClassificationProposalStore? _proposalStore;
    private readonly IEnumerable<IGovernanceWorkflowHook>? _hooks;
    private readonly ITotpVerificationService? _totpService;
    private readonly ITotpSecretStore? _totpSecretStore;
    private readonly GovernanceDomainService? _governanceDomainService;
    private readonly IGovernanceCapabilities? _capabilities;
    private readonly IGovernanceDomainRepository? _domainRepository;
    private readonly ITableMetadataRepository? _tableMetadataRepository;
    private readonly IProtectionSnapshotProvider? _protectionProvider;
    private readonly IColumnClassificationService? _columnClassification;
    private readonly ILogger<ClassificationWorkflowStateMachine> _logger;

    public ClassificationWorkflowStateMachine(
        IOptionsMonitor<GatewayOptions> gatewayOptions,
        ILogger<ClassificationWorkflowStateMachine> logger,
        IClassificationProposalStore? proposalStore = null,
        IEnumerable<IGovernanceWorkflowHook>? hooks = null,
        ITotpVerificationService? totpService = null,
        ITotpSecretStore? totpSecretStore = null,
        GovernanceDomainService? governanceDomainService = null,
        IGovernanceCapabilities? capabilities = null,
        IGovernanceDomainRepository? domainRepository = null,
        ITableMetadataRepository? tableMetadataRepository = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        IColumnClassificationService? columnClassification = null)
    {
        _gatewayOptions = gatewayOptions ?? throw new ArgumentNullException(nameof(gatewayOptions));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _proposalStore = proposalStore;
        _hooks = hooks;
        _totpService = totpService;
        _totpSecretStore = totpSecretStore;
        _governanceDomainService = governanceDomainService;
        _capabilities = capabilities;
        _domainRepository = domainRepository;
        _tableMetadataRepository = tableMetadataRepository;
        _protectionProvider = protectionProvider;
        _columnClassification = columnClassification;
    }

    public bool CanZeroTouchAutoApprove(TableClassificationProposal proposal)
    {
        ArgumentNullException.ThrowIfNull(proposal);

        if (proposal.IsAiAssisted)
        {
            return false;
        }

        var options = _gatewayOptions.CurrentValue.Classification ?? new ClassificationOptions();
        var profile = options.Workflow.GetActiveProfile();

        if (!profile.PreClassification.ZeroTouchAutoApprovePublicAndLowRisk)
        {
            return false;
        }

        if (proposal.Columns.Count == 0)
        {
            return false;
        }

        foreach (var col in proposal.Columns)
        {
            if (col.IsDisputed)
            {
                return false;
            }

            if (col.ProposedSensitivityRank > profile.PreClassification.AutoApproveMaxSensitivityRank)
            {
                return false;
            }

            if (col.Confidence < profile.PreClassification.AutoApproveConfidenceThreshold)
            {
                return false;
            }
        }

        return true;
    }

    public async ValueTask<TableClassificationApprovalResult> TransitionAsync(
        TableClassificationProposal proposal,
        TableClassificationApprovalRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(proposal);
        ArgumentNullException.ThrowIfNull(request);

        var options = _gatewayOptions.CurrentValue.Classification ?? new ClassificationOptions();
        var profile = options.Workflow.GetActiveProfile();
        var pipeline = profile.ApprovalPipeline;

        using var activity = Diagnostics.ClassificationDiagnostics.ActivitySource.StartActivity("autheris.governance.workflow_transition");
        activity?.SetTag("proposal.id", proposal.ProposalId);
        activity?.SetTag("table.id", proposal.TableIdentifier.ToQualifiedName());
        activity?.SetTag("reviewer.role", request.ReviewerRole);
        activity?.SetTag("action", request.Action);

        // The stored proposal is authoritative: a caller-supplied copy (status, owner, ranks, approvers) is never trusted.
        if (_proposalStore != null)
        {
            if (request.ProposalId != proposal.ProposalId)
            {
                return Fail(proposal, request, "PROPOSAL_ID_MISMATCH", "Request proposal ID does not match the proposal.");
            }

            var stored = await _proposalStore.GetProposalByIdAsync(proposal.ProposalId, ct).ConfigureAwait(false);
            if (stored == null)
            {
                return Fail(proposal, request, "PROPOSAL_NOT_FOUND", "Classification proposal was not found.");
            }

            proposal = stored;
        }

        TableClassificationApprovalResult result;
        var isReject = string.Equals(request.Action, "REJECT", StringComparison.OrdinalIgnoreCase);
        var isApprove = string.Equals(request.Action, "APPROVE", StringComparison.OrdinalIgnoreCase);
        var isOwnerRole = string.Equals(request.ReviewerRole, "DATA_OWNER", StringComparison.OrdinalIgnoreCase);
        var isGovRole = string.Equals(request.ReviewerRole, "DATA_GOVERNANCE_REVIEWER", StringComparison.OrdinalIgnoreCase);
        var reviewerSid = request.ReviewerSid.Value;

        if (!isReject && !isApprove)
        {
            return Fail(proposal, request, "INVALID_ACTION", $"Unknown action '{request.Action}'.");
        }

        if (string.IsNullOrWhiteSpace(reviewerSid))
        {
            return Fail(proposal, request, "INVALID_REVIEWER", "Reviewer identity is required.");
        }

        if (!isOwnerRole && !isGovRole)
        {
            return Fail(proposal, request, "INVALID_REVIEWER_ROLE", $"Unknown reviewer role '{request.ReviewerRole}'.");
        }

        // Single approval (Amendment 2): one decision by a DG or owner member settles an open proposal. A legacy proposal still waiting
        // for the retired second stage (PENDING_GOVERNANCE_REVIEW) is open as well, and four-eyes downgrades wait in PENDING_SECOND_APPROVAL.
        var isOpenStatus = IsStatus(proposal, "UNCLASSIFIED")
            || IsStatus(proposal, "PENDING_OWNER_REVIEW")
            || IsStatus(proposal, "PENDING_GOVERNANCE_REVIEW")
            || IsStatus(proposal, SecretFourEyesRule.PendingSecondApproval);
        if (!isOpenStatus)
        {
            // CLASSIFIED / REJECTED (and anything unknown) are terminal: sealed proposals cannot be re-approved or re-rejected.
            return Fail(proposal, request, "INVALID_WORKFLOW_STATE",
                $"Proposal in status '{proposal.Status}' cannot be transitioned.");
        }

        if (_capabilities is null ||
            request.Caller is null)
        {
            return Fail(proposal, request, "CLASSIFY_FORBIDDEN", "Caller is not authorized to classify or transition classification for this dataset.");
        }

        var containerRef = await ResolveContainerRefAsync(proposal.TableIdentifier, ct).ConfigureAwait(false);
        var callerCtx = SecurityPrincipalContext.FromPrincipal(request.Caller);
        if (!await _capabilities.CanClassifyAsync(callerCtx, containerRef, ct).ConfigureAwait(false))
        {
            return Fail(proposal, request, "CLASSIFY_FORBIDDEN", "Caller is not authorized to classify or transition classification for this dataset.");
        }

        IReadOnlyList<string>? firstApproverIdentifiers = null;
        string? firstApprovalPlanHash = null;
        if (isReject)
        {
            _logger.LogInformation("Proposal {ProposalId} rejected by {Reviewer}.", proposal.ProposalId, LogSanitizer.Sanitize(request.ReviewerSid));
            result = new TableClassificationApprovalResult(
                Success: true,
                NewStatus: "REJECTED",
                Message: "Classification proposal was rejected.");
            Diagnostics.ClassificationDiagnostics.RecordTransition(request.Action, request.ReviewerRole, "REJECTED");
        }
        else
        {
            var existingProtection = await LoadExistingProtectionAsync(proposal.TableIdentifier, ct).ConfigureAwait(false);
            var writtenPlan = ResolveWrittenProtection(proposal, request, options);
            var protectionChange = await EvaluateProtectionChangeAsync(existingProtection, proposal, request, writtenPlan, ct).ConfigureAwait(false);

            if (IsRequesterDecidingOwnDowngrade(proposal, request, reviewerSid, options, existingProtection, protectionChange))
            {
                _logger.LogWarning("SoD Violation: Requester {Sid} attempted to decide their own classification downgrade on proposal {ProposalId}.",
                    LogSanitizer.Sanitize(reviewerSid), proposal.ProposalId);
                Diagnostics.ClassificationDiagnostics.RecordSodViolation(proposal.TableIdentifier.ToQualifiedName());
                Diagnostics.ClassificationDiagnostics.RecordTransition(request.Action, request.ReviewerRole, "BLOCKED_SOD");
                return Fail(proposal, request, "SOD_REQUESTER_DOWNGRADE_FORBIDDEN", "SoD Violation: Requester cannot decide their own classification downgrade.", recordTransition: false);
            }

            // Effective maximum rank across ALL proposal columns. Caller-supplied decisions may only raise a rank,
            // never lower it, so they cannot slip below the step-up threshold.
            var maxEffectiveRank = 0;
            var overrideMap = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            if (request.ColumnDecisions != null)
            {
                foreach (var dec in request.ColumnDecisions)
                {
                    overrideMap[dec.ColumnName] = overrideMap.TryGetValue(dec.ColumnName, out var prev)
                        ? Math.Max(prev, dec.EffectiveSensitivityRank)
                        : dec.EffectiveSensitivityRank;
                }
            }

            foreach (var col in proposal.Columns)
            {
                var rank = col.ProposedSensitivityRank;
                if (overrideMap.TryGetValue(col.ColumnName, out var ovr) && ovr > rank)
                {
                    rank = ovr;
                }

                if (rank > maxEffectiveRank)
                {
                    maxEffectiveRank = rank;
                }
            }

            foreach (var ovr in overrideMap.Values)
            {
                if (ovr > maxEffectiveRank)
                {
                    maxEffectiveRank = ovr;
                }
            }

            var stepUpRequired = maxEffectiveRank >= pipeline.RequireStepUpAuthThresholdRank
                || writtenPlan.MaxWrittenClass >= ProtectionClass.Secret
                || writtenPlan.MaxDecisionClass >= ProtectionClass.Secret
                || protectionChange.IsDowngrade;
            if (stepUpRequired && string.IsNullOrWhiteSpace(request.StepUpAuthToken))
            {
                _logger.LogWarning("Step-Up 2FA required for proposal {ProposalId} (max rank {Rank}, max class {Class}, downgrade {IsDowngrade}).",
                    proposal.ProposalId, maxEffectiveRank, writtenPlan.MaxWrittenClass, protectionChange.IsDowngrade);

                result = new TableClassificationApprovalResult(
                    Success: false,
                    NewStatus: proposal.Status,
                    Message: protectionChange.IsDowngrade
                        ? "Step-Up 2FA/MFA token is required to downgrade existing classification protection."
                        : $"Step-Up 2FA/MFA token is required for sensitivity rank {maxEffectiveRank}.",
                    RequiresStepUpAuth: true,
                    ErrorCode: "STEP_UP_AUTH_REQUIRED");

                Diagnostics.ClassificationDiagnostics.RecordStepUpChallenge(maxEffectiveRank);
                Diagnostics.ClassificationDiagnostics.RecordTransition(request.Action, request.ReviewerRole, "STEP_UP_REQUIRED");
            }
            else if (stepUpRequired && (_totpService == null || _totpSecretStore == null))
            {
                // Fail closed: a non-empty token is never accepted without real verification.
                _logger.LogError("Step-Up 2FA is required for proposal {ProposalId} but no TOTP verification service is configured.", proposal.ProposalId);
                result = new TableClassificationApprovalResult(
                    Success: false,
                    NewStatus: proposal.Status,
                    Message: "Step-Up 2FA/MFA verification is unavailable.",
                    RequiresStepUpAuth: true,
                    ErrorCode: "STEP_UP_AUTH_UNAVAILABLE");
                Diagnostics.ClassificationDiagnostics.RecordTransition(request.Action, request.ReviewerRole, "STEP_UP_FAILED");
            }
            else
            {
                if (stepUpRequired)
                {
                    var secret = await _totpSecretStore!.GetSecretAsync(reviewerSid, ct).ConfigureAwait(false);
                    if (string.IsNullOrWhiteSpace(secret) ||
                        !await _totpService!.VerifyAndConsumeTotpAsync(reviewerSid, secret, request.StepUpAuthToken!, ct).ConfigureAwait(false))
                    {
                        _logger.LogWarning("Invalid or consumed Step-Up 2FA token submitted by {Reviewer} for proposal {ProposalId}.",
                            LogSanitizer.Sanitize(request.ReviewerSid), proposal.ProposalId);

                        result = new TableClassificationApprovalResult(
                            Success: false,
                            NewStatus: proposal.Status,
                            Message: "Invalid or consumed Step-Up 2FA/MFA verification token.",
                            RequiresStepUpAuth: true,
                            ErrorCode: "INVALID_STEP_UP_AUTH_TOKEN");

                        Diagnostics.ClassificationDiagnostics.RecordTransition(request.Action, request.ReviewerRole, "STEP_UP_FAILED");
                        return result;
                    }
                }

                if (protectionChange.LowersSecret)
                {
                    if (_proposalStore is null)
                    {
                        return Fail(proposal, request, "FOUR_EYES_STORE_REQUIRED", "Four-eyes approval for lowering Secret protection requires a persistent proposal store.");
                    }

                    if (IsStatus(proposal, SecretFourEyesRule.PendingSecondApproval))
                    {
                        if (IsSameApprover(proposal, request, reviewerSid))
                        {
                            _logger.LogWarning("Four-eyes violation: reviewer {Reviewer} attempted duplicate approval for lowering Secret protection on proposal {ProposalId}.",
                                LogSanitizer.Sanitize(reviewerSid), proposal.ProposalId);
                            return Fail(proposal, request, ConsentDecisionErrorCodes.FourEyesSameApprover, "Four-eyes violation: a distinct second approver is required to lower Secret protection.");
                        }

                        var secondPlanHash = ComputeWrittenPlanHash(writtenPlan);
                        if (!PlanHashesMatch(proposal.FirstApprovalPlanHash, secondPlanHash))
                        {
                            _logger.LogWarning("Four-eyes violation: reviewer {Reviewer} second approval does not match the first approver's protection plan on proposal {ProposalId}.",
                                LogSanitizer.Sanitize(reviewerSid), proposal.ProposalId);
                            return Fail(proposal, request, ConsentDecisionErrorCodes.FourEyesPlanMismatch, "Four-eyes violation: the second approval must approve exactly the protection plan approved by the first approver.");
                        }

                        result = Classified(request);
                    }
                    else
                    {
                        firstApprovalPlanHash = ComputeWrittenPlanHash(writtenPlan);
                        firstApproverIdentifiers = CollectApproverIdentifiers(request);
                        result = PendingSecondApprovalResult(request);
                    }
                }
                else
                {
                    result = Classified(request);
                }
            }
        }

        if (result.Success &&
            string.Equals(result.NewStatus, "CLASSIFIED", StringComparison.OrdinalIgnoreCase) &&
            _governanceDomainService is not null)
        {
            var writtenPlanForSave = ResolveWrittenProtection(proposal, request, options);
            var skippedColumns = new List<SkippedClassificationColumn>();
            var writeFailure = await WriteEffectiveProtectionAsync(proposal, request, writtenPlanForSave, skippedColumns, ct).ConfigureAwait(false);
            if (writeFailure is not null)
            {
                result = writeFailure;
            }
            else if (skippedColumns.Count > 0)
            {
                result = result with { SkippedColumns = skippedColumns };
            }
        }

        if (result.Success && _proposalStore != null)
        {
            var updatedProposal = proposal with { Status = result.NewStatus };
            if (isApprove)
            {
                updatedProposal = updatedProposal with
                {
                    ApprovedBySid = reviewerSid,
                    FirstApproverIdentifiers = firstApproverIdentifiers ?? proposal.FirstApproverIdentifiers,
                    FirstApprovalPlanHash = firstApprovalPlanHash ?? proposal.FirstApprovalPlanHash
                };
            }

            await _proposalStore.SaveProposalAsync(updatedProposal, ct).ConfigureAwait(false);
        }

        if (_hooks != null)
        {
            foreach (var hook in _hooks)
            {
                await hook.OnWorkflowTransitionAsync(proposal, request, result, ct).ConfigureAwait(false);
            }
        }

        return result;
    }

    private static TableClassificationApprovalResult Classified(TableClassificationApprovalRequest request)
    {
        Diagnostics.ClassificationDiagnostics.RecordTransition(request.Action, request.ReviewerRole, "CLASSIFIED");
        return new TableClassificationApprovalResult(
            Success: true,
            NewStatus: "CLASSIFIED",
            Message: "Classification activated and approved.");
    }

    private static TableClassificationApprovalResult PendingSecondApprovalResult(TableClassificationApprovalRequest request)
    {
        Diagnostics.ClassificationDiagnostics.RecordTransition(request.Action, request.ReviewerRole, SecretFourEyesRule.PendingSecondApproval);
        return new TableClassificationApprovalResult(
            Success: true,
            NewStatus: SecretFourEyesRule.PendingSecondApproval,
            Message: "First approval recorded; awaiting distinct second approver to lower Secret protection.");
    }

    private static bool IsStatus(TableClassificationProposal proposal, string status) =>
        string.Equals(proposal.Status, status, StringComparison.OrdinalIgnoreCase);

    private TableClassificationApprovalResult Fail(
        TableClassificationProposal proposal,
        TableClassificationApprovalRequest request,
        string errorCode,
        string message,
        bool recordTransition = true)
    {
        _logger.LogWarning("Classification transition denied for proposal {ProposalId} ({ErrorCode}).", proposal.ProposalId, errorCode);
        if (recordTransition)
        {
            Diagnostics.ClassificationDiagnostics.RecordTransition(request.Action, request.ReviewerRole, "DENIED_" + errorCode);
        }

        return new TableClassificationApprovalResult(
            Success: false,
            NewStatus: proposal.Status,
            Message: message,
            ErrorCode: errorCode);
    }

    private async Task<EffectiveProtection?> LoadExistingProtectionAsync(
        TableIdentifier tableId,
        CancellationToken ct)
    {
        if (_protectionProvider is null)
        {
            return null;
        }

        if (_tableMetadataRepository is not null)
        {
            var meta = await _tableMetadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
            if (meta is null || !CatalogTargetEligibility.IsEligibleTarget(meta, allowDiscoveryHidden: true))
            {
                return null;
            }
        }

        return await _protectionProvider.GetAsync(tableId, ct).ConfigureAwait(false);
    }

    private sealed record WrittenProtectionPlan(
        ProtectionClass BaselineClass,
        ProtectionClass MaxWrittenClass,
        ProtectionClass MaxDecisionClass,
        List<(string ColumnName, ProtectionClass Class, string? MaskCategory)> Columns);

    private sealed record ProtectionChangeEvaluation(
        bool IsDowngrade,
        bool LowersSecret,
        ProtectionClass? EffectiveExistingTableClass);

    private static bool PlanHashesMatch(string? storedHash, string computedHash)
    {
        if (string.IsNullOrEmpty(storedHash))
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(storedHash),
            Encoding.UTF8.GetBytes(computedHash));
    }

    /// <summary>
    /// Canonical SHA-256 over the server-resolved plan that would be written (baseline plus per-column class and mask),
    /// independent of column order and name casing.
    /// </summary>
    private static string ComputeWrittenPlanHash(WrittenProtectionPlan plan)
    {
        var columns = new List<(string Name, ProtectionClass Class, string? Mask)>(plan.Columns.Count);
        foreach (var (columnName, columnClass, maskCategory) in plan.Columns)
        {
            columns.Add((columnName.ToUpperInvariant(), columnClass, maskCategory));
        }

        columns.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));

        var sb = new StringBuilder("v1");
        sb.Append('|').Append(((int)plan.BaselineClass).ToString(System.Globalization.CultureInfo.InvariantCulture));
        foreach (var (name, columnClass, mask) in columns)
        {
            sb.Append('|')
                .Append(name.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(':').Append(name)
                .Append('|').Append(((int)columnClass).ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append('|').Append(mask is null ? "-1" : mask.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(':').Append(mask);
        }

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
    }

    private static WrittenProtectionPlan ResolveWrittenProtection(
        TableClassificationProposal proposal,
        TableClassificationApprovalRequest request,
        ClassificationOptions options)
    {
        var decisionByCol = new Dictionary<string, ColumnClassificationDecision>(StringComparer.OrdinalIgnoreCase);
        var maxDecisionClass = ProtectionClass.Public;
        if (request.ColumnDecisions is not null)
        {
            foreach (var dec in request.ColumnDecisions)
            {
                decisionByCol[dec.ColumnName] = dec;
                var decClass = ResolveDecisionProtectionClass(dec, options);
                if (decClass > maxDecisionClass)
                {
                    maxDecisionClass = decClass;
                }
            }
        }

        var resolvedColumns = new List<(string ColumnName, ProtectionClass Class, string? MaskCategory)>(proposal.Columns.Count);
        var maxWrittenClass = ProtectionClass.Public;
        foreach (var col in proposal.Columns)
        {
            decisionByCol.TryGetValue(col.ColumnName, out var dec);
            var colClass = dec is not null
                ? ResolveDecisionProtectionClass(dec, options, col)
                : ResolveColumnProposedProtectionClass(col, options);
            var maskCategory = NormalizeMaskCategory(dec?.EffectiveMaskCategory)
                ?? NormalizeMaskCategory(col.ProposedMaskCategory)
                ?? ResolveMaskCategoryFromPiiKey(col.DetectedPiiCategoryKey);
            resolvedColumns.Add((col.ColumnName, colClass, maskCategory));
            if (colClass > maxWrittenClass)
            {
                maxWrittenClass = colClass;
            }
        }

        var baselineClass = resolvedColumns.Count > 0
            ? resolvedColumns[0].Class
            : options.ResolveProtectionClass(options.DefaultSensitivityKey).NormalizeOrConfidential();
        foreach (var item in resolvedColumns)
        {
            if (item.Class < baselineClass)
            {
                baselineClass = item.Class;
            }
        }

        if (resolvedColumns.Count == 0 && maxDecisionClass > maxWrittenClass)
        {
            maxWrittenClass = maxDecisionClass;
        }

        return new WrittenProtectionPlan(baselineClass, maxWrittenClass, maxDecisionClass, resolvedColumns);
    }

    private static ProtectionClass ResolveDecisionProtectionClass(
        ColumnClassificationDecision dec,
        ClassificationOptions options,
        ColumnClassificationProposal? fallbackCol = null)
    {
        if (dec.EffectiveProtectionClass is { } explicitClass)
        {
            return explicitClass.NormalizeOrConfidential();
        }

        if (!string.IsNullOrWhiteSpace(dec.EffectiveSensitivityKey) || dec.EffectiveSensitivityRank > 0)
        {
            return options.ResolveProtectionClass(dec.EffectiveSensitivityKey, dec.EffectiveSensitivityRank).NormalizeOrConfidential();
        }

        return fallbackCol is not null
            ? ResolveColumnProposedProtectionClass(fallbackCol, options)
            : ProtectionClass.Confidential;
    }

    private static ProtectionClass ResolveColumnProposedProtectionClass(
        ColumnClassificationProposal col,
        ClassificationOptions options)
    {
        var resolved = options.ResolveProtectionClass(col.ProposedSensitivityKey, col.ProposedSensitivityRank).NormalizeOrConfidential();
        if (col.ProposedProtectionClass != ProtectionClass.Confidential &&
            col.ProposedProtectionClass.NormalizeOrConfidential() > resolved)
        {
            return col.ProposedProtectionClass.NormalizeOrConfidential();
        }

        return resolved;
    }

    /// <summary>
    /// The change of the classes, and of the masks: a column that names no mask keeps the stored one, and replacing a stored category counts as a
    /// downgrade because another one may show more of the value; only CREDENTIALS, which no grant ever lifts, never weakens it. A column whose
    /// stored protection comes from a source the proposal cannot overwrite is not written and does not count.
    /// </summary>
    private async Task<ProtectionChangeEvaluation> EvaluateProtectionChangeAsync(
        EffectiveProtection? existing,
        TableClassificationProposal proposal,
        TableClassificationApprovalRequest request,
        WrittenProtectionPlan writtenPlan,
        CancellationToken ct)
    {
        var change = EvaluateProtectionChange(existing, request.ExistingTableClass, writtenPlan);
        if (change.IsDowngrade || existing is null)
        {
            return change;
        }

        foreach (var (column, writtenClass, writtenMask) in writtenPlan.Columns)
        {
            if (writtenMask is not null
                && existing.Columns.TryGetValue(column, out var stored)
                && !string.IsNullOrEmpty(stored.EffectiveMaskCategory)
                && !string.Equals(writtenMask, stored.EffectiveMaskCategory, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(writtenMask, ClassificationScopes.CredentialsCode, StringComparison.OrdinalIgnoreCase)
                && (_columnClassification is null
                    || (await WriteColumnAsync(_columnClassification, proposal, request, column, writtenClass, writtenMask, dryRun: true, ct).ConfigureAwait(false)).Value
                        is not { Outcome: ColumnWriteOutcome.SkippedByPrecedence }))
            {
                return change with { IsDowngrade = true };
            }
        }

        return change;
    }

    private static Task<DomainServiceResult<ColumnClassificationOutcome>> WriteColumnAsync(
        IColumnClassificationService service, TableClassificationProposal proposal, TableClassificationApprovalRequest request,
        string column, ProtectionClass protectionClass, string? mask, bool dryRun, CancellationToken ct) =>
        service.ApplyAsync(
            ColumnClassificationCaller.ApprovedProposal(CallerOf(request)),
            ColumnRef.ByName(proposal.TableIdentifier.ToString(), column),
            new ColumnClassificationEdit(null, null, null, new ProtectionEdit(protectionClass, mask)),
            dryRun,
            ct);

    private static SecurityPrincipalContext CallerOf(TableClassificationApprovalRequest request) =>
        request.Caller is not null
            ? SecurityPrincipalContext.FromPrincipal(request.Caller)
            : new SecurityPrincipalContext
            {
                UserSid = request.ReviewerSid,
                GroupSids = new HashSet<Sid>(),
                GroupResolutionStatus = Autheris.Domain.Identity.GroupResolutionStatus.Degraded,
                Roles = new HashSet<string>(),
                AuthenticationScheme = "Workflow",
                IsAuthenticated = true
            };

    private static ProtectionChangeEvaluation EvaluateProtectionChange(
        EffectiveProtection? existing,
        ProtectionClass? callerExistingTableClass,
        WrittenProtectionPlan writtenPlan)
    {
        ProtectionClass? effectiveExistingTable = (existing?.DeclaredTableClass.NormalizeOrConfidential(), callerExistingTableClass?.NormalizeOrConfidential()) switch
        {
            ({ } stored, { } caller) => stored >= caller ? stored : caller,
            ({ } stored, null) => stored,
            (null, { } caller) => caller,
            _ => null
        };

        var isDowngrade = false;
        var lowersSecret = false;

        if (effectiveExistingTable is { } existingTableClass && writtenPlan.BaselineClass < existingTableClass)
        {
            isDowngrade = true;
            if (existingTableClass >= ProtectionClass.Secret)
            {
                lowersSecret = true;
            }
        }

        if (existing is not null)
        {
            foreach (var (colName, writtenClass, _) in writtenPlan.Columns)
            {
                if (!existing.Columns.TryGetValue(colName, out var existingCol))
                {
                    continue;
                }

                var prevClass = existingCol.EffectiveClass.NormalizeOrConfidential();
                if (writtenClass < prevClass)
                {
                    isDowngrade = true;
                    if (prevClass >= ProtectionClass.Secret)
                    {
                        lowersSecret = true;
                    }
                }
            }
        }

        return new ProtectionChangeEvaluation(isDowngrade, lowersSecret, effectiveExistingTable);
    }

    private static HashSet<string> CollectPersonalIdentifiers(ClaimsPrincipal? principal, Sid actorSid) =>
        SeparationOfDutiesService.CollectServicePrincipalIdentifiers(principal, actorSid.Value);

    private static IReadOnlyList<string> CollectApproverIdentifiers(TableClassificationApprovalRequest request) =>
        [.. CollectPersonalIdentifiers(request.Caller, request.ReviewerSid)];

    private static bool IsSameApprover(
        TableClassificationProposal proposal,
        TableClassificationApprovalRequest request,
        string reviewerSid)
    {
        if (!string.IsNullOrWhiteSpace(proposal.ApprovedBySid) &&
            string.Equals(proposal.ApprovedBySid, reviewerSid, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var currentIds = CollectPersonalIdentifiers(request.Caller, request.ReviewerSid);
        if (!string.IsNullOrWhiteSpace(proposal.ApprovedBySid) &&
            SeparationOfDutiesService.AnyOverlap(currentIds, proposal.ApprovedBySid, includeLocalAccountForms: true))
        {
            return true;
        }

        if (proposal.FirstApproverIdentifiers is { Count: > 0 })
        {
            var firstIds = new HashSet<string>(proposal.FirstApproverIdentifiers, StringComparer.OrdinalIgnoreCase);
            if (SeparationOfDutiesService.AnyOverlap(firstIds, reviewerSid, includeLocalAccountForms: true))
            {
                return true;
            }

            foreach (var id in currentIds)
            {
                if (SeparationOfDutiesService.AnyOverlap(firstIds, id, includeLocalAccountForms: true))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsRequesterDecidingOwnDowngrade(
        TableClassificationProposal proposal,
        TableClassificationApprovalRequest request,
        string reviewerSid,
        ClassificationOptions options,
        EffectiveProtection? existingProtection,
        ProtectionChangeEvaluation protectionChange)
    {
        if (string.IsNullOrWhiteSpace(proposal.ProposedBySid))
        {
            return false;
        }

        var reviewerIds = CollectPersonalIdentifiers(request.Caller, request.ReviewerSid);
        var isSameActor = string.Equals(proposal.ProposedBySid, reviewerSid, StringComparison.OrdinalIgnoreCase)
            || SeparationOfDutiesService.AnyOverlap(reviewerIds, proposal.ProposedBySid, includeLocalAccountForms: true);
        if (!isSameActor)
        {
            return false;
        }

        if (protectionChange.IsDowngrade)
        {
            return true;
        }

        var maxEffective = request.ColumnsCountOrPublicFallback(options, proposal);
        var existingClass = protectionChange.EffectiveExistingTableClass ?? existingProtection?.DeclaredTableClass;
        if (existingClass is { } resolvedExisting && maxEffective < resolvedExisting.NormalizeOrConfidential())
        {
            return true;
        }

        if (request.ColumnDecisions is null)
        {
            return false;
        }

        var proposedByCol = new Dictionary<string, ColumnClassificationProposal>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in proposal.Columns)
        {
            proposedByCol[col.ColumnName] = col;
        }

        foreach (var dec in request.ColumnDecisions)
        {
            if (!proposedByCol.TryGetValue(dec.ColumnName, out var proposed))
            {
                continue;
            }

            var proposedClass = ResolveColumnProposedProtectionClass(proposed, options);
            var effectiveClass = ResolveDecisionProtectionClass(dec, options, proposed);
            if (effectiveClass < proposedClass || dec.EffectiveSensitivityRank < proposed.ProposedSensitivityRank)
            {
                return true;
            }
        }

        return false;
    }

    private async Task<ContainerRef> ResolveContainerRefAsync(TableIdentifier tableId, CancellationToken ct)
    {
        if (_tableMetadataRepository is not null && _domainRepository is not null)
        {
            var meta = await _tableMetadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
            if (meta is not null)
            {
                var resolver = _governanceDomainService?.ContainerResolver ?? new TableContainerResolver(_domainRepository);
                var defaults = await resolver.ResolveAsync(meta, ct).ConfigureAwait(false);
                if (defaults.IsValid)
                {
                    return defaults.Container;
                }
            }
        }

        return ContainerDefaults.Unassigned.Container;
    }

    private async Task<TableClassificationApprovalResult?> WriteEffectiveProtectionAsync(
        TableClassificationProposal proposal,
        TableClassificationApprovalRequest request,
        WrittenProtectionPlan writtenPlan,
        List<SkippedClassificationColumn> skipped,
        CancellationToken ct)
    {
        if (_governanceDomainService is null)
        {
            return null;
        }
        var callerCtx = CallerOf(request);
        var baselineClass = writtenPlan.BaselineClass;
        var resolvedColumns = writtenPlan.Columns;

        var datasetId = proposal.TableIdentifier.ToString();
        var atomic = _domainRepository as IAtomicGovernanceDomainRepository ?? _governanceDomainService!.AtomicRepository;
        if (atomic is null) return await WriteProtectionBatchAsync(proposal, request, callerCtx, datasetId, baselineClass, resolvedColumns, skipped, ct).ConfigureAwait(false);
        try
        {
            await atomic.ExecuteInTransactionAsync(async innerCt =>
            {
                skipped.Clear();
                if (await WriteProtectionBatchAsync(proposal, request, callerCtx, datasetId, baselineClass, resolvedColumns, skipped, innerCt).ConfigureAwait(false) is { } f)
                    throw new ProtectionBatchRollbackException(f);
            }, ct).ConfigureAwait(false);
            return null;
        }
        catch (ProtectionBatchRollbackException ex) { return ex.Failure; }
    }

    private async Task<TableClassificationApprovalResult?> WriteProtectionBatchAsync(
        TableClassificationProposal proposal,
        TableClassificationApprovalRequest request,
        SecurityPrincipalContext callerCtx,
        string datasetId,
        ProtectionClass baselineClass,
        List<(string ColumnName, ProtectionClass Class, string? MaskCategory)> resolvedColumns,
        List<SkippedClassificationColumn> skipped,
        CancellationToken ct)
    {
        var tableOutcome = await _governanceDomainService!.SetTableProtectionAsync(
            ColumnClassificationCaller.ApprovedProposal(callerCtx), datasetId, baselineClass, requestedMaskCategory: null, ct: ct).ConfigureAwait(false);
        if (tableOutcome.Status == DomainServiceStatus.NotFound) return null;
        if (tableOutcome.Status != DomainServiceStatus.Ok)
            return Fail(proposal, request, tableOutcome.ErrorCode ?? "PROTECTION_WRITE_FAILED", tableOutcome.ErrorMessage ?? "Failed to write table protection.");
        if (tableOutcome.Value is { Outcome: ColumnWriteOutcome.SkippedByPrecedence })
            skipped.Add(new SkippedClassificationColumn(SkippedClassificationColumn.TableMarker, SkippedClassificationColumn.PrecedenceReason));

        TableMetadata? tableMeta = _tableMetadataRepository is null
            ? null
            : await _tableMetadataRepository.GetTableMetadataAsync(proposal.TableIdentifier, ct).ConfigureAwait(false);
        foreach (var (colName, colClass, colMask) in OrderForWrite(resolvedColumns, tableMeta))
        {
            if (colClass == baselineClass && colMask is null) continue;
            if (_columnClassification is null)
                return Fail(proposal, request, "PROTECTION_WRITE_FAILED", "Column classification writes are not available.");
            var colOutcome = await WriteColumnAsync(_columnClassification, proposal, request, colName, colClass, colMask, dryRun: false, ct).ConfigureAwait(false);
            if (colOutcome.Status != DomainServiceStatus.Ok && colOutcome.Status != DomainServiceStatus.NotFound)
                return Fail(proposal, request, colOutcome.ErrorCode ?? "PROTECTION_WRITE_FAILED", colOutcome.ErrorMessage ?? $"Failed to write column protection for '{colName}'.");
            if (colOutcome.Value is { Outcome: ColumnWriteOutcome.SkippedByPrecedence })
                skipped.Add(new SkippedClassificationColumn(colName, SkippedClassificationColumn.PrecedenceReason));
        }

        return null;
    }

    /// <summary>
    /// Column writes lock the column row; two approvals touching the same columns would deadlock if they locked in opposite orders. The
    /// batch therefore writes in ascending column id order (column name when the catalog has no id for the column).
    /// </summary>
    internal static IReadOnlyList<(string ColumnName, ProtectionClass Class, string? MaskCategory)> OrderForWrite(
        List<(string ColumnName, ProtectionClass Class, string? MaskCategory)> columns, TableMetadata? table)
    {
        var ids = table?.Columns.ToDictionary(static c => c.ColumnName, static c => c.Id.ToString("D"), StringComparer.OrdinalIgnoreCase);
        string KeyOf(string name) => ids is not null && ids.TryGetValue(name, out var id) ? id : string.Empty;
        return columns.OrderBy(c => KeyOf(c.ColumnName), StringComparer.Ordinal).ThenBy(static c => c.ColumnName, StringComparer.Ordinal).ToList();
    }

    private sealed class ProtectionBatchRollbackException(TableClassificationApprovalResult failure) : Exception { public TableClassificationApprovalResult Failure { get; } = failure; }

    private static string? NormalizeMaskCategory(string? maskCategory)
    {
        if (string.IsNullOrWhiteSpace(maskCategory) ||
            string.Equals(maskCategory.Trim(), "NONE", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return maskCategory.Trim();
    }

    private static string? ResolveMaskCategoryFromPiiKey(string? piiKey)
    {
        if (string.IsNullOrWhiteSpace(piiKey))
        {
            return null;
        }

        return piiKey.Trim().ToUpperInvariant() switch
        {
            "IBAN" or "CREDIT_CARD" => ClassificationScopes.FinancialCode,
            "HEALTH_DATA" => ClassificationScopes.PiiSpecialCode,
            _ => ClassificationScopes.PiiCode
        };
    }
}

internal static class ClassificationApprovalRequestExtensions
{
    public static ProtectionClass ColumnsCountOrPublicFallback(
        this TableClassificationApprovalRequest request,
        ClassificationOptions options,
        TableClassificationProposal proposal)
    {
        var max = ProtectionClass.Public;
        var decMap = new Dictionary<string, ColumnClassificationDecision>(StringComparer.OrdinalIgnoreCase);
        if (request.ColumnDecisions is not null)
        {
            foreach (var dec in request.ColumnDecisions)
            {
                decMap[dec.ColumnName] = dec;
            }
        }

        foreach (var col in proposal.Columns)
        {
            var cls = decMap.TryGetValue(col.ColumnName, out var dec)
                ? (dec.EffectiveProtectionClass ?? options.ResolveProtectionClass(dec.EffectiveSensitivityKey, dec.EffectiveSensitivityRank))
                : options.ResolveProtectionClass(col.ProposedSensitivityKey, col.ProposedSensitivityRank);
            if (cls > max)
            {
                max = cls;
            }
        }

        return max;
    }
}
