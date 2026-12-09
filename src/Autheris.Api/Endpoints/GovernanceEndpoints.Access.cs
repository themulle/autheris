namespace Autheris.Api.Endpoints;

using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Endpoints.Support;
using Autheris.Api.Security;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using TrinoSqlEngine;

public static partial class GovernanceEndpoints
{
    private const int MaxProfileTableEntries = 1000;
    private const int MaxProfileTableEntryLength = 512;

    private static readonly string[] SelfGrantClaimTypes =
    [
        ClaimTypes.PrimarySid, ClaimTypes.NameIdentifier, "objectSid", "onprem_sid", "oid", "sub",
        ClaimTypes.Upn, ClaimTypes.Email, ClaimTypes.Name, "preferred_username", "upn", "email", "name",
        ClaimTypes.Role, "role", "roles"
    ];

    private static void AddIdentifierForms(HashSet<string> set, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        var v = value.Trim();
        set.Add(v);
        var slash = v.LastIndexOf('\\', StringComparison.Ordinal);
        if (slash >= 0 && slash < v.Length - 1)
        {
            set.Add(v[(slash + 1)..]);
        }

        var at = v.IndexOf('@', StringComparison.Ordinal);
        if (at > 0)
        {
            set.Add(v[..at]);
        }
    }

    /// <summary>SR-M-10: True when the subject is the caller (any identifier form) or a group the caller belongs to.</summary>
    internal static bool IsSelfGrantSubject(HttpContext context, string subject)
    {
        var callerIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var claim in context.User.Claims)
        {
            if (SelfGrantClaimTypes.Contains(claim.Type, StringComparer.OrdinalIgnoreCase))
            {
                AddIdentifierForms(callerIds, claim.Value);
            }
        }

        AddIdentifierForms(callerIds, context.User.GetUserSid()?.Value);
        AddIdentifierForms(callerIds, context.User.Identity?.Name);

        var security = EndpointSecurity.GetSecurityContext(context);
        AddIdentifierForms(callerIds, security.UserSid.Value);
        foreach (var group in security.GroupSids)
        {
            AddIdentifierForms(callerIds, group.Value);
        }
        foreach (var role in security.TenantRoles)
        {
            AddIdentifierForms(callerIds, role);
        }
        foreach (var role in security.ClusterRoles)
        {
            AddIdentifierForms(callerIds, role);
        }

        var subjectForms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddIdentifierForms(subjectForms, subject);
        return subjectForms.Any(f => callerIds.Contains(f));
    }

    internal static async Task<IResult> CreateBulkConsentAsync(
        BulkConsentRequest req,
        HttpContext context,
        IAccessProfileRepository accessProfileRepo,
        CancellationToken ct)
    {
        var isPrivileged = GatewayPolicies.HasAnyRequestRole(context, [GatewayRole.GovernanceAdmin]);
        if (!isPrivileged)
        {
            return ApiProblems.Forbidden(httpContext: context);
        }

        if (req == null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Request body is required.", context);
        }

        // NL-SC-07 (O-5d): the plain subject list was removed. A body that still carries it is refused before any lookup or store call;
        // the member is never bound silently.
        if (req.ExtensionData is { } extra && extra.Keys.Any(k => string.Equals(k, "assignedSubjects", StringComparison.OrdinalIgnoreCase)))
        {
            return ApiProblems.BadRequest(
                ApiErrorCodes.AccessProfilePlainSubjectsRemoved,
                "assignedSubjects was removed; use typed assignments.",
                context);
        }

        if (string.IsNullOrWhiteSpace(req.Subject))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Subject is required.", context);
        }

        var trimmedSubject = req.Subject.Trim();
        var callerSid = context.User.GetUserSid()?.Value ?? context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? context.User.Identity?.Name ?? string.Empty;

        // Segregation of Duties (SoD): self-grant is strictly forbidden. SR-M-10: compare against ALL caller identifiers
        // (SID, name, UPN, e-mail, oid, sub, ...), their account-name forms and the caller's groups, case-insensitively.
        if (IsSelfGrantSubject(context, trimmedSubject))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Segregation of Duties (SoD) violation: Self-grant of access profiles is strictly prohibited.", context);
        }

        if (!Autheris.Application.Governance.Requests.JustificationPolicy.TryValidate(req.Justification, out var normalizedJustification, out _))
        {
            return ApiProblems.BadRequest(
                ApiErrorCodes.BadRequest,
                $"Justification is required and must be between {Autheris.Application.Governance.Requests.JustificationPolicy.MinLength} and {Autheris.Application.Governance.Requests.JustificationPolicy.MaxLength} characters long.",
                context);
        }

        // ValidDays validation bounded by GrantValidityPolicy
        var validityPolicy = context.RequestServices.GetService<IGrantValidityPolicy>() ?? GrantValidityPolicy.CreateDefault();
        try
        {
            validityPolicy.ValidateDurationDays(req.ValidDays);
        }
        catch (GrantValidityException ex)
        {
            var code = ex.ErrorCode == "VALIDATION_ERROR" ? ApiErrorCodes.BadRequest : ex.ErrorCode;
            var detail = ex.ErrorCode == "VALIDITY_EXCEEDS_MAXIMUM"
                ? "Requested grant validity exceeds the configured maximum duration."
                : "validDays must be a positive number of days within the configured maximum.";
            return ApiProblems.BadRequest(code, detail, context);
        }

        // MaskingMode validation. Enum.TryParse also accepts any numeric string (e.g. "7"), so an undefined value is rejected explicitly:
        // it would otherwise be stored and ranked/applied as an unknown mode.
        if (!Enum.TryParse<MaskingPolicyMode>(req.MaskingMode, ignoreCase: true, out var mode) || !Enum.IsDefined(mode))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The maskingMode is invalid. Supported values: Default, Unmasked, Strict.", context);
        }

        // Tables validation
        if (req.Tables == null || req.Tables.Count == 0)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "At least one target table pattern must be provided in 'tables'.", context);
        }

        // The entries are stored one per row (512 characters, at most 1000 per profile): a blank, over-long or surplus entry is refused before any write, without echoing it.
        if (req.Tables.Count > MaxProfileTableEntries)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, $"'tables' must not contain more than {MaxProfileTableEntries} entries.", context);
        }

        if (req.Tables.Any(t => string.IsNullOrWhiteSpace(t)))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Every entry in 'tables' must be a non-blank table pattern.", context);
        }

        if (req.Tables.Any(t => t.Trim().Length > MaxProfileTableEntryLength))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, $"Every entry in 'tables' must be at most {MaxProfileTableEntryLength} characters long.", context);
        }

        // Overbroad wildcard restriction: *.* or * is forbidden for Unmasked
        if (mode == MaskingPolicyMode.Unmasked)
        {
            if (req.Tables.Any(t => string.IsNullOrWhiteSpace(t) || t.Trim() is "*.*" or "*"))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Overbroad wildcard '*.*' is prohibited for Unmasked access profiles. Minimum schema scope required (e.g. 'tem.*').", context);
            }
        }

        // SR-M-10: clear-text (Unmasked) access must pass the Four-Eyes approval workflow of single consents;
        // the bulk path activates profiles immediately and therefore never creates them.
        if (mode == MaskingPolicyMode.Unmasked)
        {
            return ApiProblems.Forbidden(
                ApiErrorCodes.AccessDenied,
                "Unmasked access profiles cannot be created via bulk consent because they require approval by a different administrator. Use the consent request/approval workflow.",
                context);
        }

        // Free-SQL row filters are rejected; use req.RowScope referencing active row policies instead.
        if (!string.IsNullOrWhiteSpace(req.RowFilter))
        {
            return ApiProblems.BadRequest(
                ApiErrorCodes.RowFilterSyntaxInvalid,
                "The row filter predicate is not valid SQL.",
                context);
        }

        var tenantId = EndpointSecurity.GetRequestTenant(context);
        var rowScope = req.RowScope ?? [];
        if (rowScope.Count > 0)
        {
            var vfRepo = context.RequestServices.GetService<Autheris.Application.VirtualFilters.IVirtualFilterRepository>();
            var snapshot = vfRepo is not null
                ? await vfRepo.LoadSnapshotAsync(ct).ConfigureAwait(false)
                : Autheris.Application.VirtualFilters.VirtualFilterSnapshot.Empty;
            try
            {
                Autheris.Application.Policy.RowScopes.GrantRowScopeValidator.Validate(rowScope, tenantId, snapshot);
            }
            catch (Autheris.Application.Policy.RowScopes.RowScopeValidationException ex)
            {
                var logger = (context.RequestServices?.GetService(typeof(Microsoft.Extensions.Logging.ILoggerFactory)) as Microsoft.Extensions.Logging.ILoggerFactory)
                    ?.CreateLogger("Autheris.Api.Endpoints.GovernanceEndpoints");
                if (logger is not null) Microsoft.Extensions.Logging.LoggerExtensions.LogWarning(logger, ex, "Row scope validation failed ({Code}).", ex.Code);
                return ApiProblems.BadRequest(ex.Code, "The row scope rule is invalid.", context);
            }
        }

        var now = DateTimeOffset.UtcNow;
        var validTo = GrantTimeMath.AddSaturating(now, GrantTimeMath.DaysToSpan(req.ValidDays));
        var profileId = $"prof-{trimmedSubject.ToLowerInvariant()}-{mode.ToString().ToLowerInvariant()}-{now:yyyyMMddHHmmss}-{Guid.NewGuid().ToString("N")[..6]}";
        var targetTables = req.Tables.Select(t => t.Trim()).ToList();

        // Calculate matched tables
        int tablesMatched = 0;
        IReadOnlyList<TableMetadata>? matchedTables = null; // null = classification unavailable (fail closed to Sensitive)
        var metaRepo = context.RequestServices.GetService<ITableMetadataRepository>();
        if (metaRepo != null)
        {
            try
            {
                matchedTables = (await CatalogTablePageReader.ReadAllAsync(
                    metaRepo,
                    new CatalogTableQuery(IncludeInactive: false),
                    t => t.Table.IsActive && targetTables.Any(pattern => AccessProfile.MatchesPattern(pattern, t.Identifier)),
                    ct: ct).ConfigureAwait(false)).ToList();
                tablesMatched = matchedTables.Count;
            }
            catch
            {
                // Fallback to table count if metadata repository query fails
                tablesMatched = targetTables.Count;
            }
        }
        else
        {
            tablesMatched = targetTables.Count;
        }

        var subjectType = string.IsNullOrWhiteSpace(req.SubjectType) ? "User" : req.SubjectType.Trim();

        // every individual grant is time-bound within the class maximum (also for bulk grants).
        if (GranteeTypeParsing.IsRetiredRole(subjectType))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, GranteeTypeParsing.RoleRefusedMessage, context);
        }

        if (!GranteeTypeParsing.TryParse(subjectType, out var bulkGranteeType))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The subjectType is invalid. Supported values: User, Group, ServicePrincipal.", context);
        }

        var grantPolicy = context.RequestServices.GetService<IGrantPolicy>() ?? new GrantPolicy();
        var grantDecision = grantPolicy.Evaluate(new GrantRequest(
            bulkGranteeType,
            trimmedSubject,
            GrantKind.BulkGrant,
            validTo,
            now,
            GrantClassifier.Classify(matchedTables),
            mode,
            Requester: callerSid,
            Justification: normalizedJustification));
        if (!grantDecision.Allowed)
        {
            return ApiProblems.BadRequest(
                grantDecision.ErrorCode ?? ApiErrorCodes.BadRequest,
                "The grant violates the grant rules.",
                context,
                new Dictionary<string, object?>(StringComparer.Ordinal) { ["maxValidTo"] = grantDecision.MaxValidTo });
        }

        var profile = new AccessProfile
        {
            ProfileId = profileId,
            TenantId = tenantId,
            Name = $"BulkConsent_{trimmedSubject}_{mode}",
            MaskingMode = mode,
            TargetTables = targetTables,
            RowScope = rowScope,
            CreatedAt = now,
            ValidTo = validTo,
            Justification = normalizedJustification,
            CreatedBy = callerSid
        };

        await accessProfileRepo.UpsertProfileAsync(profile, ct).ConfigureAwait(false);

        // the assignment goes through the strict assignment API (time-bound individual grants, Unmasked and break-glass rules).
        // A rejection leaves no unassigned profile behind.
        var assignmentSubjectType = bulkGranteeType switch
        {
            GranteeType.Group => AccessProfileSubjectType.Group,
            _ => AccessProfileSubjectType.User
        };
        try
        {
            await accessProfileRepo.AssignProfileAsync(tenantId, profileId, new AccessProfileAssignment
            {
                Subject = trimmedSubject,
                SubjectType = assignmentSubjectType,
                ExpiresAt = validTo,
                CreatedBy = callerSid,
                Justification = profile.Justification
            }, ct).ConfigureAwait(false);
        }
        catch (AccessProfileAssignmentRejectedException ex)
        {
            await accessProfileRepo.DeleteProfileAsync(tenantId, profileId, CancellationToken.None).ConfigureAwait(false);
            return ApiProblems.BadRequest(ex.Code, "The access profile assignment violates the grant rules.", context);
        }
        catch
        {
            await accessProfileRepo.DeleteProfileAsync(tenantId, profileId, CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        // Tier-A audit anchoring (CONSENT_GRANTED)
        var auditEvent = new AuditLogEntry
        {
            TenantId = tenantId,
            EventType = AuditEventTypes.ConsentGranted,
            ActorSid = context.User.GetUserSid() ?? new Sid(callerSid),
            TargetTable = string.Join(",", targetTables),
            Decision = "ALLOW",
            TraceId = context.TraceIdentifier,
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                profileId,
                subject = trimmedSubject,
                subjectType,
                maskingMode = mode.ToString(),
                tables = targetTables,
                rowScope = profile.RowScope,
                validDays = req.ValidDays,
                validTo,
                justification = profile.Justification,
                tablesMatched
            })
        };

        var auditRepo = context.RequestServices.GetRequiredService<Autheris.Application.Audit.IAuditWriter>();
        await auditRepo.RecordRequiredAsync(auditEvent, CancellationToken.None).ConfigureAwait(false);

        // Cluster-wide cache invalidation (AR-01)
        var accessProfileCache = context.RequestServices.GetService<Autheris.Application.Policy.Interfaces.IAccessProfileCache>();
        if (accessProfileCache != null)
        {
            try
            {
                await accessProfileCache.InvalidateTenantAsync(tenantId, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var failAudit = new AuditLogEntry
                {
                    TenantId = tenantId,
                    EventType = AuditEventTypes.ProfileInvalidationFailed,
                    ActorSid = context.User.GetUserSid() ?? new Sid(callerSid),
                    Decision = "DENY",
                    TraceId = context.TraceIdentifier,
                    DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                    {
                        reasonType = ex.GetType().Name,
                        tenant = tenantId.Value,
                        subject = trimmedSubject
                    })
                };
                await auditRepo.RecordRequiredAsync(failAudit, CancellationToken.None).ConfigureAwait(false);
                return ApiProblems.ServiceUnavailable(httpContext: context);
            }
        }
        else
        {
            var clusterState = context.RequestServices.GetService<IDistributedClusterStateProvider>();
            if (clusterState != null)
            {
                var bumped = await clusterState.IncrementAsync($"profile_epoch:{tenantId.Value}", 1, TimeSpan.Zero, CancellationToken.None).ConfigureAwait(false);
                if (!bumped.HasValue)
                {
                    return ApiProblems.ServiceUnavailable(httpContext: context);
                }
            }
        }

        var message = mode == MaskingPolicyMode.Unmasked
            ? "Bulk consent and unmasked access profile successfully created and activated."
            : "Bulk consent and access profile successfully created and activated.";

        return Results.Created($"/api/v1/governance/access-profiles/{profileId}", new
        {
            profileId,
            subject = trimmedSubject,
            maskingMode = mode.ToString(),
            tablesMatched,
            rowScope = profile.RowScope,
            validTo,
            auditEventId = auditEvent.Id,
            message
        });
    }

    internal static async Task<IResult> GetProfilesAsync(
        HttpContext context,
        IAccessProfileRepository accessProfileRepo,
        CancellationToken ct)
    {
        var isPrivileged = GatewayPolicies.HasAnyRequestRole(context, [GatewayRole.ClusterAdmin, GatewayRole.TenantAdmin, GatewayRole.GovernanceAdmin, GatewayRole.SecurityAuditor]);
        if (!isPrivileged)
        {
            return ApiProblems.Forbidden(httpContext: context);
        }

        var tenantId = EndpointSecurity.GetRequestTenant(context);
        var profiles = await accessProfileRepo.GetAllProfilesAsync(tenantId, ct).ConfigureAwait(false);
        var limits = IndividualGrantLimitsResolution.GetIndividualGrantLimits(context.RequestServices);
        var json = ProfileJsonOptions(context);
        var showRejectDetails = GatewayPolicies.HasRequestRole(context, GatewayRole.GovernanceAdmin);
        return Results.Ok(profiles.Select(p => ProfileView(showRejectDetails ? p : WithoutRejectDetails(p), limits, json)).ToList());
    }

    internal static async Task<IResult> GetProfileByIdAsync(
        string id,
        HttpContext context,
        IAccessProfileRepository accessProfileRepo,
        CancellationToken ct)
    {
        var isPrivileged = GatewayPolicies.HasAnyRequestRole(context, [GatewayRole.ClusterAdmin, GatewayRole.TenantAdmin, GatewayRole.GovernanceAdmin, GatewayRole.SecurityAuditor]);
        if (!isPrivileged)
        {
            return ApiProblems.Forbidden(httpContext: context);
        }

        // A whitespace-only route id (for example %0D) names no profile: answer like an unknown id instead of reaching the repository guard.
        if (string.IsNullOrWhiteSpace(id))
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The profile was not found.", context);
        }

        var tenantId = EndpointSecurity.GetRequestTenant(context);
        var profile = await accessProfileRepo.GetProfileAsync(tenantId, id, ct).ConfigureAwait(false);
        if (profile == null)
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The profile was not found.", context);
        }

        var shown = GatewayPolicies.HasRequestRole(context, GatewayRole.GovernanceAdmin) ? profile : WithoutRejectDetails(profile);
        return Results.Ok(ProfileView(shown, IndividualGrantLimitsResolution.GetIndividualGrantLimits(context.RequestServices), ProfileJsonOptions(context)));
    }

    /// <summary>The reject reason and the rejecting person are only shown to Data Governance; every other reader gets the state without them.</summary>
    private static AccessProfile WithoutRejectDetails(AccessProfile p) => new()
    {
        ProfileId = p.ProfileId, Name = p.Name, TenantId = p.TenantId, MaskingMode = p.MaskingMode, TargetTables = p.TargetTables, RowScope = p.RowScope,
        WriteRules = p.WriteRules, CreatedAt = p.CreatedAt, ValidTo = p.ValidTo, Justification = p.Justification, CreatedBy = p.CreatedBy,
        Assignments = [.. p.Assignments.Select(a => a with { RejectReason = null, RejectedBy = null })]
    };

    /// <summary>
    /// The one decider gate of an access-profile assignment, shared by the decision route and the approver inbox. It returns null when the caller may decide, otherwise the refusal.
    /// The grantee never decides; the requester may reject (withdraw) but never approve; for an individual Unmasked grant the caller must be the data owner (or a delegate) of every matched table.
    /// </summary>
    internal static async Task<IResult?> CheckProfileAssignmentDeciderAsync(
        HttpContext context,
        AccessProfile profile,
        AccessProfileAssignment assignment,
        string callerSid,
        bool approve,
        CancellationToken ct,
        Dictionary<string, IResult?>? ownerCache = null)
    {
        if (IsSelfGrantSubject(context, assignment.Subject.Trim()))
        {
            return approve
                ? ApiProblems.Forbidden(AccessProfileAssignmentRules.SameApprover, "Four-eyes: the approver must differ from the requester and the grantee.", context)
                : ApiProblems.Forbidden(httpContext: context);
        }

        if (approve && string.Equals(assignment.CreatedBy?.Trim(), callerSid, StringComparison.OrdinalIgnoreCase))
        {
            return ApiProblems.Forbidden(AccessProfileAssignmentRules.SameApprover, "Four-eyes: the approver must differ from the requester and the grantee.", context);
        }

        // Route (b): an individual Unmasked grant needs the data owner (or delegate) of every matched table, for either decision.
        if (profile.MaskingMode != MaskingPolicyMode.Unmasked || assignment.SubjectType != AccessProfileSubjectType.User || assignment.Kind != AccessProfileAssignmentKind.Standard)
        {
            return null;
        }

        if (ownerCache != null && ownerCache.TryGetValue(profile.ProfileId, out var cached))
        {
            return cached;
        }

        var refusal = await CheckDataOwnerOfProfileTablesAsync(context, profile, callerSid, ct).ConfigureAwait(false);
        if (ownerCache != null)
        {
            ownerCache[profile.ProfileId] = refusal;
        }

        return refusal;
    }

    private static async Task<IResult?> CheckDataOwnerOfProfileTablesAsync(HttpContext context, AccessProfile profile, string callerSid, CancellationToken ct)
    {
        // EP-01: Individual unmasked assignment may only be decided for concrete patterns (no wildcard)
        if (profile.HasWildcardPattern)
        {
            return ApiProblems.Forbidden(ApiErrorCodes.DataOwnerApprovalRequired, "Individual unmasked assignments cannot be decided for wildcard target tables.", context);
        }

        var owners = context.RequestServices.GetService<IContainerOwnership>();
        var metaRepo = context.RequestServices.GetService<ITableMetadataRepository>();
        if (owners == null || metaRepo == null)
        {
            return ApiProblems.ServiceUnavailable(httpContext: context); // fail closed: ownership cannot be verified
        }

        var matched = await CatalogTablePageReader.ReadAllAsync(
            metaRepo,
            new CatalogTableQuery(IncludeInactive: false),
            t => t.Table.IsActive && profile.MatchesTable(t.Identifier),
            ct: ct).ConfigureAwait(false);

        // EP-01: At least one table must match
        if (matched.Count == 0)
        {
            return ApiProblems.Forbidden(ApiErrorCodes.DataOwnerApprovalRequired, "No catalogued tables match the profile target tables.", context);
        }

        foreach (var table in matched)
        {
            if (!await owners.IsAuthorizedApproverForTableAsync(table.Identifier, new Sid(callerSid), ct).ConfigureAwait(false))
            {
                return ApiProblems.Forbidden(ApiErrorCodes.DataOwnerApprovalRequired, "The caller is not the data owner or a delegate of a matched table.", context);
            }
        }

        return null;
    }

    private static JsonSerializerOptions ProfileJsonOptions(HttpContext context) =>
        context.RequestServices.GetService<Microsoft.Extensions.Options.IOptions<Microsoft.AspNetCore.Http.Json.JsonOptions>>()?.Value.SerializerOptions
            ?? new JsonSerializerOptions(JsonSerializerDefaults.Web);

    /// <summary>
    /// A profile as the profile API returns it: its stored fields plus <c>effectiveValidTo</c>, the expiry after the read-time clamp of this
    /// host's individual grant limits (a computed value, so it is added explicitly).
    /// </summary>
    internal static JsonObject ProfileView(AccessProfile profile, IIndividualGrantLimits limits, JsonSerializerOptions json)
    {
        var view = JsonSerializer.SerializeToNode(profile, json)!.AsObject();
        view[json.PropertyNamingPolicy?.ConvertName(nameof(AccessProfile.EffectiveValidTo)) ?? nameof(AccessProfile.EffectiveValidTo)] =
            JsonSerializer.SerializeToNode(profile.EffectiveValidTo(limits), json);
        return view;
    }

    /// <summary>
    /// Decides a pending access-profile assignment by its id: <c>APPROVE</c> or <c>REJECT</c> (the reason is optional and only kept for a rejection).
    /// Order: role (403), body, action and reason (400), lookup (404), decider gate (403/503), state (409), store.
    /// </summary>
    internal static async Task<IResult> DecideProfileAssignmentAsync(
        HttpContext context,
        string id,
        Guid assignmentId,
        IAccessProfileRepository accessProfileRepo,
        CancellationToken ct)
    {
        // Every refusal is audited as a denial by the request audit (never as the route's default approval type).
        static IResult Refused(HttpContext http, string reason, IResult result)
        {
            http.Features.Get<AuditContext>()?.Deny(reason, AuditEventTypes.AuthzEndpointDenied);
            return result;
        }

        if (!GatewayPolicies.HasRequestRole(context, GatewayRole.GovernanceAdmin))
        {
            return Refused(context, "FORBIDDEN", ApiProblems.Forbidden(httpContext: context));
        }

        var callerSid = context.User.GetUserSid()?.Value ?? context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? context.User.Identity?.Name ?? string.Empty;
        if (string.IsNullOrWhiteSpace(callerSid))
        {
            return Refused(context, "FORBIDDEN", ApiProblems.Forbidden(httpContext: context));
        }

        var (body, bodyError) = await Approvals.ApprovalDecisionRequest.ReadAsync<ProfileAssignmentDecisionRequest>(context, ct).ConfigureAwait(false);
        if (body == null)
        {
            return Refused(context, "INVALID_DECISION_BODY", bodyError!);
        }

        if (!Approvals.ApprovalDecisionRequest.TryReadAction(context, body.Action, out var action, out var actionError))
        {
            return Refused(context, "INVALID_DECISION_ACTION", actionError!);
        }

        if (!Approvals.ApprovalDecisionRequest.TryNormalizeText(body.Reason, MaxAssignmentRejectReasonLength, out var reason))
        {
            return Refused(context, "INVALID_DECISION_REASON", ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The reason is invalid.", context));
        }

        var approve = action == Approvals.ApprovalAction.Approve;
        if (string.IsNullOrWhiteSpace(id))
        {
            return Refused(context, "ASSIGNMENT_NOT_FOUND", ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The assignment does not exist.", context));
        }

        var tenantId = EndpointSecurity.GetRequestTenant(context);
        var profile = await accessProfileRepo.GetProfileAsync(tenantId, id, ct).ConfigureAwait(false);
        var assignment = profile?.Assignments.FirstOrDefault(a => a.Id == assignmentId);
        if (profile == null || assignment == null)
        {
            return Refused(context, "ASSIGNMENT_NOT_FOUND", ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The assignment does not exist.", context));
        }

        if (await CheckProfileAssignmentDeciderAsync(context, profile, assignment, callerSid, approve, ct).ConfigureAwait(false) is { } refusal)
        {
            return Refused(context, "DECIDER_REFUSED", refusal);
        }

        static IResult NotPendingResult(HttpContext http) =>
            Refused(http, "ASSIGNMENT_NOT_PENDING", ApiProblems.Conflict(ApiErrorCodes.Conflict, "The assignment is not waiting for a decision.", http));

        if (assignment.Status != AccessProfileAssignmentStatus.Pending || !AccessProfileAssignmentRules.NeedsApproval(profile))
        {
            return NotPendingResult(context);
        }

        // The decision audit row is written by the store in the decision transaction; the reason text is never audited, only its length.
        var actor = context.User.GetUserSid() ?? new Sid(callerSid);
        var decisionAudit = new AuditLogEntry
        {
            TenantId = tenantId,
            EventType = approve ? AuditEventTypes.ConsentApproved : AuditEventTypes.ConsentDenied,
            ActorSid = actor,
            TargetTable = string.Join(",", profile.TargetTables),
            Decision = "ALLOW",
            TraceId = context.Features.Get<AuditContext>()?.TraceId ?? context.TraceIdentifier,
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["profileId"] = id,
                ["assignmentId"] = assignmentId,
                ["action"] = approve ? "APPROVE" : "REJECT",
                ["maskingMode"] = profile.MaskingMode.ToString(),
                ["decidedBy"] = callerSid,
                ["createdBy"] = assignment.CreatedBy,
                ["rejectReasonLength"] = approve ? 0 : reason?.Length ?? 0
            })
        };

        AccessProfileAssignment decided;
        string? invalidationFailure = null;
        try
        {
            decided = await accessProfileRepo.DecideAssignmentAsync(tenantId, id, assignmentId, approve, callerSid, approve ? null : reason, decisionAudit, ct).ConfigureAwait(false);
        }
        catch (Autheris.Application.Audit.AuditUnavailableException ex)
        {
            // Nothing was committed: the assignment stays pending and no cache is touched. Only the exception type is logged.
            if (context.RequestServices.GetService<Microsoft.Extensions.Logging.ILoggerFactory>()?.CreateLogger("Autheris.Api.Endpoints.ProfileAssignmentDecision") is { } logger)
            {
                Microsoft.Extensions.Logging.LoggerExtensions.LogError(logger, "The profile assignment decision audit is unavailable ({ExceptionType})", ex.GetType().Name);
            }

            DenyBestEffort(context, "DECISION_AUDIT_UNAVAILABLE");
            return ApiProblems.ServiceUnavailable(httpContext: context);
        }
        catch (AccessProfileInvalidationFailedException ex)
        {
            // The decision is committed, but its follow-up failed (cache invalidation or audit chain anchor); the failure is audited below and the caller gets a 503 that does not claim the decision was lost.
            decided = ex.Decided;
            invalidationFailure = ProfileCacheInvalidationFailedReason;
            LogDecisionFollowUpFailure(context, ex);
        }
        catch (AccessProfileAssignmentRejectedException ex) when (ex.Code == AccessProfileAssignmentRules.NotPending)
        {
            return NotPendingResult(context);
        }
        catch (AccessProfileAssignmentRejectedException ex)
        {
            return Refused(context, ex.Code, ApiProblems.BadRequest(ex.Code, "The decision violates the grant rules.", context));
        }
        catch (KeyNotFoundException)
        {
            return Refused(context, "ASSIGNMENT_NOT_FOUND", ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The assignment does not exist.", context));
        }

        var auditRepo = context.RequestServices.GetRequiredService<Autheris.Application.Audit.IAuditWriter>();

        // The approval changes what is effective, so the cache is invalidated before the response and the audit; a failure is a 503.
        if (approve && invalidationFailure == null && context.RequestServices.GetService<Autheris.Application.Policy.Interfaces.IAccessProfileCache>() is { } cache)
        {
            try
            {
                await cache.InvalidateTenantAsync(tenantId, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                invalidationFailure = ProfileCacheInvalidationFailedReason;
                LogDecisionFollowUpFailure(context, ex);
            }
        }

        context.Features.Get<AuditContext>()?.MarkHandled();

        if (invalidationFailure != null)
        {
            await auditRepo.RecordRequiredAsync(new AuditLogEntry
            {
                TenantId = tenantId,
                EventType = AuditEventTypes.ProfileInvalidationFailed,
                ActorSid = actor,
                Decision = "DENY",
                TraceId = context.TraceIdentifier,
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new { reason = invalidationFailure, tenant = tenantId.Value, profileId = id, assignmentId })
            }, CancellationToken.None).ConfigureAwait(false);
            return ApiProblems.ServiceUnavailable(httpContext: context);
        }

        return Results.Ok(new
        {
            profileId = id,
            assignmentId,
            status = decided.Status.ToString().ToUpperInvariant(),
            decidedBy = callerSid,
            decidedAt = approve ? decided.ApprovedAt : decided.RejectedAt
        });
    }

    // Fixed reason code of the audit row; the exception type is logged only, never put into the audit details.
    private const string ProfileCacheInvalidationFailedReason = "PROFILE_CACHE_INVALIDATION_FAILED";

    private static void LogDecisionFollowUpFailure(HttpContext context, Exception failure)
    {
        if (context.RequestServices.GetService<Microsoft.Extensions.Logging.ILoggerFactory>()?.CreateLogger("Autheris.Api.Endpoints.ProfileAssignmentDecision") is { } logger)
        {
            Microsoft.Extensions.Logging.LoggerExtensions.LogError(logger, failure, "The follow-up of a committed profile assignment decision failed ({ExceptionType})", failure.GetType().Name);
        }
    }

    private static void DenyBestEffort(HttpContext context, string reason)
    {
        try
        {
            context.Features.Get<AuditContext>()?.Deny(reason, AuditEventTypes.AuthzEndpointDenied);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The route-level denial is best effort; the 503 stays a 503.
        }
    }

    private const int MaxAssignmentRejectReasonLength = 512;

    internal static async Task<IResult> DeleteProfileAsync(
        string id,
        HttpContext context,
        IAccessProfileRepository accessProfileRepo,
        CancellationToken ct)
    {
        var isPrivileged = GatewayPolicies.HasAnyRequestRole(context, [GatewayRole.GovernanceAdmin]);
        if (!isPrivileged)
        {
            return ApiProblems.Forbidden(httpContext: context);
        }

        // A whitespace-only route id names no profile: there is nothing to revoke or invalidate, so answer like an unknown id.
        if (string.IsNullOrWhiteSpace(id))
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The profile was not found.", context);
        }

        var tenantId = EndpointSecurity.GetRequestTenant(context);
        var callerSid = context.User.GetUserSid()?.Value ?? context.User.Identity?.Name ?? "UNKNOWN";
        var profile = await accessProfileRepo.GetProfileAsync(tenantId, id, ct).ConfigureAwait(false);
        if (profile == null)
        {
            // GHSA-335j-6vwc-7p4c: profile revoke retry
            var invalidatedOnRetry = await TryInvalidateAccessProfileCacheAsync(context, tenantId, id, callerSid, ct).ConfigureAwait(false);
            if (!invalidatedOnRetry)
            {
                return ApiProblems.ServiceUnavailable(httpContext: context);
            }
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The profile was not found.", context);
        }

        await accessProfileRepo.DeleteProfileAsync(tenantId, id, ct).ConfigureAwait(false);

        var auditEvent = new AuditLogEntry
        {
            TenantId = tenantId,
            EventType = AuditEventTypes.ConsentRevoked,
            ActorSid = context.User.GetUserSid() ?? new Sid(callerSid),
            TargetTable = string.Join(",", profile.TargetTables),
            Decision = "DENY",
            TraceId = context.TraceIdentifier,
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                profileId = id,
                profile.Name,
                profile.MaskingMode,
                profile.TargetTables,
                assignments = profile.Assignments.Select(a => new { a.SubjectType, a.Subject }),
                revokedBy = callerSid
            })
        };

        var auditRepo = context.RequestServices.GetRequiredService<Autheris.Application.Audit.IAuditWriter>();
        await auditRepo.RecordRequiredAsync(auditEvent, CancellationToken.None).ConfigureAwait(false);

        // Cluster-wide cache invalidation (AR-01)
        var invalidated = await TryInvalidateAccessProfileCacheAsync(context, tenantId, id, callerSid, ct).ConfigureAwait(false);
        if (!invalidated)
        {
            return ApiProblems.ServiceUnavailable(httpContext: context);
        }

        return Results.Ok(new { id, revoked = true, auditEventId = auditEvent.Id });
    }

    private static async Task<bool> TryInvalidateAccessProfileCacheAsync(
        HttpContext context,
        TenantId tenantId,
        string id,
        string callerSid,
        CancellationToken ct)
    {
        var accessProfileCache = context.RequestServices.GetService<Autheris.Application.Policy.Interfaces.IAccessProfileCache>();
        if (accessProfileCache != null)
        {
            try
            {
                await accessProfileCache.InvalidateTenantAsync(tenantId, CancellationToken.None).ConfigureAwait(false);
                return true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var writer = context.RequestServices.GetService<Autheris.Application.Audit.IAuditWriter>();
                if (writer != null)
                {
                    var failAudit = new AuditLogEntry
                    {
                        TenantId = tenantId,
                        EventType = AuditEventTypes.ProfileInvalidationFailed,
                        ActorSid = context.User.GetUserSid() ?? new Sid(callerSid),
                        Decision = "DENY",
                        TraceId = context.TraceIdentifier,
                        DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                        {
                            reasonType = ex.GetType().Name,
                            tenant = tenantId.Value,
                            profileId = id
                        })
                    };
                    await writer.RecordRequiredAsync(failAudit, CancellationToken.None).ConfigureAwait(false);
                }
                return false;
            }
        }
        else
        {
            var clusterState = context.RequestServices.GetService<IDistributedClusterStateProvider>();
            if (clusterState != null)
            {
                var bumped = await clusterState.IncrementAsync($"profile_epoch:{tenantId.Value}", 1, TimeSpan.Zero, CancellationToken.None).ConfigureAwait(false);
                if (!bumped.HasValue)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static string ResolveTenantBoundClientId(HttpContext context, string clientId, out bool isForbidden)
    {
        isForbidden = false;
        var reqTenant = EndpointSecurity.GetRequestTenant(context).Value;
        var isCanonicalClusterAdmin = EndpointSecurity.IsCanonicalClusterAdmin(context.User);

        var colonIdx = clientId.IndexOf(':', StringComparison.Ordinal);
        if (colonIdx > 0)
        {
            var targetTenant = clientId[..colonIdx];
            if (!isCanonicalClusterAdmin && !string.Equals(targetTenant, reqTenant, StringComparison.OrdinalIgnoreCase))
            {
                isForbidden = true;
                return clientId;
            }
            return clientId;
        }

        return string.IsNullOrWhiteSpace(reqTenant) ? clientId : $"{reqTenant}:{clientId}";
    }
}
