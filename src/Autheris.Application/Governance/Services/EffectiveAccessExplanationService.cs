namespace Autheris.Application.Governance.Services;

using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Tenancy;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

public sealed class EffectiveAccessExplanationService(
    ITableMetadataRepository metadataRepository,
    IConsentRepository consentRepository,
    IConsentResolutionService resolutionService,
    IContainerOwnership? ownershipRepository = null,
    IOptions<GatewayOptions>? gatewayOptions = null,
    IOptions<GovernanceTextOptions>? textOptions = null,
    TimeProvider? timeProvider = null,
    IAccessDecisionPoint? decisionPoint = null,
    ICatalogVisibilityService? catalogVisibility = null,
    IIndividualGrantLimits? individualGrantLimits = null,
    IDecisionTraceBuilder? traceBuilder = null,
    IDecisionTraceAudienceResolver? audienceResolver = null) : IEffectiveAccessExplanationService
{
    private readonly IIndividualGrantLimits _grantLimits = individualGrantLimits ?? IndividualGrantLimits.Unbounded;

    private int DescriptionMaxLength => (textOptions?.Value ?? new GovernanceTextOptions()).ConsentDescriptionMaxLength;

    /// <summary>Upper bound of <see cref="EffectiveTableAccessDto.ConsentDescriptions"/> (decision 9).</summary>
    internal const int MaxDescriptions = 10;

    private TenantId? CatalogOwner => TenantResolver.EffectiveDefaultOf(gatewayOptions?.Value.Tenancy);

    /// <summary>Answer for tables that do not exist or that the caller may not discover (identical on purpose).</summary>
    internal const string TableNotFoundMessage = "Table not found in catalog.";

    /// <summary>Row filter description for callers who are not allowed to see the filter definition.</summary>
    internal const string RowFilterDescription = "Row filter applies (defined by data owner).";

    /// <summary>129 (V-129-10): all a caller (and an owner) learns of a filter that depends on a caller attribute: that one applies. No attribute name, no value.</summary>
    internal const string AttributeRowFilterDescription = "Row filter applies (depends on an attribute of the caller).";

    public async Task<EffectiveTableAccessDto> ExplainMyAccessAsync(
        ClaimsPrincipal principal,
        TableIdentifier table,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);

        var userSid = principal.GetUserSid();
        if (userSid == null)
        {
            return new EffectiveTableAccessDto(
                table.ToString(),
                "DENIED",
                Array.Empty<string>(),
                Array.Empty<string>(),
                Array.Empty<string>(),
                Array.Empty<string>(),
                "Anonymous or unauthenticated principal has no access.",
                null
            );
        }

        var metadata = await metadataRepository.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
        var tenantId = principal.GetTenantId();
        var roles = principal.GetUserRoles();
        var isAdmin = IsGovernanceAdmin(principal, tenantId);

        if (metadata == null)
        {
            // Same lookups as for an existing table, so unknown and hidden tables behave alike.
            if (catalogVisibility is not null)
            {
                await catalogVisibility.FindVisibleAsync(
                    new CatalogCaller(principal, tenantId, CatalogChannel.Mcp),
                    table,
                    ct).ConfigureAwait(false);
            }
            else
            {
                await CatalogVisibility.VisibleTablesAsync(
                    Array.Empty<TableMetadata>(),
                    principal,
                    tenantId,
                    consentRepository,
                    contract: null,
                    CatalogOwner,
                    gatewayOptions?.Value.Catalog.SharedTables,
                    ct).ConfigureAwait(false);
            }

            return NotFound(table);
        }

        var groupSids = principal.GetGroupSids();
        var allUserSids = principal.GetAllUserSids();
        var clock = timeProvider ?? TimeProvider.System;
        var now = clock.GetUtcNow();

        var subjects = (allUserSids != null && allUserSids.Count > 0 ? allUserSids : [userSid.Value])
            .Concat(groupSids)
            .Distinct()
            .ToList();

        TableAccessDecision decision;
        List<Consent> activeConsents;
        if (decisionPoint is not null)
        {
            var subject = SecurityPrincipalContext.FromPrincipal(principal, tenantId, timeProvider: clock);
            decision = await decisionPoint.DecideAsync(
                new AccessRequest(subject, metadata, AccessOperation.Read, AccessTransport.Mcp),
                ct).ConfigureAwait(false);
            if (!decision.IsAllowed)
            {
                return await DeniedExplanationAsync(principal, tenantId, metadata, table, decision, ct).ConfigureAwait(false);
            }

            activeConsents = await LoadActiveConsentsWithPatternsAsync(subjects, table, now, tenantId, ct).ConfigureAwait(false);
        }
        else
        {
            // Claims overload, as the data path: it also reads a plain 'scope' claim (issue #127).
            var callerScopes = TokenAccessScope.GetScopeSet(principal.Claims);
            activeConsents = (await consentRepository.GetActiveConsentsForSubjectsAsync(subjects, table, now, tenantId, ct).ConfigureAwait(false))
                .Where(c => c.TenantId == tenantId)
                .ToList();
            decision = (activeConsents.Any(static c => c.IsPatternGrant) || metadata.Table.ObjectKind == DiscoveryObjectKind.MetricView)
                ? resolutionService.ResolveAccess(
                    userSid.Value,
                    groupSids,
                    roles,
                    table,
                    activeConsents,
                    metadata.Dialect,
                    allUserSids,
                    callerScopes,
                    metadata)
                : resolutionService.ResolveAccess(
                    userSid.Value,
                    groupSids,
                    roles,
                    table,
                    activeConsents,
                    metadata.Dialect,
                    allUserSids,
                    callerScopes);
            if (!decision.IsAllowed)
            {
                return await DeniedExplanationAsync(principal, tenantId, metadata, table, decision, ct).ConfigureAwait(false);
            }
        }

        var allowedCols = new List<string>();
        var maskedCols = new List<string>();
        var deniedCols = new List<string>();

        // only the subject's own decision, only non-Deny columns, no scope name and no rule or consent id.
        var restrictedScope = decision.ScopeClearance is not null;
        var scopeClearRequired = restrictedScope ? new List<string>() : null;

        foreach (var col in metadata.Columns)
        {
            var level = decision.GetEffectiveColumnAccess(col.ColumnName, metadata);
            switch (level)
            {
                case ColumnAccessLevel.Clear:
                    allowedCols.Add(col.ColumnName);
                    break;
                case ColumnAccessLevel.Mask:
                    maskedCols.Add(col.ColumnName);
                    if (scopeClearRequired != null && decision.IsMaskedByScopeRestriction(col.ColumnName, metadata))
                    {
                        scopeClearRequired.Add(col.ColumnName);
                    }

                    break;
                case ColumnAccessLevel.Deny:
                default:
                    deniedCols.Add(col.ColumnName);
                    break;
            }
        }

        var activeRowFilters = new List<string>(RowFilterDisclosure.Describe(decision));
        if (activeRowFilters.Count == 1
            && ReferenceEquals(activeRowFilters[0], RowFilterDescription)
            && !string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql))
        {
            // The SQL (literal values, internal rules) is shown only to owners, delegates and governance admins, and never
            // to a read-only or restricted-scope token, whoever the user is (#708): an agent forwards results to a model provider.
            var canSeeDefinition = !principal.IsReadOnly()
                && !restrictedScope
                && (isAdmin || await IsOwnerOrDelegateAsync(userSid.Value, table, ct).ConfigureAwait(false));
            if (canSeeDefinition)
            {
                activeRowFilters[0] = decision.CombinedRowFilterSql;
            }
        }

        var applicableConsents = MatchingAllowConsents(activeConsents, table, now, userSid.Value, groupSids, roles, allUserSids, _grantLimits).ToList();
        await ConsentDescriptionLoader.LoadAsync(consentRepository, applicableConsents, ct).ConfigureAwait(false);

        // Earliest moment at which the caller's current effective access changes (clamped expiry of matching grants only).
        DateTimeOffset? validTo = null;
        foreach (var c in applicableConsents)
        {
            if (validTo is null || c.EffectiveValidTo(_grantLimits) < validTo)
            {
                validTo = c.EffectiveValidTo(_grantLimits);
            }
        }

        // INC1 decision 9: descriptions come only from the contributing consents (the set above), the most specific
        // grantee first (user or service principal, then group, then role), then the earliest expiry, then the id. Output only through ForOutput.
        var describing = ConsentDescriptionSelector.Order(applicableConsents, _grantLimits)
            .Select(c => ConsentDescriptionText.ForOutput(c.Description, DescriptionMaxLength))
            .ToList();
        var descriptions = describing.OfType<string>().Distinct(StringComparer.Ordinal).Take(MaxDescriptions).ToList();
        var description = descriptions.FirstOrDefault();

        var decisionTrace = await BuildDecisionTraceAsync(principal, tenantId, metadata, decision, clock, ct).ConfigureAwait(false);

        return new EffectiveTableAccessDto(
            table.ToString(),
            "ALLOWED",
            allowedCols,
            maskedCols,
            deniedCols,
            activeRowFilters,
            description,
            validTo,
            restrictedScope,
            scopeClearRequired
        )
        {
            ConsentDescriptions = descriptions,
            DecisionTrace = decisionTrace
        };
    }

    /// <summary>
    /// The audience-filtered trace of an allowed decision. A missing builder or any failure throws
    /// <see cref="DecisionTraceUnavailableException"/>, so no partial explanation is ever returned.
    /// </summary>
    private async Task<IReadOnlyList<DecisionTraceEntry>> BuildDecisionTraceAsync(
        ClaimsPrincipal principal,
        TenantId tenantId,
        TableMetadata metadata,
        TableAccessDecision decision,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (traceBuilder is null)
        {
            throw new DecisionTraceUnavailableException();
        }

        try
        {
            var caller = SecurityPrincipalContext.FromPrincipal(principal, tenantId, timeProvider: clock);
            var audience = audienceResolver is null
                ? DecisionTraceAudience.Self
                : await audienceResolver.ResolveAsync(caller, metadata.Identifier, DecisionTraceAudiences.RestrictedScopeHeld(caller, decision), ct).ConfigureAwait(false);
            return await traceBuilder.BuildAsync(
                new DecisionTraceContext(caller, metadata, AccessOperation.Read, AccessTransport.Mcp, decision, audience),
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not DecisionTraceUnavailableException)
        {
            throw new DecisionTraceUnavailableException(null, ex);
        }
    }

    /// <summary>
    /// Allow consents that apply to the caller, by the very predicate of the access decision
    /// (<see cref="ConsentResolutionService.IsApplicable"/>). Everything the explanation shows about grants derives from this set.
    /// </summary>
    internal static List<Consent> MatchingAllowConsents(
        IReadOnlyList<Consent> consents,
        TableIdentifier table,
        DateTimeOffset now,
        Sid userSid,
        IReadOnlySet<Sid> groupSids,
        IReadOnlySet<string> roles,
        IReadOnlySet<Sid>? allUserSids,
        IIndividualGrantLimits limits) =>
        consents.Where(c => c.Effect == ConsentEffect.Allow && ConsentResolutionService.IsApplicable(c, table, now, userSid, groupSids, roles, allUserSids, limits)).ToList();

    private static EffectiveTableAccessDto NotFound(TableIdentifier table) => new(
        table.ToString(),
        "DENIED",
        Array.Empty<string>(),
        Array.Empty<string>(),
        Array.Empty<string>(),
        Array.Empty<string>(),
        TableNotFoundMessage,
        null);

    private async Task<EffectiveTableAccessDto> DeniedExplanationAsync(
        ClaimsPrincipal principal,
        TenantId tenantId,
        TableMetadata metadata,
        TableIdentifier table,
        TableAccessDecision decision,
        CancellationToken ct)
    {
        // Only tables the caller can discover in the catalog are described; everything else is answered
        // exactly like an unknown table (no columns, same message).
        IReadOnlyList<TableColumn> visibleColumns;
        if (catalogVisibility is not null)
        {
            if (await catalogVisibility.FindVisibleAsync(
                new CatalogCaller(principal, tenantId, CatalogChannel.Mcp),
                table,
                ct).ConfigureAwait(false) is not { } visibleRow)
            {
                return NotFound(table);
            }

            visibleColumns = visibleRow.Table.Columns;
        }
        else
        {
            var visible = await CatalogVisibility.VisibleTablesAsync(
                [metadata], principal, tenantId, consentRepository, contract: null, CatalogOwner, gatewayOptions?.Value.Catalog.SharedTables, ct).ConfigureAwait(false);
            if (visible.Count == 0)
            {
                return NotFound(table);
            }

            visibleColumns = visible[0].Columns;
        }

        return new EffectiveTableAccessDto(
            table.ToString(),
            "DENIED",
            Array.Empty<string>(),
            Array.Empty<string>(),
            visibleColumns.Where(static c => !c.DiscoveryHidden).Select(c => c.ColumnName).ToList(),
            Array.Empty<string>(),
            decision.DeniedReasons.Count > 0 ? string.Join("; ", decision.DeniedReasons) : "No active allow consent.",
            null
        );
    }

    private async Task<List<Consent>> LoadActiveConsentsWithPatternsAsync(
        IReadOnlyList<Sid> subjects,
        TableIdentifier table,
        DateTimeOffset now,
        TenantId tenantId,
        CancellationToken ct)
    {
        var direct = await consentRepository.GetActiveConsentsForSubjectsAsync(subjects, table, now, tenantId, ct).ConfigureAwait(false);
        var patterns = await consentRepository.GetActivePatternConsentsForSubjectsAsync(subjects, tenantId, now, ct).ConfigureAwait(false);
        var merged = new List<Consent>(direct.Count + patterns.Count);
        var seenIds = new HashSet<Guid>();
        foreach (var c in direct.Concat(patterns))
        {
            if (c.TenantId == tenantId && (c.Id == Guid.Empty || seenIds.Add(c.Id)))
            {
                merged.Add(c);
            }
        }

        return merged;
    }

    private static bool IsGovernanceAdmin(ClaimsPrincipal principal, TenantId tenantId) =>
        Autheris.Application.Security.GatewayRoleEvaluator.HasTenantBoundRole(principal, nameof(GatewayRole.GovernanceAdmin), tenantId.Value) ||
        ClusterAdminPolicy.IsCanonicalClusterAdmin(principal);

    /// <summary>Data owner or active delegate of the table (fail-closed: errors mean no).</summary>
    private async Task<bool> IsOwnerOrDelegateAsync(Sid userSid, TableIdentifier table, CancellationToken ct)
    {
        if (ownershipRepository == null)
        {
            return false;
        }

        try
        {
            return await ownershipRepository.IsAuthorizedApproverForTableAsync(table, userSid, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }
}
