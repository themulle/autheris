namespace Autheris.Application.Policy.Pdp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Exceptions;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class AccessDecisionPoint
{
    private async ValueTask<TableAccessDecision> DecideWriteAsync(AccessRequest request, CancellationToken ct)
    {
        var subject = request.Subject;
        var metadata = request.Object;
        var table = metadata.Identifier;

        if (!subject.IsAuthenticated)
        {
            return PreconditionDenied(table, "IDENTITY_INCOMPLETE", "Identity", null, "Access denied: write operations require an authenticated caller.");
        }

        if (request.Transport is not (AccessTransport.WebSql or AccessTransport.Discovery or AccessTransport.GraphQl or AccessTransport.Rest))
        {
            return PreconditionDenied(
                table,
                "WRITE_TRANSPORT_NOT_WIRED",
                "Transport",
                request.Transport.ToString(),
                $"Write access on transport '{request.Transport}' is not permitted (dml_transport_not_wired).");
        }

        if (_writeGrantEvaluator == null)
        {
            return TableAccessDecision.Denied(table, $"Write access to table '{table.ToQualifiedName()}' denied by policy (write grant evaluator unavailable).") with
            {
                Reasons = [new DecisionReason(DecisionStep.DefaultDeny, "POLICY_UNAVAILABLE", "WriteGrant", null)],
                EvaluatedByPdp = true
            };
        }

        var writeOp = request.Operation switch
        {
            AccessOperation.Insert => WriteOperation.Insert,
            AccessOperation.Update => WriteOperation.Update,
            AccessOperation.Delete => WriteOperation.Delete,
            _ => throw new ArgumentOutOfRangeException(nameof(request))
        };

        var rawWritten = request.Write?.WrittenColumns ?? (IReadOnlyCollection<string>?)request.Columns;
        var writtenColumns = rawWritten is { Count: > 0 }
            ? rawWritten.ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (writeOp == WriteOperation.Update
            && metadata.PrimaryKeyColumns.Count > 0
            && writtenColumns.Any(wc => metadata.PrimaryKeyColumns.Contains(wc, StringComparer.OrdinalIgnoreCase)))
        {
            return TableAccessDecision.Denied(table, "Primary key column cannot be modified by an UPDATE statement.") with
            {
                Reasons = [new DecisionReason(DecisionStep.ExplicitDeny, "write_protected_pk_column", "Policy", null)],
                EvaluatedByPdp = true
            };
        }

        var roles = new HashSet<string>(subject.Roles, StringComparer.OrdinalIgnoreCase);
        var clientIp = subject.ClientIp ?? _clientIpResolver?.ResolveClientIp() ?? IPAddress.None;
        var principal = subject.Principal ?? BuildWritePrincipal(subject);
        var (writeProtection, protectionUnavailable) = await ResolveWriteProtectionAsync(request, ct).ConfigureAwait(false);
        if (protectionUnavailable)
        {
            return TableAccessDecision.Denied(metadata.Identifier, "Protection classification unavailable (fail-closed).");
        }

        var baseQuery = new TableAccessQuery(
            subject.UserSid,
            subject.GroupSids,
            roles,
            metadata,
            Claims: subject.Claims,
            RequestedColumns: request.Columns,
            ClientIp: clientIp,
            ObjectKind: FilterObjectKinds.Relation,
            AllUserSids: principal.GetAllUserSids(),
            Principal: principal,
            SupplementalConsents: request.SupplementalConsents,
            Protection: writeProtection)
        {
            ColumnRowPrefetch = request.ColumnRowPrefetch,
            ConsentPrefetch = request.ConsentPrefetch,
            AccessPolicyPrefetch = request.AccessPolicyPrefetch,
            ColumnPolicy = request.ColumnPolicy
        };
        var groupsComplete = TableAccessPolicy.AreGroupsComplete(baseQuery, _timeProvider);
        var query = baseQuery with
        {
            Unmask = new Autheris.Application.Policy.Protection.UnmaskCoverageSource(
                c => TableAccessPolicy.ResolveUnmaskCoverageCoreAsync(baseQuery, groupsComplete, _unmaskResolver, c))
        };

        if (TableAccessPolicy.CheckSchemaContract(query, _contractManager) is { } contractDenial)
        {
            return contractDenial with
            {
                Reasons = [new DecisionReason(DecisionStep.Precondition, "CONTRACT_DENY", "SchemaContract", null)],
                EvaluatedByPdp = true
            };
        }

        WriteGrantDecision grantDecision;
        try
        {
            grantDecision = await _writeGrantEvaluator.EvaluateAsync(
                new Autheris.Application.Policy.WriteGrants.WriteGrantQuery(principal, metadata, writeOp, writtenColumns) { ConsentPrefetch = request.ConsentPrefetch },
                ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            grantDecision = WriteGrantDecision.Denied("evaluator_error");
        }

        if (!grantDecision.IsAllowed)
        {
            var denyKind = string.Equals(grantDecision.DenyCode, "no_write_grant", StringComparison.Ordinal)
                ? TableAccessDenialKind.ConsentMissing
                : TableAccessDenialKind.Policy;
            return TableAccessDecision.Denied(table, $"Write access to table '{table.ToQualifiedName()}' is not permitted ({grantDecision.DenyCode ?? "no_write_grant"}).") with
            {
                DenialKind = denyKind,
                Reasons = [new DecisionReason(DecisionStep.DefaultDeny, grantDecision.DenyCode ?? "no_write_grant", "WriteGrant", null)],
                WriteGrant = new TableWriteDecision(
                    grantDecision.RowScope,
                    grantDecision.WritableColumns,
                    grantDecision.MaxRowsPerStatement,
                    grantDecision.GrantIds,
                    grantDecision.DenyCode,
                    grantDecision.Policy),
                EvaluatedByPdp = true
            };
        }

        // The typed row-write transports (GraphQL row mutations and the REST row routes) only write tables with an explicit write policy.
        if (request.Transport is (AccessTransport.GraphQl or AccessTransport.Rest) && grantDecision.Policy is not { AllowsWrites: true })
        {
            return TableAccessDecision.Denied(table, $"Write access to table '{table.ToQualifiedName()}' via {request.Transport} requires an explicit table write policy.") with
            {
                DenialKind = TableAccessDenialKind.Policy,
                Reasons = [new DecisionReason(DecisionStep.DefaultDeny, "target_not_writable", "WritePolicy", null)],
                EvaluatedByPdp = true
            };
        }

        var now = _timeProvider.GetUtcNow();
        var matchingConsents = await LoadMatchingWriteConsentsAsync(principal, subject, table, now, request.SupplementalConsents, request.ConsentPrefetch, ct).ConfigureAwait(false);
        if (matchingConsents.HasUnconditionalDeny)
        {
            return TableAccessDecision.Denied(table, $"Access denied: explicit DENY consent on table '{table.ToQualifiedName()}'.") with
            {
                DenialKind = TableAccessDenialKind.ConsentDeny,
                Reasons = [new DecisionReason(DecisionStep.ExplicitDeny, "CONSENT_DENY", "Consent", null)],
                EvaluatedByPdp = true
            };
        }

        // A column of an explicit DENY is never written, whichever transport runs the statement and whether or not the caller holds a read grant.
        if (ExplicitDenyCollector.DeniesAnyColumn(matchingConsents.AllMatchingDenies, TokenAccessScope.GetScopeSet(subject.Claims), writtenColumns))
        {
            return WrittenColumnDenied(table);
        }

        var grantIdSet = grantDecision.GrantIds.ToHashSet(StringComparer.OrdinalIgnoreCase);

        var (readAccess, readUnconstrained, unreleased) = ResolveReadColumnAccessForWrite(principal, subject, metadata, roles, matchingConsents);
        var hasReadSide = HasReadSideConsents(matchingConsents);
        var columnAccess = AddFilterableColumnsForWriteOnlyCaller(readAccess, metadata, hasReadSide, ClassifiedColumnsAreResolved ? request.ColumnPolicy : null);
        var decision = TableAccessDecision.Allowed(
            table,
            columnAccess,
            rowFilterSql: null,
            hasUnconstrainedColumnAllow: readUnconstrained) with { UnreleasedClearColumns = unreleased };

        decision = _policy is not null
            ? await _policy.ApplyWriteClassificationAsync(decision, query, hasReadSide, ct).ConfigureAwait(false)
            : await TableAccessPolicy.ApplyWriteClassificationCoreAsync(
                decision,
                query,
                matchingConsents.MatchingAllows.Concat(matchingConsents.AllMatchingDenies).ToList(),
                hasReadSide,
                _typedPolicies?.ClassificationResolver,
                ct).ConfigureAwait(false);

        decision = await TableAccessPolicy.ApplyProtectionMasksCoreAsync(
            decision,
            query,
            writeProtection ?? TableAccessPolicy.DefaultConfidentialProtectionInternal(metadata),
            groupsComplete,
            _unmaskResolver,
            _typedPolicies?.ClassificationResolver,
            authorizationHooksActive: false,
            ct).ConfigureAwait(false);

        (decision, var profiles) = await ApplyProfileReleaseAsync(decision, query, profilesRequired: grantDecision.RowScope == WriteRowScope.OwnRows, ct).ConfigureAwait(false);
        if (!decision.IsAllowed)
        {
            return decision with { EvaluatedByPdp = true };
        }

        if (grantDecision.RowScope == WriteRowScope.OwnRows)
        {
            decision = await ApplyOwnRowsScopeAsync(decision, query, metadata, matchingConsents, profiles, ct).ConfigureAwait(false);
        }
        else if (matchingConsents.DenyRowFilters.Count > 0)
        {
            decision = await ApplyRowFilterRecipeAsync(decision, query, metadata, [], matchingConsents.DenyRowFilters, ct).ConfigureAwait(false);
        }

        decision = decision.IsAllowed
            ? await WriteRuleRowFilters.ApplyAsync(decision, query, metadata, writeOp, writtenColumns, grantIdSet, matchingConsents.MatchingAllows, _rowScopeCompiler, _typedPolicies?.CallerAttributes, ct).ConfigureAwait(false)
            : decision;
        if (!decision.IsAllowed)
        {
            return decision with { EvaluatedByPdp = true };
        }

        if (_rowScopeCompiler is { CanResolveHardPolicies: true } &&
            _mandatoryFilters is NullMandatoryRowFilterResolver or MandatoryRowFilterResolver)
        {
            decision = await TableAccessPolicy.ApplyCompiledHardRowPoliciesAsync(
                decision,
                query,
                _rowScopeCompiler,
                _typedPolicies?.CallerAttributes,
                ct).ConfigureAwait(false);
        }
        else
        {
            decision = await TableAccessPolicy.ApplyMandatoryVirtualFiltersAsync(
                decision,
                query,
                _mandatoryFilters,
                _typedPolicies?.RowPolicies,
                _typedPolicies?.CallerAttributes,
                ct).ConfigureAwait(false);
        }

        if (!decision.IsAllowed)
        {
            return decision with { EvaluatedByPdp = true };
        }

        if (grantDecision.Policy is { RequireRowFilter: true } && (!decision.HasRowFilter || !groupsComplete))
        {
            return TableAccessDecision.Denied(table, $"Write access to table '{table.ToQualifiedName()}' requires an active row-level filter and complete identity group resolution.") with
            {
                DenialKind = TableAccessDenialKind.Policy,
                Reasons = [new DecisionReason(DecisionStep.DefaultDeny, "REQUIRED_ROW_FILTER_MISSING", "WritePolicy", null)],
                EvaluatedByPdp = true
            };
        }

        var authOpt = _options.Value.Plugins?.Auth;
        if (authOpt?.Enabled == true
            && authOpt.AllowAuthorizationHooks
            && _authPluginHost != null
            && _authPluginHost.HasAuthorizationHooks)
        {
            decision = await TableAccessPolicy.ApplyAuthorizationHooksAsync(decision, query, _authPluginHost, ct, _typedPolicies?.RowPolicies).ConfigureAwait(false);
            if (!decision.IsAllowed)
            {
                return decision with { EvaluatedByPdp = true };
            }
        }

        var grantRefs = BuildWriteGrantRefs(grantDecision.GrantIds, matchingConsents.MatchingAllows);
        var grantReasons = grantDecision.GrantIds
            .Select(id => new DecisionReason(DecisionStep.Grant, "WRITE_GRANT_ALLOW", "WriteGrant", id))
            .ToList();

        var writableColumns = FilterWritableColumns(grantDecision.WritableColumns, metadata, writeOp);
        if (decision.ColumnAccess.Count > 0)
        {
            writableColumns = writableColumns
                .Where(c => !decision.ColumnAccess.TryGetValue(c, out var lvl) || lvl != ColumnAccessLevel.Deny)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        if (_typedPolicies?.MaskPolicies != null && !metadata.IsDelegatedSource)
        {
            try
            {
                var typedMasks = _typedPolicies.MaskPolicies.ForDecision(decision, metadata, decision.ColumnMasks);
                if (typedMasks != null)
                {
                    decision = decision with { ColumnMasks = typedMasks };
                }
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or ArgumentException)
            {
                return TableAccessDecision.Denied(table, "Column masking policy invalid for write target.") with
                {
                    EvaluatedByPdp = true
                };
            }
        }

        return decision with
        {
            WriteGrant = new TableWriteDecision(
                grantDecision.RowScope,
                writableColumns,
                grantDecision.MaxRowsPerStatement,
                grantDecision.GrantIds,
                Policy: grantDecision.Policy),
            Grants = grantRefs,
            Reasons = grantReasons,
            EvaluatedByPdp = true
        };
    }

    private static TableAccessDecision WrittenColumnDenied(TableIdentifier table) =>
        TableAccessDecision.Denied(table, $"Access denied: a written column of table '{table.ToQualifiedName()}' is denied by an explicit DENY consent.") with
        {
            DenialKind = TableAccessDenialKind.ConsentDeny,
            Reasons = [new DecisionReason(DecisionStep.ExplicitDeny, "COLUMN_DENIED", "Consent", null)],
            EvaluatedByPdp = true
        };

    private async ValueTask<(EffectiveProtection? Protection, bool Unavailable)> ResolveWriteProtectionAsync(AccessRequest request, CancellationToken ct)
    {
        var table = request.Object.Identifier;
        if (_protectionProvider is null)
        {
            return (null, false);
        }

        if (request.ProtectionPrefetch is { } prefetch && prefetch.TryGet(table, _timeProvider.GetUtcNow(), out var prefetched))
        {
            return (prefetched, false);
        }

        try
        {
            return (await _protectionProvider.GetAsync(table, ct).ConfigureAwait(false), false);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return (null, true);
        }
    }

    private static bool HasReadSideConsents(LoadedWriteConsents consents) =>
        consents.AllMatchingDenies.Count > 0
        || consents.MatchingAllows.Any(c => c.WriteRules.Count == 0 || c.ColumnRules.Count > 0);

    /// <summary>The classification stage runs for a write decision only with a classification resolver; without one a classified column cannot be decided.</summary>
    private bool ClassifiedColumnsAreResolved => _typedPolicies?.ClassificationResolver is not null;

    // A caller whose only grants on the table are write grants holds no read-side column rules. Its statements may still address
    // the non-sensitive columns in WHERE. A classified column starts at Clear so that the classification stage decides it: Mask, Clear
    // under an unmask grant, and Deny for an unknown or inactive classification code. Without that stage (no resolver) and for any other
    // catalog-sensitive column (a masking rule without a classification) the column stays Deny, so RejectMaskedReads keeps refusing it.
    private static IReadOnlyDictionary<string, ColumnAccessLevel> AddFilterableColumnsForWriteOnlyCaller(
        IReadOnlyDictionary<string, ColumnAccessLevel> columnAccess,
        TableMetadata metadata,
        bool hasReadSide,
        EffectiveColumnPolicy? classifiedColumns)
    {
        if (hasReadSide)
        {
            return columnAccess;
        }

        var result = new Dictionary<string, ColumnAccessLevel>(columnAccess, StringComparer.OrdinalIgnoreCase);
        foreach (var column in metadata.Columns)
        {
            var classified = classifiedColumns is not null
                && classifiedColumns.Classifications.TryGetValue(column.ColumnName, out var rows) && rows.Count > 0;
            if (classified || !TableAccessDecision.IsCatalogSensitive(column.ColumnName, metadata))
            {
                result[column.ColumnName] = ColumnAccessLevel.Clear;
            }
        }

        return result;
    }

    private (IReadOnlyDictionary<string, ColumnAccessLevel> Access, bool Unconstrained, IReadOnlySet<string>? Unreleased) ResolveReadColumnAccessForWrite(
        ClaimsPrincipal principal,
        SecurityPrincipalContext subject,
        TableMetadata metadata,
        HashSet<string> roles,
        LoadedWriteConsents matchingConsents)
    {
        var none = (Access: (IReadOnlyDictionary<string, ColumnAccessLevel>)new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase), Unconstrained: false, Unreleased: (IReadOnlySet<string>?)null);
        if (_resolutionService == null || (matchingConsents.MatchingAllows.Count == 0 && matchingConsents.AllMatchingDenies.Count == 0))
        {
            return none;
        }

        var readRelevant = matchingConsents.MatchingAllows
            .Where(c => c.WriteRules.Count == 0 || c.ColumnRules.Count > 0)
            .Concat(matchingConsents.AllMatchingDenies)
            .ToList();
        if (readRelevant.Count == 0)
        {
            return none;
        }

        var allUserSids = principal.GetAllUserSids();
        var scopes = TokenAccessScope.GetScopeSet(subject.Claims);
        var callerScopes = scopes is { Count: > 0 } ? scopes : null;
        var filteredUserSids = allUserSids.Any(s => s != subject.UserSid) ? allUserSids : null;
        var readDecision = _resolutionService is ConsentResolutionService concreteResolver
            ? concreteResolver.ResolveAccess(
                subject.UserSid,
                subject.GroupSids,
                roles,
                metadata.Identifier,
                readRelevant,
                metadata.Dialect,
                filteredUserSids,
                callerScopes,
                tableMetadata: null,
                nowUtc: _timeProvider.GetUtcNow())
            : _resolutionService.ResolveAccess(
                subject.UserSid,
                subject.GroupSids,
                roles,
                metadata.Identifier,
                readRelevant,
                metadata.Dialect,
                filteredUserSids,
                callerScopes);

        return readDecision is { IsAllowed: true }
            ? (readDecision.ColumnAccess, readDecision.HasUnconstrainedColumnAllow, readDecision.UnreleasedClearColumns)
            : none;
    }

    /// <summary>
    /// The active access profiles of the caller for the table, and the decision with the recorded columns an unmasked profile releases, as it does
    /// for a read; the column levels stay those of the write decision. Without <paramref name="profilesRequired"/> the profiles are read only
    /// when such a column is masked.
    /// </summary>
    private async Task<(TableAccessDecision Decision, IReadOnlyList<AccessProfile> Profiles)> ApplyProfileReleaseAsync(
        TableAccessDecision decision, TableAccessQuery query, bool profilesRequired, CancellationToken ct)
    {
        var metadata = query.Metadata;
        if (!profilesRequired && decision.UnreleasedClearColumns?.Any(c => decision.GetEffectiveColumnAccess(c, metadata) == ColumnAccessLevel.Mask) != true)
        {
            return (decision, []);
        }

        IReadOnlyList<AccessProfile> profiles;
        try
        {
            profiles = await TableAccessPolicy.ResolveActiveAccessProfilesCoreAsync(
                query, _accessProfileCache, _accessProfileRepository, _memoryCache, _options.Value, _grantLimits, ct, _timeProvider).ConfigureAwait(false);
        }
        catch (AccessProfileSourceUnavailableException ex)
        {
            return (TableAccessDecision.Denied(metadata.Identifier, $"Access profile source unavailable (fail-closed): {ex.Message}"), []);
        }

        if (profiles.Count == 0 || metadata.IsDelegatedSource)
        {
            return (decision, profiles);
        }

        var profiled = TableAccessPolicy.ApplyAccessProfilesCore(decision, profiles, metadata, _typedPolicies?.RowPolicies, query.Protection);
        return (profiled.IsAllowed ? decision with { UnreleasedClearColumns = profiled.UnreleasedClearColumns } : profiled, profiles);
    }

    private async Task<TableAccessDecision> ApplyOwnRowsScopeAsync(
        TableAccessDecision decision,
        TableAccessQuery query,
        TableMetadata metadata,
        LoadedWriteConsents matchingConsents,
        IReadOnlyList<AccessProfile> profiles,
        CancellationToken ct)
    {
        // Only active Allow grants that carry row scopes/filters OR are read grants contribute to the union RLS scope (ADR-020);
        // unfiltered write-only grants do not widen a constrained read grant when OwnRows applies. The write rules' own row filters
        // are applied separately (WriteRuleRowFilters) and never widen this union.
        var rlsAllows = matchingConsents.MatchingAllows
            .Where(c => c.RowFilters.Count > 0 ||
                        c.RowScope.Count > 0 ||
                        c.WriteRules.Count == 0 ||
                        c.ColumnRules.Count > 0)
            .ToList();

        bool hasStructuredRowScopes = rlsAllows.Any(c => c.RowScope.Count > 0);
        if (hasStructuredRowScopes)
        {
            if (_rowScopeCompiler == null)
            {
                return TableAccessDecision.Denied(metadata.Identifier, "Write grant row-scope filters require RowScopeCompiler.") with
                {
                    Reasons = [new DecisionReason(DecisionStep.DefaultDeny, "write_grant_row_scope_unsupported", "WriteGrant", null)]
                };
            }

            if (!metadata.IsDelegatedSource)
            {
                var grantInputs = rlsAllows
                    .Select(static c => new Autheris.Application.Policy.RowScopes.RowScopeGrant(
                        c.Id.ToString("D"),
                        c.GrantSource,
                        c.RowScope,
                        c.RowFilters.Count > 0 ? c.RowFilters : null))
                    .ToList();
                var denyRowFilters = matchingConsents.DenyRowFilters
                    .Select(static c => c.RowFilters)
                    .Where(static f => f.Count > 0)
                    .ToList();

                var compileRequest = new Autheris.Application.Policy.RowScopes.RowScopeCompileRequest(
                    query.UserSid,
                    query.GroupSids,
                    metadata,
                    grantInputs,
                    DenyRowFilters: denyRowFilters,
                    ObjectKind: query.ObjectKind,
                    AllUserSids: query.AllUserSids,
                    IncludeHardPolicies: false);

                var outcome = await _rowScopeCompiler.CompileGrantsOnlyAsync(compileRequest, ct).ConfigureAwait(false);
                if (outcome.IsDenied)
                {
                    return TableAccessDecision.Denied(metadata.Identifier, outcome.DenyReason ?? "Denied by write grant row scope.") with
                    {
                        DenialKind = TableAccessDenialKind.Policy,
                        Reasons = [new DecisionReason(outcome.DenyStep ?? DecisionStep.DefaultDeny, outcome.DenyCode ?? "ROW_SCOPE_DENIED", "WriteGrant", null)]
                    };
                }

                if (outcome.Predicate != null)
                {
                    var predicate = await WriteRuleRowFilters.BindCallerAttributesAsync(outcome, query, _typedPolicies?.CallerAttributes, ct).ConfigureAwait(false);
                    decision = decision.WithAdditionalRowPolicy(_rowScopeCompiler.BuildRowPolicy(predicate, metadata.Dialect));
                }
            }
        }
        else if (rlsAllows.Count > 0 || matchingConsents.DenyRowFilters.Count > 0)
        {
            decision = await ApplyRowFilterRecipeAsync(decision, query, metadata, rlsAllows, matchingConsents.DenyRowFilters, ct).ConfigureAwait(false);
            if (!decision.IsAllowed)
            {
                return decision;
            }
        }

        if (profiles.Count > 0 && !metadata.IsDelegatedSource)
        {
            if (profiles.Any(p => p.RowScope.Count > 0))
            {
                decision = await TableAccessPolicy.ApplyAccessProfileRowScopesAsync(
                    decision,
                    query,
                    profiles,
                    _rowScopeCompiler,
                    _typedPolicies?.CallerAttributes,
                    ct).ConfigureAwait(false);
                if (!decision.IsAllowed)
                {
                    return decision;
                }
            }
        }

        return decision;
    }

    private async Task<TableAccessDecision> ApplyRowFilterRecipeAsync(
        TableAccessDecision decision,
        TableAccessQuery query,
        TableMetadata metadata,
        IReadOnlyList<Consent> allowConsents,
        IReadOnlyList<Consent> denyRowFilterConsents,
        CancellationToken ct)
    {
        if (metadata.IsDelegatedSource)
        {
            return decision;
        }

        var sqlBuilder = new RowFilterSqlBuilder(options: _options);
        var rowFilterSql = sqlBuilder.BuildCombinedRowFilter(allowConsents, denyRowFilterConsents, metadata.Dialect);
        if (rowFilterSql is null)
        {
            return decision;
        }

        var recipe = new ConsentRowFilterRecipe(
            allowConsents.Select(static c => c.RowFilters).ToList(),
            denyRowFilterConsents.Select(static c => c.RowFilters).ToList());

        var withRecipe = decision with
        {
            CombinedRowFilterSql = rowFilterSql,
            ConsentFilterRecipe = recipe
        };

        return await TableAccessPolicy.BuildTypedConsentPolicyAsync(
            withRecipe,
            query,
            _typedPolicies?.RowPolicies,
            _typedPolicies?.CallerAttributes,
            ct).ConfigureAwait(false);
    }

    private async Task<LoadedWriteConsents> LoadMatchingWriteConsentsAsync(
        ClaimsPrincipal principal,
        SecurityPrincipalContext subject,
        TableIdentifier table,
        DateTimeOffset now,
        IReadOnlyList<Consent>? supplementalConsents,
        Autheris.Application.Policy.ConsentBatchPrefetch? prefetch,
        CancellationToken ct)
    {
        if (_consentRepository == null)
        {
            return new LoadedWriteConsents(false, [], [], []);
        }

        var allUserSids = principal.GetAllUserSids();
        var groupSids = subject.GroupSids;
        var subjects = subject.GetEffectiveSubjectSids();
        IReadOnlyList<Consent> read = prefetch is not null && prefetch.TryGetActiveConsents(subjects, table, now, out var prefetched)
            ? prefetched
            : await _consentRepository.GetActiveConsentsForSubjectsAsync(subjects, table, now, ct).ConfigureAwait(false);
        // Allow grants of a table are matched by table; DENY consents use the same target match as reads (pattern consents included).
        var loaded = read
            .Where(c => c.GrantKind == PermissionGrantKind.Data
                && c.IsActive(now, _grantLimits)
                && (c.Effect == ConsentEffect.Deny ? ConsentResolutionService.IsTableTargetMatch(c, table) : c.TableIdentifier == table))
            .ToList();

        if (supplementalConsents is { Count: > 0 })
        {
            foreach (var extra in supplementalConsents)
            {
                if (extra.GrantKind == PermissionGrantKind.Data
                    && extra.IsActive(now, _grantLimits)
                    && (extra.Effect == ConsentEffect.Deny ? ConsentResolutionService.IsTableTargetMatch(extra, table) : extra.TableIdentifier == table)
                    && loaded.All(e => e.Id != extra.Id))
                {
                    loaded.Add(extra);
                }
            }
        }

        var matchingAllows = new List<Consent>();
        var allMatchingDenies = new List<Consent>();
        var hasUnconditionalDeny = false;

        foreach (var consent in loaded)
        {
            if (consent.Effect == ConsentEffect.Allow)
            {
                if (GranteeMatcher.MatchesGrant(consent.GranteeType, consent.GranteeSid, subject.UserSid, groupSids, allUserSids))
                {
                    matchingAllows.Add(consent);
                }
            }
            else if (consent.Effect == ConsentEffect.Deny
                && GranteeMatcher.MatchesRestriction(consent.GranteeType, consent.GranteeSid, subject.UserSid, groupSids, allUserSids))
            {
                allMatchingDenies.Add(consent);
                if (consent.ColumnRules.Count == 0 && consent.RowFilters.Count == 0 && consent.WriteRules.Count == 0)
                {
                    hasUnconditionalDeny = true;
                }
            }
        }

        // The row filters of every DENY apply to writes, also when that DENY has column rules.
        return new LoadedWriteConsents(hasUnconditionalDeny, matchingAllows, ExplicitDenyCollector.WithRowFilters(allMatchingDenies), allMatchingDenies);
    }

    private IReadOnlyList<DecisionGrantRef> BuildWriteGrantRefs(IReadOnlyList<string> grantIds, IReadOnlyList<Consent> matchingAllows)
    {
        if (grantIds.Count == 0)
        {
            return Array.Empty<DecisionGrantRef>();
        }

        var byId = matchingAllows.ToDictionary(c => c.Id.ToString("D"), StringComparer.OrdinalIgnoreCase);
        var refs = new List<DecisionGrantRef>(grantIds.Count);
        foreach (var id in grantIds)
        {
            if (byId.TryGetValue(id, out var consent))
            {
                refs.Add(new DecisionGrantRef(id, GrantSourceKind.ConsentRequest, consent.ValidFrom, consent.EffectiveValidTo(_grantLimits)));
            }
            else
            {
                refs.Add(new DecisionGrantRef(id, GrantSourceKind.ConsentRequest, DateTimeOffset.MinValue, DateTimeOffset.MaxValue));
            }
        }

        return refs;
    }

    private static ClaimsPrincipal BuildWritePrincipal(SecurityPrincipalContext subject)
    {
        var claims = new List<Claim>(subject.GroupSids.Count + 4)
        {
            new(ClaimTypes.PrimarySid, subject.UserSid.Value),
            new(GroupResolutionClaims.StatusClaimType, subject.GroupResolutionStatus == GroupResolutionStatus.Complete
                ? GroupResolutionClaims.CompleteValue
                : GroupResolutionClaims.DegradedValue)
        };

        foreach (var groupSid in subject.GroupSids)
        {
            claims.Add(Autheris.Domain.Common.IdentityClaimIssuers.CreateGroupSidClaim(groupSid.Value));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "AccessDecisionPoint"));
    }

    private static IReadOnlySet<string> FilterWritableColumns(
        IReadOnlySet<string> grantedColumns,
        TableMetadata metadata,
        WriteOperation writeOp)
    {
        if (grantedColumns.Count == 0)
        {
            return grantedColumns;
        }

        var protectedCols = metadata.Columns
            .Where(static c => c.WriteProtected)
            .Select(static c => c.ColumnName)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (writeOp == WriteOperation.Update && metadata.PrimaryKeyColumns.Count > 0)
        {
            foreach (var pk in metadata.PrimaryKeyColumns)
            {
                protectedCols.Add(pk);
            }
        }

        if (protectedCols.Count == 0)
        {
            return grantedColumns;
        }

        return grantedColumns
            .Where(c => !protectedCols.Contains(c))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private sealed record LoadedWriteConsents(
        bool HasUnconditionalDeny,
        IReadOnlyList<Consent> MatchingAllows,
        IReadOnlyList<Consent> DenyRowFilters,
        IReadOnlyList<Consent> AllMatchingDenies);
}
