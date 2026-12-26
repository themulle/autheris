namespace Autheris.Application.Policy.WriteGrants;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed class WriteGrantEvaluator : IWriteGrantEvaluator
{
    private readonly IIndividualGrantLimits _grantLimits;

    private readonly IConsentRepository _consentRepository;
    private readonly IRowPolicyDependencyIndex _policyDependencyIndex;
    private readonly TimeProvider _timeProvider;
    private readonly bool _allowDeleteGrants;
    private readonly ITableWritePolicyRepository? _writePolicies;
    private readonly bool _requireTableWritePolicy;

    public WriteGrantEvaluator(
        IConsentRepository consentRepository,
        IRowPolicyDependencyIndex policyDependencyIndex,
        TimeProvider? timeProvider = null,
        bool allowDeleteGrants = false,
        ITableWritePolicyRepository? writePolicies = null,
        bool requireTableWritePolicy = false,
        IIndividualGrantLimits? individualGrantLimits = null)
    {
        _grantLimits = individualGrantLimits ?? IndividualGrantLimits.Unbounded;
        _consentRepository = consentRepository ?? throw new ArgumentNullException(nameof(consentRepository));
        _policyDependencyIndex = policyDependencyIndex ?? throw new ArgumentNullException(nameof(policyDependencyIndex));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _allowDeleteGrants = allowDeleteGrants;
        _writePolicies = writePolicies;
        _requireTableWritePolicy = requireTableWritePolicy;
    }

    public async Task<WriteGrantDecision> EvaluateAsync(WriteGrantQuery query, CancellationToken ct = default)
    {
        try
        {
            return await EvaluateInternalAsync(query, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return WriteGrantDecision.Denied("evaluator_error");
        }
    }

    private async Task<WriteGrantDecision> EvaluateInternalAsync(WriteGrantQuery query, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(query.User);
        ArgumentNullException.ThrowIfNull(query.Table);

        if (IsGroupResolutionDegraded(query.User))
        {
            return WriteGrantDecision.Denied("identity_groups_unresolved");
        }

        if (query.Operation == WriteOperation.Delete && !_allowDeleteGrants)
        {
            return WriteGrantDecision.Denied("delete_grants_disabled");
        }

        if (await _policyDependencyIndex.IsPolicyDependencyAsync(query.Table.Identifier, ct).ConfigureAwait(false))
        {
            return WriteGrantDecision.Denied("write_grant_policy_dependency");
        }

        if (query.WrittenColumns is { Count: > 0 } &&
            query.Table.Columns.Any(c => c.WriteProtected && query.WrittenColumns.Any(wc => string.Equals(wc, c.ColumnName, StringComparison.OrdinalIgnoreCase))))
        {
            return WriteGrantDecision.Denied("write_protected_column");
        }

        var userSid = query.User.GetUserSid();
        if (userSid is null)
        {
            return WriteGrantDecision.Denied("no_write_grant");
        }

        var allUserSids = query.User.GetAllUserSids();
        var groupSids = query.User.GetGroupSids();
        var allSubjects = SecurityPrincipalContext.CombineEffectiveSubjectSids(userSid.Value, allUserSids, groupSids);

        var now = _timeProvider.GetUtcNow();

        IReadOnlyList<Consent> loaded = query.ConsentPrefetch is { } prefetch &&
            prefetch.TryGetActiveConsents(allSubjects, query.Table.Identifier, now, out var prefetched)
                ? prefetched
                : await _consentRepository.GetActiveConsentsForSubjectsAsync(allSubjects, query.Table.Identifier, now, ct).ConfigureAwait(false);

        var matchingConsents = new List<Consent>();
        foreach (var consent in loaded)
        {
            if (consent.TableIdentifier.Equals(query.Table.Identifier) &&
                consent.GrantKind == PermissionGrantKind.Data &&
                !query.UncoveredGrants.Contains(consent.Id) &&
                consent.IsActive(now, _grantLimits) &&
                GranteeMatcher.MatchesGrant(
                    consent.GranteeType,
                    consent.GranteeSid,
                    userSid.Value,
                    groupSids,
                    allUserSids))
            {
                matchingConsents.Add(consent);
            }
        }

        var (opRulesWithGrant, rowRestrictedOnly) = CollectOperationRules(matchingConsents, query.Operation);
        if (opRulesWithGrant.Count == 0)
        {
            return WriteGrantDecision.Denied(rowRestrictedOnly ? RowScopeUnenforceableDenyCode : "no_write_grant");
        }

        TableWritePolicy? tablePolicy = null;
        if (_writePolicies is not null && query.Table.Table.Id != Guid.Empty)
        {
            tablePolicy = await _writePolicies.GetAsync(query.Table.Table.Id, ct).ConfigureAwait(false);
        }

        if (tablePolicy is not null)
        {
            if (!tablePolicy.AllowsOperation(query.Operation))
            {
                return WriteGrantDecision.Denied("target_not_writable");
            }

            if (query.Operation == WriteOperation.Update
                && tablePolicy.ServerStampedColumns is { Count: > 0 }
                && query.WrittenColumns is { Count: > 0 }
                && query.WrittenColumns.Any(wc => tablePolicy.ServerStampedColumns.ContainsKey(wc)))
            {
                return WriteGrantDecision.Denied("write_protected_column");
            }

            if (tablePolicy.WritableColumns is { Count: > 0 }
                && query.WrittenColumns is { Count: > 0 }
                && query.WrittenColumns.Any(wc => !tablePolicy.WritableColumns.Contains(wc, StringComparer.OrdinalIgnoreCase)))
            {
                return WriteGrantDecision.Denied("unauthorized_column");
            }
        }
        else if (_requireTableWritePolicy)
        {
            return WriteGrantDecision.Denied("target_not_writable");
        }

        if (query.Operation == WriteOperation.Delete)
        {
            var deleteScope = CombinedScope(opRulesWithGrant.Select(r => r.Rule));

            var deleteCaps = opRulesWithGrant
                .Where(r => r.Rule.MaxRowsPerStatement.HasValue)
                .Select(r => r.Rule.MaxRowsPerStatement!.Value)
                .ToList();
            if (tablePolicy?.MaxRowsPerStatement is { } policyDeleteCap)
            {
                deleteCaps.Add(policyDeleteCap);
            }

            long? maxRows = deleteCaps.Count > 0 ? deleteCaps.Min() : null;

            var grantIds = opRulesWithGrant.Select(r => r.Grant.Id.ToString()).Distinct().ToList();

            return WriteGrantDecision.Allowed(
                deleteScope,
                ImmutableHashSet<string>.Empty,
                maxRows,
                grantIds,
                tablePolicy);
        }

        var allWritableColumns = opRulesWithGrant
            .SelectMany(r => r.Rule.Columns)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (tablePolicy?.WritableColumns is { Count: > 0 } policyCols)
        {
            var policySet = policyCols.ToHashSet(StringComparer.OrdinalIgnoreCase);
            allWritableColumns.IntersectWith(policySet);
        }

        if (query.Operation == WriteOperation.Update && tablePolicy?.ServerStampedColumns is { Count: > 0 } stamped)
        {
            foreach (var stampedCol in stamped.Keys)
            {
                allWritableColumns.Remove(stampedCol);
            }
        }

        var contributingRulesWithGrant = new List<(Consent Grant, WriteRule Rule)>();
        var columnScopes = new List<WriteRowScope>();

        if (query.WrittenColumns is { Count: > 0 })
        {
            foreach (var col in query.WrittenColumns)
            {
                var covering = opRulesWithGrant
                    .Where(r => r.Rule.Columns.Contains(col, StringComparer.OrdinalIgnoreCase))
                    .ToList();

                if (covering.Count == 0)
                {
                    return WriteGrantDecision.Denied("unauthorized_column");
                }

                var colScope = CombinedScope(covering.Select(r => r.Rule));

                columnScopes.Add(colScope);
                contributingRulesWithGrant.AddRange(covering);
            }
        }
        else
        {
            contributingRulesWithGrant.AddRange(opRulesWithGrant);
            var scope = opRulesWithGrant.All(r => r.Rule.RowScope == WriteRowScope.AllRows)
                ? WriteRowScope.AllRows
                : WriteRowScope.OwnRows;
            columnScopes.Add(scope);
        }

        var statementScope = columnScopes.Contains(WriteRowScope.OwnRows)
            ? WriteRowScope.OwnRows
            : WriteRowScope.AllRows;

        var caps = contributingRulesWithGrant
            .Where(r => r.Rule.MaxRowsPerStatement.HasValue)
            .Select(r => r.Rule.MaxRowsPerStatement!.Value)
            .ToList();
        if (tablePolicy?.MaxRowsPerStatement is { } policyStatementCap)
        {
            caps.Add(policyStatementCap);
        }

        long? statementMaxRows = caps.Count > 0 ? caps.Min() : null;

        var statementGrantIds = contributingRulesWithGrant
            .Select(r => r.Grant.Id.ToString())
            .Distinct()
            .ToList();

        return WriteGrantDecision.Allowed(
            statementScope,
            allWritableColumns,
            statementMaxRows,
            statementGrantIds,
            tablePolicy);
    }

    /// <summary>
    /// The write rules of <paramref name="operation"/> on the matching grants. A write procedure (<see cref="WriteOperation.ExecuteWrite"/>) is
    /// opaque on every dialect: Autheris cannot restrict the rows it touches, so a rule that carries a row restriction never authorizes the
    /// call (fail closed) instead of running unrestricted. <c>RowRestrictedOnly</c> is true when such rules were the only ones.
    /// </summary>
    private static (List<(Consent Grant, WriteRule Rule)> Rules, bool RowRestrictedOnly) CollectOperationRules(
        List<Consent> matchingConsents, WriteOperation operation)
    {
        var rules = new List<(Consent Grant, WriteRule Rule)>();
        var rowRestricted = false;
        foreach (var consent in matchingConsents)
        {
            foreach (var rule in consent.WriteRules ?? [])
            {
                if (rule.Operation != operation)
                {
                    continue;
                }

                if (operation == WriteOperation.ExecuteWrite && IsRowRestricted(consent, rule))
                {
                    rowRestricted = true;
                    continue;
                }

                rules.Add((consent, rule));
            }
        }

        return (rules, rowRestricted && rules.Count == 0);
    }

    /// <summary>Deny code of an execute-write grant whose only matching rules restrict rows, which a procedure call cannot apply.</summary>
    public const string RowScopeUnenforceableDenyCode = "write_grant_row_scope_unenforceable";

    /// <summary>
    /// A rule restricts rows when it carries its own row filter, or when it is scoped to the caller's own rows on a grant with row filters or
    /// row scope entries (the rows an <see cref="WriteRowScope.OwnRows"/> table write would be limited to).
    /// </summary>
    private static bool IsRowRestricted(Consent grant, WriteRule rule) =>
        rule.RowFilter is { Count: > 0 } ||
        (rule.RowScope == WriteRowScope.OwnRows && (grant.RowFilters is { Count: > 0 } || grant.RowScope is { Count: > 0 }));

    private static bool IsGroupResolutionDegraded(ClaimsPrincipal user)
    {
        return GroupResolutionClaims.IsMarkedDegraded(user) ||
               user.HasClaim(c => c.Type == GroupResolutionClaims.StatusClaimType && c.Value == GroupResolutionClaims.DegradedValue);
    }

    /// <summary>
    /// The scope of rules that cover the same target. Rules that differ in scope reach all rows only through an all-rows rule that has
    /// no row filter itself: the row filters of the covering rules are applied together, so a filtered all-rows rule next to an
    /// own-rows rule stays own-rows.
    /// </summary>
    private static WriteRowScope CombinedScope(IEnumerable<WriteRule> rules)
    {
        var list = rules as IReadOnlyCollection<WriteRule> ?? rules.ToList();
        return list.All(static r => r.RowScope == WriteRowScope.AllRows)
            || list.Any(static r => r.RowScope == WriteRowScope.AllRows && r.RowFilter is not { Count: > 0 })
            ? WriteRowScope.AllRows
            : WriteRowScope.OwnRows;
    }
}
