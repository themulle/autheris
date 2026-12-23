namespace Autheris.Application.Policy.RowScopes;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;

public sealed partial class RowScopeCompiler
{
    private async ValueTask<(
        RowScopeCompileOutcome? Denial,
        PolicyPredicate? Predicate,
        IReadOnlyList<string> AppliedNames,
        IReadOnlyList<AppliedVirtualFilterBinding> AppliedBindings)> CompileHardPoliciesInternalAsync(
        RowScopeCompileRequest request,
        VirtualFilterSnapshot snapshot,
        TargetSqlDialect dialect,
        Func<int> nextSeq,
        CancellationToken ct)
    {
        var selection = HardPolicySelector.Select(
            snapshot,
            request.UserSid,
            request.GroupSids,
            request.AllUserSids,
            request.Metadata,
            request.ObjectKind,
            allowCrossSourceKeySet: true);
        if (selection.Denial is { } denial)
        {
            return (
                RowScopeCompileOutcome.Deny(denial.Code, denial.Detail, DecisionStep.ExplicitDeny),
                null,
                Array.Empty<string>(),
                Array.Empty<AppliedVirtualFilterBinding>());
        }

        if (selection.Effective.Count == 0)
        {
            return (null, null, Array.Empty<string>(), Array.Empty<AppliedVirtualFilterBinding>());
        }

        var sorted = selection.Effective
            .OrderBy(a => a.Filter.Name, StringComparer.Ordinal)
            .ThenBy(a => a.Binding.TargetPattern ?? string.Empty, StringComparer.Ordinal)
            .ThenBy(a => NormalizeColumnMapKey(a.Binding.ColumnMap), StringComparer.Ordinal)
            .Select(static a => (a.Filter, a.Binding, a.Profile))
            .ToList();

        var seenBindings = new HashSet<string>(StringComparer.Ordinal);
        var predicates = new List<PolicyPredicate>();
        var appliedBindings = new List<AppliedVirtualFilterBinding>();

        foreach (var (filter, binding, _) in sorted)
        {
            string dedupeKey = $"{filter.Name}\u0001{binding.TargetPattern ?? string.Empty}\u0001{NormalizeColumnMapKey(binding.ColumnMap)}\u0001{binding.TimeColumn ?? string.Empty}";
            if (!seenBindings.Add(dedupeKey))
            {
                continue;
            }

            try
            {
                string prefix = $"__gql_vf_{nextSeq().ToString(CultureInfo.InvariantCulture)}_";
                PolicyPredicate pred = filter.EvaluationMode == RowPolicyEvaluationMode.KeySet
                    ? await CompileKeySetFilterAsync(filter, binding.ColumnMap, request.Metadata, dialect, prefix, ct).ConfigureAwait(false)
                    : BuildLiveTypedPredicate(filter, binding, request.Metadata, prefix, parameterValues: null);
                predicates.Add(pred);
                appliedBindings.Add(new AppliedVirtualFilterBinding(filter, binding, snapshot.Generation));
            }
            catch (VirtualFilterBindingException ex)
            {
                return (
                    RowScopeCompileOutcome.Deny(ex.Code, ex.Message, DecisionStep.ExplicitDeny),
                    null,
                    Array.Empty<string>(),
                    Array.Empty<AppliedVirtualFilterBinding>());
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or NotSupportedException or GatewaySecurityException)
            {
                var code = ex is GatewaySecurityException gse ? gse.ErrorCode : VirtualFilterErrorCodes.BindingMisconfigured;
                return (
                    RowScopeCompileOutcome.Deny(code, ex.Message, DecisionStep.ExplicitDeny),
                    null,
                    Array.Empty<string>(),
                    Array.Empty<AppliedVirtualFilterBinding>());
            }
        }

        var combined = predicates.Count > 0 ? predicates.Aggregate(static (l, r) => l.And(r)) : null;
        var names = appliedBindings.Select(b => b.Filter.Name).Distinct(StringComparer.Ordinal).ToList();
        return (null, combined, names, appliedBindings);
    }
}
