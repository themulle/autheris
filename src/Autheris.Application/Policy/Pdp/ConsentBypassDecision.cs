namespace Autheris.Application.Policy.Pdp;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>The decision of a deployment that bypasses consents (development).</summary>
internal static class ConsentBypassDecision
{
    /// <summary>The decision of a deployment that bypasses consents (development): only hard row policies, virtual filters and the product and metric-view rules apply.</summary>
    internal static async ValueTask<TableAccessDecision> DecideAsync(
        AccessRequest request,
        bool isProduct,
        EffectiveColumnPolicy? columnPolicy,
        Autheris.Application.Policy.RowScopes.RowScopeCompiler? rowScopeCompiler,
        IMandatoryRowFilterResolver mandatoryFilters,
        TypedPolicySources? typedPolicies,
        bool maskingDisabled,
        Func<TableAccessDecision, CancellationToken, ValueTask<TableAccessDecision>> applyProductColumnClasses,
        CancellationToken ct)
    {
        var subject = request.Subject;
        var metadata = request.Object;
        var table = metadata.Identifier;
        var roles = subject.Roles;
        var allowed = TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), rowFilterSql: null, hasUnconstrainedColumnAllow: true);
        if (rowScopeCompiler is { CanResolveHardPolicies: true } &&
            mandatoryFilters is NullMandatoryRowFilterResolver or MandatoryRowFilterResolver)
        {
            var hardQuery = new TableAccessQuery(
                subject.UserSid,
                subject.GroupSids,
                roles,
                metadata,
                Claims: subject.Claims,
                RequestedColumns: request.Columns,
                ObjectKind: request.Transport == AccessTransport.Procedure ? FilterObjectKinds.ProcedureResult : FilterObjectKinds.Relation,
                AllUserSids: subject.Principal?.GetAllUserSids() ?? [subject.UserSid],
                Principal: subject.Principal);
            allowed = await TableAccessPolicy.ApplyCompiledHardRowPoliciesAsync(
                allowed,
                hardQuery,
                rowScopeCompiler,
                typedPolicies?.CallerAttributes,
                ct).ConfigureAwait(false);
            if (!allowed.IsAllowed)
            {
                return allowed with { EvaluatedByPdp = true, MaskingDisabled = allowed.IsAllowed && maskingDisabled, ColumnPolicy = columnPolicy, ColumnStatesUnavailable = request.AllowOnly };
            }
        }
        else
        {
            var mandatory = await mandatoryFilters.ResolveAsync(
                new MandatoryFilterQuery(subject.UserSid, subject.GroupSids, roles, metadata),
                ct).ConfigureAwait(false);
            if (mandatory.IsDenied)
            {
                return TableAccessDecision.Denied(table, mandatory.DenyReason ?? "Denied by virtual filters.") with { EvaluatedByPdp = true };
            }
            if (mandatory.PredicateSql != null)
            {
                allowed = allowed.WithMandatoryPredicate(mandatory.PredicateSql, mandatory.AppliedFilters, mandatory.AppliedBindings);
            }
        }
        allowed = ColumnTypedRowPolicies.Apply(allowed, metadata);
        if (isProduct)
        {
            allowed = await applyProductColumnClasses(allowed, ct).ConfigureAwait(false);
        }
        if (metadata.Table.ObjectKind == DiscoveryObjectKind.MetricView)
        {
            allowed = AccessDecisionPoint.ApplyMetricViewMeasureDefaults(allowed, metadata);
        }
        if (typedPolicies?.MaskPolicies != null && allowed.IsAllowed)
        {
            allowed = allowed with { ColumnMasks = typedPolicies.MaskPolicies.ForDecision(allowed, metadata) };
        }

        return allowed with { EvaluatedByPdp = true, MaskingDisabled = allowed.IsAllowed && maskingDisabled, ColumnPolicy = columnPolicy, ColumnStatesUnavailable = request.AllowOnly };
    }
}
