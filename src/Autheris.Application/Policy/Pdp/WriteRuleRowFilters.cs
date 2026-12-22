using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Identity.Attributes;
using Autheris.Application.Policy.RowScopes;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using TrinoSqlEngine.Governance;

namespace Autheris.Application.Policy.Pdp;

/// <summary>
/// The row filters of the write rules that authorize a statement. Every written column is authorized by the OR over the write rules
/// covering it (a covering rule without a filter allows all rows for that column); the statement must satisfy the OR of every column, so
/// the rows one rule allows never widen the columns of another. Without written columns the OR spans all rules of the operation.
/// The result is ANDed onto the decision, on top of the read scope, for every write row scope.
/// </summary>
internal static class WriteRuleRowFilters
{
    private const string UnsupportedCode = "write_grant_row_scope_unsupported";

    public static async Task<TableAccessDecision> ApplyAsync(
        TableAccessDecision decision,
        TableAccessQuery query,
        TableMetadata metadata,
        WriteOperation writeOp,
        IReadOnlySet<string> writtenColumns,
        IReadOnlySet<string> grantIds,
        IReadOnlyList<Consent> matchingAllows,
        RowScopeCompiler? compiler,
        ICallerAttributeResolver? callerAttributes,
        CancellationToken ct)
    {
        var rules = matchingAllows
            .Where(c => grantIds.Contains(c.Id.ToString("D")))
            .SelectMany(c => c.WriteRules.Where(w => w.Operation == writeOp).Select(w => (Consent: c, Rule: w)))
            .ToList();

        var groups = writeOp == WriteOperation.Delete || writtenColumns.Count == 0
            ? [rules]
            : writtenColumns.Select(column => rules.Where(r => r.Rule.Columns.Contains(column, StringComparer.OrdinalIgnoreCase)).ToList()).ToList();

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var sequenceStart = 1000;
        foreach (var group in groups)
        {
            // A group without rules or with an unfiltered rule is unrestricted by write filters.
            if (group.Count == 0 || group.Any(static r => r.Rule.RowFilter is not { Count: > 0 }))
            {
                continue;
            }

            var key = string.Join('|', group.Select(static r => r.Rule.Id.ToString("D")).Order(StringComparer.Ordinal));
            if (!seen.Add(key))
            {
                continue;
            }

            if (compiler == null || metadata.IsDelegatedSource)
            {
                var reason = compiler == null
                    ? "Write grant row-scope filters require RowScopeCompiler."
                    : "Write grant row-scope filters cannot be applied to a delegated source.";
                return TableAccessDecision.Denied(metadata.Identifier, reason) with
                {
                    Reasons = [new DecisionReason(DecisionStep.DefaultDeny, UnsupportedCode, "WriteGrant", null)]
                };
            }

            var grants = group
                .Select(static r => new RowScopeGrant(r.Rule.Id.ToString("D"), r.Consent.GrantSource, r.Rule.RowFilter!))
                .ToList();
            var outcome = await compiler.CompileGrantsOnlyAsync(
                new RowScopeCompileRequest(
                    query.UserSid,
                    query.GroupSids,
                    metadata,
                    grants,
                    ObjectKind: query.ObjectKind,
                    AllUserSids: query.AllUserSids,
                    IncludeHardPolicies: false,
                    ParameterSequenceStart: sequenceStart),
                ct).ConfigureAwait(false);
            sequenceStart += 1000;
            if (outcome.IsDenied)
            {
                return TableAccessDecision.Denied(metadata.Identifier, outcome.DenyReason ?? "Denied by write rule row filter.") with
                {
                    DenialKind = TableAccessDenialKind.Policy,
                    Reasons = [new DecisionReason(outcome.DenyStep ?? DecisionStep.DefaultDeny, outcome.DenyCode ?? "ROW_SCOPE_DENIED", "WriteGrant", null)]
                };
            }

            if (outcome.Predicate != null)
            {
                var predicate = await BindCallerAttributesAsync(outcome, query, callerAttributes, ct).ConfigureAwait(false);
                decision = decision.WithAdditionalRowPolicy(compiler.BuildRowPolicy(predicate, metadata.Dialect));
            }
        }

        return decision;
    }

    public static async Task<PolicyPredicate> BindCallerAttributesAsync(
        RowScopeCompileOutcome outcome,
        TableAccessQuery query,
        ICallerAttributeResolver? callerAttributes,
        CancellationToken ct)
    {
        var predicate = outcome.Predicate!;
        if (outcome.CallerAttributes.Count > 0)
        {
            (predicate, _) = await TableAccessPolicy.BindVirtualFilterAttributesCoreAsync(
                predicate, outcome.CallerAttributes, query, callerAttributes, ct).ConfigureAwait(false);
        }

        return predicate;
    }
}
