namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Internal;

public sealed partial class GovernedSqlRewriter
{
    private static bool ValidateDmlStatementAndTransport(SqlQueryMetadata metadata, DmlAuditContext? dmlContext, string? transport)
    {
        if (metadata.IsMerge)
        {
            if (dmlContext != null)
            {
                dmlContext.StatementType = SqlStatementType.Update;
                dmlContext.Tables = metadata.ReferencedTables
                    .Select(t => t.FullName)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }

            throw new WebSqlPolicyException(
                "MERGE is not supported for governed writes.",
                GovernedSqlErrorCodes.StatementNotPermitted);
        }

        bool isDml = metadata.StatementType is SqlStatementType.Insert or SqlStatementType.Update or SqlStatementType.Delete;
        if (isDml && dmlContext != null)
        {
            dmlContext.StatementType = metadata.StatementType;
            dmlContext.Tables = metadata.ReferencedTables
                .Select(t => t.FullName)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        if (isDml && !DmlTransports.IsAllowed(transport))
        {
            throw new WebSqlPolicyException(
                "DML statements are not wired for this transport (dml_transport_not_wired).",
                "dml_transport_not_wired");
        }

        return isDml;
    }

    private async Task<(TableAccessDecision Decision, DmlWritePermit Permit, long? MaxRowsCap)> AuthorizeDmlTargetAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        TableMetadata tableMeta,
        TableAccessTarget target,
        SqlQueryMetadata metadata,
        IPAddress clientIp,
        string? transport,
        CancellationToken ct)
    {
        var decision = await DecideWriteTargetAsync(user, tenantId, tableMeta, metadata, clientIp, transport, ct).ConfigureAwait(false);
        if (!decision.IsAllowed || decision.WriteGrant is null)
        {
            _logger?.LogWarning("WebSQL DML write access to table {Table} denied: {Reasons}", target.FullName, string.Join("; ", decision.DeniedReasons));
            throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.WriteDenied, decision.WriteGrant?.DenyCode ?? FirstReasonCode(decision));
        }

        var permit = BuildWritePermit(metadata.StatementType, tableMeta, decision.WriteGrant);
        return (decision, permit, decision.WriteGrant.MaxRowsPerStatement);
    }

    private async Task<TableAccessDecision> DecideWriteTargetAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        TableMetadata tableMeta,
        SqlQueryMetadata metadata,
        IPAddress clientIp,
        string? transport,
        CancellationToken ct)
    {
        var operation = metadata.StatementType switch
        {
            SqlStatementType.Insert => AccessOperation.Insert,
            SqlStatementType.Update => AccessOperation.Update,
            SqlStatementType.Delete => AccessOperation.Delete,
            _ => throw new ArgumentOutOfRangeException(nameof(metadata))
        };

        var accessTransport = MapWriteTransport(transport);
        var writtenCols = operation is AccessOperation.Insert or AccessOperation.Update && metadata.WrittenColumns is { Count: > 0 }
            ? metadata.WrittenColumns.ToArray()
            : null;

        var secContext = SecurityPrincipalContext.FromPrincipal(user, tenantId, clientIp: clientIp);
        var writeRequest = new AccessRequest(
            secContext,
            tableMeta,
            operation,
            accessTransport,
            Columns: writtenCols);

        return await _accessDecisionPoint.DecideAsync(writeRequest, ct).ConfigureAwait(false);
    }

    private static AccessTransport MapWriteTransport(string? transport)
    {
        if (string.Equals(transport, SqlTransports.WebSql, StringComparison.OrdinalIgnoreCase)) return AccessTransport.WebSql;
        if (string.Equals(transport, SqlTransports.Trino, StringComparison.OrdinalIgnoreCase)) return AccessTransport.Trino;
        if (string.Equals(transport, SqlTransports.Rest, StringComparison.OrdinalIgnoreCase)) return AccessTransport.Rest;
        if (string.Equals(transport, SqlTransports.Mcp, StringComparison.OrdinalIgnoreCase)) return AccessTransport.Mcp;
        if (string.Equals(transport, SqlTransports.ArrowExport, StringComparison.OrdinalIgnoreCase)) return AccessTransport.ArrowExport;
        if (string.Equals(transport, SqlTransports.Olap, StringComparison.OrdinalIgnoreCase)) return AccessTransport.Olap;
        return AccessTransport.Internal;
    }

    private static DmlWritePermit BuildWritePermit(
        SqlStatementType statementType,
        TableMetadata tableMeta,
        TableWriteDecision writeGrant)
    {
        var permitOp = statementType switch
        {
            SqlStatementType.Insert => DmlWriteOperation.Insert,
            SqlStatementType.Update => DmlWriteOperation.Update,
            SqlStatementType.Delete => DmlWriteOperation.Delete,
            _ => throw new ArgumentOutOfRangeException(nameof(statementType))
        };

        var protectedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in tableMeta.Columns)
        {
            if (col.WriteProtected)
            {
                protectedCols.Add(col.ColumnName);
            }
        }

        if (statementType == SqlStatementType.Update && tableMeta.PrimaryKeyColumns.Count > 0)
        {
            foreach (var pk in tableMeta.PrimaryKeyColumns)
            {
                protectedCols.Add(pk);
            }
        }

        var policy = writeGrant.Policy;
        if (statementType == SqlStatementType.Update && policy?.ServerStampedColumns is { Count: > 0 } stamped)
        {
            foreach (var colName in stamped.Keys)
            {
                protectedCols.Add(colName);
            }
        }

        bool bounded = policy is { AllowsWrites: true, EffectiveRequirePrimaryKeyPredicate: true };
        IReadOnlyList<string>? pkCols = bounded && tableMeta.PrimaryKeyColumns.Count > 0
            ? tableMeta.PrimaryKeyColumns
            : null;

        return new DmlWritePermit(
            permitOp,
            writeGrant.WritableColumns.ToImmutableHashSet(StringComparer.OrdinalIgnoreCase),
            protectedCols.ToImmutableHashSet(StringComparer.OrdinalIgnoreCase),
            BoundedSingleTable: bounded,
            PrimaryKeyColumns: pkCols,
            BoundedMaxRows: bounded ? writeGrant.MaxRowsPerStatement ?? policy!.MaxRowsPerStatement ?? TableWritePolicy.DefaultBoundedMaxRows : null);
    }

    /// <summary>The first reason code of a denied decision (audit only), or null.</summary>
    private static string? FirstReasonCode(TableAccessDecision decision) =>
        decision.Reasons is { Count: > 0 } reasons ? reasons[0].Code : null;

    // A DML target without a tenant column is exempt only by its exact schema-qualified name (case-insensitive, never by suffix or bare table name).
    private static bool IsDmlTenantExempt(TableIdentifier id, IEnumerable<string>? exemptTables)
    {
        string qualified = id.ToQualifiedName();
        return exemptTables != null && exemptTables.Any(e => string.Equals(e?.Trim(), qualified, StringComparison.OrdinalIgnoreCase));
    }

    private void ValidateRowFilterOrThrowPolicyError(TableAccessDecision decision, string tableName)
    {
        if (string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql))
        {
            return;
        }

        try
        {
            _sqlSecurityValidator.ValidateRowFilter(decision);
        }
        catch (ArgumentException ex)
        {
            _logger?.LogWarning(
                "WebSQL rejected gateway-generated row filter for table {Table} ({FailureType}).",
                tableName,
                ex.GetType().Name);
            throw new WebSqlPolicyException(
                "The row-level security predicate for the requested table could not be validated.",
                GovernedSqlErrorCodes.CompilerInvariant,
                ex);
        }
    }

    private TableAccessDecision MergeDuplicateTableDecision(
        TableAccessDecision existingDecision,
        TableAccessDecision readDecision,
        TableMetadata tableMeta,
        string targetFullName)
    {
        if (!string.IsNullOrWhiteSpace(readDecision.CombinedRowFilterSql))
        {
            ValidateRowFilterOrThrowPolicyError(readDecision, targetFullName);
        }

        var merged = existingDecision;
        if (readDecision.HasRowFilter)
        {
            if (readDecision.RowPolicy is PolicyPredicateRowPolicy readPolicy)
            {
                if (existingDecision.RowPolicy is PolicyPredicateRowPolicy writePolicy &&
                    string.Equals(writePolicy.Fingerprint, readPolicy.Fingerprint, StringComparison.Ordinal) &&
                    PolicyParametersMatch(writePolicy.Predicate.Parameters, readPolicy.Predicate.Parameters))
                {
                    // Identical typed predicate and parameter values: keep existing policy as-is.
                }
                else
                {
                    var disambiguated = DisambiguatePolicyParameters(
                        readPolicy,
                        existingDecision.RowFilterParameters,
                        (existingDecision.RowPolicy as PolicyPredicateRowPolicy)?.Predicate.Parameters);
                    merged = merged.WithAdditionalRowPolicy(disambiguated);
                }
            }
            else if (readDecision.RowPolicy is not null)
            {
                merged = merged.WithAdditionalRowPolicy(readDecision.RowPolicy);
            }
            else if (!string.IsNullOrWhiteSpace(readDecision.CombinedRowFilterSql))
            {
                merged = merged.WithAdditionalRowFilter(readDecision.CombinedRowFilterSql);
            }
        }

        var mergedAccess = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        foreach (var colName in existingDecision.ColumnAccess.Keys.Concat(readDecision.ColumnAccess.Keys))
        {
            if (mergedAccess.ContainsKey(colName))
            {
                continue;
            }

            var left = existingDecision.GetColumnAccess(colName);
            var right = readDecision.GetColumnAccess(colName);
            mergedAccess[colName] = RestrictivenessRank(left) <= RestrictivenessRank(right) ? left : right;
        }

        bool mergedUnconstrained = existingDecision.HasUnconstrainedColumnAllow && readDecision.HasUnconstrainedColumnAllow;
        var mergedMasks = MergeColumnMasks(existingDecision.ColumnMasks, readDecision.ColumnMasks, tableMeta, mergedAccess);
        var mergedPerCell = merged.PerCellColumns;
        var mergedSignatures = merged.ColumnSignatures;
        if (mergedPerCell is null && readDecision.PerCellColumns is not null)
        {
            mergedPerCell = merged.RowPolicy is not null
                ? readDecision.PerCellColumns.WithNarrowing(merged.RowPolicy)
                : readDecision.PerCellColumns;
            mergedSignatures ??= readDecision.ColumnSignatures;
        }

        IReadOnlySet<string>? mergedRowDependent = existingDecision.RowDependentColumns is null && readDecision.RowDependentColumns is null
            ? null
            : new HashSet<string>(
                (existingDecision.RowDependentColumns ?? Enumerable.Empty<string>())
                    .Concat(readDecision.RowDependentColumns ?? Enumerable.Empty<string>()),
                StringComparer.OrdinalIgnoreCase);

        IReadOnlyList<string>? mergedVirtualFilters = MergeDistinctStrings(existingDecision.AppliedVirtualFilters, readDecision.AppliedVirtualFilters);
        IReadOnlyList<CallerAttributeAuditEntry>? mergedCallerAttrs = MergeDistinctBy(
            existingDecision.CallerAttributes,
            readDecision.CallerAttributes,
            static a => (a.Id, a.Outcome, a.Reason));
        var mergedMaskedAudit = MergeDistinctBy(
                existingDecision.MaskedColumnsAudit,
                readDecision.MaskedColumnsAudit,
                static m => m.Column,
                StringComparer.OrdinalIgnoreCase)
            ?? existingDecision.MaskedColumnsAudit;
        var mergedGrants = MergeDistinctBy(
                existingDecision.Grants,
                readDecision.Grants,
                static g => (g.GrantId, g.Source))
            ?? existingDecision.Grants;

        merged = merged with
        {
            ColumnAccess = mergedAccess,
            HasUnconstrainedColumnAllow = mergedUnconstrained,
            ColumnMasks = mergedMasks,
            PerCellColumns = mergedPerCell,
            ColumnSignatures = mergedSignatures,
            RowDependentColumns = mergedRowDependent,
            ScopeClearance = existingDecision.ScopeClearance ?? readDecision.ScopeClearance,
            AppliedVirtualFilters = mergedVirtualFilters,
            CallerAttributes = mergedCallerAttrs,
            MaskedColumnsAudit = mergedMaskedAudit,
            Grants = mergedGrants
        };

        ValidateRowFilterOrThrowPolicyError(merged, targetFullName);
        return merged;
    }

    private static int RestrictivenessRank(ColumnAccessLevel level) => level switch
    {
        ColumnAccessLevel.Deny => 0,
        ColumnAccessLevel.Mask => 1,
        ColumnAccessLevel.RowDependent => 2,
        ColumnAccessLevel.Clear => 3,
        _ => -1
    };

    private static IColumnMaskPolicy? MergeColumnMasks(
        IColumnMaskPolicy? existing,
        IColumnMaskPolicy? read,
        TableMetadata tableMeta,
        IReadOnlyDictionary<string, ColumnAccessLevel> mergedAccess)
    {
        if (existing is null) return read;
        if (read is null) return existing;
        if (existing is not ColumnMaskPolicy existingPolicy || read is not ColumnMaskPolicy readPolicy)
        {
            return existing;
        }

        var specs = new Dictionary<string, MaskSpec>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in tableMeta.Columns)
        {
            if (existingPolicy.TryGetSpec(col.ColumnName, out var eSpec))
            {
                specs[col.ColumnName] = eSpec;
            }
            else if (readPolicy.TryGetSpec(col.ColumnName, out var rSpec))
            {
                specs[col.ColumnName] = rSpec;
            }
        }

        foreach (var colName in mergedAccess.Keys)
        {
            if (specs.ContainsKey(colName)) continue;
            if (existingPolicy.TryGetSpec(colName, out var eSpec))
            {
                specs[colName] = eSpec;
            }
            else if (readPolicy.TryGetSpec(colName, out var rSpec))
            {
                specs[colName] = rSpec;
            }
        }

        return specs.Count == 0 ? existing : new ColumnMaskPolicy(specs);
    }

    private static IReadOnlyList<string>? MergeDistinctStrings(IReadOnlyList<string>? first, IReadOnlyList<string>? second)
    {
        if (first is null or { Count: 0 }) return second;
        if (second is null or { Count: 0 }) return first;
        return first.Concat(second).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static IReadOnlyList<T>? MergeDistinctBy<T, TKey>(
        IReadOnlyList<T>? first,
        IReadOnlyList<T>? second,
        Func<T, TKey> keySelector,
        IEqualityComparer<TKey>? comparer = null)
    {
        if (first is null or { Count: 0 }) return second;
        if (second is null or { Count: 0 }) return first;
        return first.Concat(second).DistinctBy(keySelector, comparer).ToList();
    }

    private static bool PolicyParametersMatch(
        IReadOnlyDictionary<string, PolicyValue> left,
        IReadOnlyDictionary<string, PolicyValue> right)
    {
        if (left.Count != right.Count) return false;
        foreach (var (name, value) in left)
        {
            if (!right.TryGetValue(name, out var other) || other.Type != value.Type || !PolicyValuesEqual(value.Value, other.Value))
            {
                return false;
            }
        }
        return true;
    }

    private static bool PolicyValuesEqual(object? a, object? b) =>
        a is byte[] x && b is byte[] y ? x.AsSpan().SequenceEqual(y) : Equals(a, b);

    private static PolicyPredicateRowPolicy DisambiguatePolicyParameters(
        PolicyPredicateRowPolicy readPolicy,
        IReadOnlyDictionary<string, object?>? existingDecisionParams,
        IReadOnlyDictionary<string, PolicyValue>? existingTypedParams)
    {
        var predicate = readPolicy.Predicate;
        if (predicate.Parameters.Count == 0)
        {
            return readPolicy;
        }

        var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (existingDecisionParams is not null)
        {
            foreach (var key in existingDecisionParams.Keys)
            {
                usedNames.Add(key.TrimStart('@'));
            }
        }
        if (existingTypedParams is not null)
        {
            foreach (var key in existingTypedParams.Keys)
            {
                usedNames.Add(key.TrimStart('@'));
            }
        }

        var renameMap = new Dictionary<string, string>(StringComparer.Ordinal);
        var updatedParams = new Dictionary<string, PolicyValue>(StringComparer.Ordinal);
        int counter = 0;

        foreach (var (name, value) in predicate.Parameters)
        {
            string trimmed = name.TrimStart('@');
            bool sameInTyped = existingTypedParams is not null &&
                existingTypedParams.TryGetValue(name, out var existingVal) &&
                existingVal.Type == value.Type &&
                PolicyValuesEqual(existingVal.Value, value.Value);

            if (!sameInTyped && usedNames.Contains(trimmed))
            {
                string fresh;
                do
                {
                    fresh = $"__gql_rls_m{counter++}";
                }
                while (usedNames.Contains(fresh) || predicate.Parameters.ContainsKey(fresh));

                usedNames.Add(fresh);
                renameMap[name] = fresh;
                updatedParams[fresh] = value;
            }
            else
            {
                usedNames.Add(trimmed);
                updatedParams[name] = value;
            }
        }

        if (renameMap.Count == 0)
        {
            return readPolicy;
        }

        var rewrittenExpr = (Expression)new PolicyParameterRenamer(renameMap).Visit(predicate.Expression);
        return readPolicy.WithPredicate(PolicyPredicate.Create(rewrittenExpr, updatedParams));
    }

    private sealed class PolicyParameterRenamer(IReadOnlyDictionary<string, string> renameMap) : SqlAstRewriter
    {
        public override SqlNode Visit(SqlNode node)
        {
            if (node is PolicyParameterExpression policyParam)
            {
                TickVisit();
                return renameMap.TryGetValue(policyParam.Name, out var nextName)
                    ? policyParam with { Name = nextName }
                    : policyParam;
            }

            return base.Visit(node);
        }
    }

    private static void EnforceTableColumnReferences(
        TableAccessTarget target,
        TableMetadata tableMeta,
        TableAccessDecision decision,
        SqlQueryMetadata metadata)
    {
        foreach (var col in tableMeta.Columns)
        {
            var lvl = decision.GetEffectiveColumnAccess(col.ColumnName, tableMeta);
            // A masked column is joinable only when its typed mask is the keyed HMAC pseudonym (deterministic, so joins stay meaningful).
            bool isEffectiveHmac = lvl == ColumnAccessLevel.Mask &&
                decision.GetColumnAccess(col.ColumnName) != ColumnAccessLevel.RowDependent &&
                decision.ColumnMasks is ColumnMaskPolicy typedMasks &&
                typedMasks.TryGetSpec(col.ColumnName, out var maskSpec) &&
                maskSpec.Kind == MaskKind.Hmac;

            if (lvl != ColumnAccessLevel.Clear && !isEffectiveHmac)
            {
                bool isUsedInJoin = metadata.JoinColumnReferences is { Count: > 0 } joinRefs &&
                    joinRefs.Any(jc => SqlDataSourceResolver.ReferencesColumn(jc.TableOrAlias, jc.ColumnName, col.ColumnName, target));

                if (isUsedInJoin)
                {
                    string ruleDesc = tableMeta.ColumnMaskingRules.TryGetValue(col.ColumnName, out var mRule)
                        ? mRule.RuleType ?? "REDACT"
                        : (lvl == ColumnAccessLevel.Deny ? "DENY" : "ABAC_MASK");

                    var joinMessage = $"Security Policy Violation: Column '{col.ColumnName}' in table '{target.FullName}' is protected by static redaction ('{ruleDesc}') and cannot be used in a relational JOIN predicate. Joining on static constants produces false Cartesian cross-products and enables side-channel join inference attacks. Configure deterministic HMAC pseudonymization (RuleType = 'HMAC') or join on surrogate foreign keys (e.g. ID).";
                    throw lvl == ColumnAccessLevel.Deny
                        ? new WebSqlTableDeniedException(joinMessage)
                        : new WebSqlPolicyException(joinMessage, GovernedSqlErrorCodes.FilterOnMaskedColumn);
                }

                // window PARTITION BY / ORDER BY over a masked column answers with the window code; a denied column stays a filter-style denial.
                bool isUsedInWindow = metadata.WindowColumnReferences is { Count: > 0 } windowRefs &&
                    windowRefs.Any(wc => SqlDataSourceResolver.ReferencesColumn(wc.TableOrAlias, wc.ColumnName, col.ColumnName, target));
                if (isUsedInWindow && lvl == ColumnAccessLevel.Mask)
                {
                    throw new MaskedAggregationException();
                }

                bool isUsedInFilter = metadata.FilterColumnReferences is { Count: > 0 } filterRefs &&
                    filterRefs.Any(fc => SqlDataSourceResolver.ReferencesColumn(fc.TableOrAlias, fc.ColumnName, col.ColumnName, target));

                isUsedInFilter |= isUsedInWindow;
                if (isUsedInFilter)
                {
                    string ruleDesc = tableMeta.ColumnMaskingRules.TryGetValue(col.ColumnName, out var mRule)
                        ? mRule.RuleType ?? "REDACT"
                        : (lvl == ColumnAccessLevel.Deny ? "DENY" : "ABAC_MASK");

                    var filterMessage = $"Security Policy Violation: Column '{col.ColumnName}' in table '{target.FullName}' is protected by static redaction or access policy ('{ruleDesc}') and cannot be used in a filter predicate (WHERE/HAVING/ORDER BY). Filtering or sorting on masked or denied columns would run against the redacted value and is forbidden to prevent oracle inference attacks.";
                    throw lvl == ColumnAccessLevel.Deny
                        ? new WebSqlTableDeniedException(filterMessage)
                        : new WebSqlPolicyException(filterMessage, GovernedSqlErrorCodes.FilterOnMaskedColumn);
                }

                // An explicitly projected or grouped Deny column is refused with 403 SQL_POLICY_DENIED instead of returning 200/NULL.
                if (lvl == ColumnAccessLevel.Deny)
                {
                    bool isExplicitlyProjected = metadata.ProjectionColumnReferences is { Count: > 0 } projRefs &&
                        projRefs.Any(pc => SqlDataSourceResolver.ReferencesColumn(pc.TableOrAlias, pc.ColumnName, col.ColumnName, target));
                    bool isUsedInGroupBy = metadata.GroupByColumnReferences is { Count: > 0 } groupRefs &&
                        groupRefs.Any(gc => SqlDataSourceResolver.ReferencesColumn(gc.TableOrAlias, gc.ColumnName, col.ColumnName, target));
                    if (isExplicitlyProjected || isUsedInGroupBy)
                    {
                        throw new WebSqlTableDeniedException(
                            $"Security Policy Violation: Access to column '{col.ColumnName}' in table '{target.FullName}' is denied by access policy.");
                    }
                }
            }
        }
    }
}
