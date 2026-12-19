namespace Autheris.Application.Policy;

using System;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using Autheris.Application.Sql;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using TrinoSqlEngine.Governance;

internal static class HookRowPolicyHelper
{
    internal static TableAccessDecision ApplyAdditionalRowFilter(
        TableAccessDecision decision,
        string additionalRowFilterSql,
        TableMetadata metadata,
        RowPolicyFactory? rowPolicyFactory)
    {
        try
        {
            SqlSecurityValidator.ValidatePredicateSql(
                additionalRowFilterSql,
                nameof(additionalRowFilterSql),
                allowSubqueries: false);
        }
        catch (Exception)
        {
            return TableAccessDecision.Denied(metadata.Identifier, "AUTH_HOOK_INVALID_FILTER: Additional row filter SQL failed validation.");
        }

        var trimmedHookSql = additionalRowFilterSql.Trim();
        if (rowPolicyFactory is { CanParseAdminPredicates: true } &&
            TryParseHookRowPolicy(rowPolicyFactory, trimmedHookSql, metadata, out var hookPolicy))
        {
            return decision.WithAdditionalRowPolicy(hookPolicy);
        }

        return decision.WithAdditionalRowFilter($"({trimmedHookSql})");
    }

    private static bool TryParseHookRowPolicy(
        RowPolicyFactory rowPolicyFactory,
        string filterSql,
        TableMetadata metadata,
        [NotNullWhen(true)] out IRowPolicy? policy)
    {
        policy = null;
        try
        {
            var identity = new TableIdentity(metadata.Table.SchemaName, metadata.Table.TableName);
            var columns = metadata.Columns.Select(static c => c.ColumnName).ToList();
            var predicate = rowPolicyFactory.ParseAdminPredicate(filterSql, identity, columns, metadata.Dialect);
            policy = rowPolicyFactory.FromPredicate(predicate, metadata.Dialect);
            return true;
        }
        catch (Exception ex) when (ex is PolicyParseException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            return false;
        }
    }
}
