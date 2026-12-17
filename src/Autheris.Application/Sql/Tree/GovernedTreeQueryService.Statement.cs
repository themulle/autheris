namespace Autheris.Application.Sql.Tree;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.Policy;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;

/// <summary>
/// #1859: the execution substrate a tree statement shares with <c>GovernedSqlExecutor</c>: the overall statement deadline of the data
/// source profile and the keyed compiled-statement digest in a fail-closed audit record written before the statement runs.
/// </summary>
public sealed partial class GovernedTreeQueryService
{
    /// <summary>Compiler name in the statement digest and audit record (the AST pipeline records its compiler version instead).</summary>
    internal const string TreeCompilerName = "graphql-tree";

    /// <summary>Test seam: overrides the resolved overall statement deadline.</summary>
    internal TimeSpan? StatementDeadlineOverride { get; init; }

    /// <summary>
    /// The overall deadline of a tree statement on <paramref name="sourceName"/>: <c>QueryTimeoutSeconds</c> of the data source profile (profile,
    /// then <c>Defaults</c>, then 300 s; capped by <c>Ceilings.QueryTimeoutCeilingSeconds</c>), as for every other governed read.
    /// </summary>
    internal TimeSpan ResolveStatementDeadline(string? sourceName) =>
        StatementDeadlineOverride
        ?? _dataSourceProfiles?.Resolve(sourceName).QueryTimeout
        ?? TimeSpan.FromSeconds(HierarchicalDataSourceOptionsResolver.DefaultQueryTimeoutSeconds);

    /// <summary>
    /// Writes the statement audit record (fail closed). The digest is computed first, so a missing audit key stops the statement before it
    /// runs; neither the digest nor the record carries a bound value.
    /// </summary>
    private async Task AuditStatementAsync(
        CompiledTreeQuery compiled,
        DatabaseDialect dialect,
        ResolvedTableAccess rootAccess,
        IReadOnlyCollection<TableIdentifier> tables,
        string kind,
        CancellationToken ct)
    {
        var digest = _auditDigester.ComputeStatement(TreeCompilerName, dialect.ToString(), compiled.Sql, compiled.Parameters.Keys);
        var details = new Dictionary<string, object?>
        {
            ["path"] = kind,
            ["tables"] = tables.Select(static t => t.ToString()).Order(StringComparer.Ordinal).ToArray(),
            ["dataSource"] = rootAccess.Metadata.Table.SourceName,
            ["compiler"] = TreeCompilerName,
            ["dialect"] = dialect.ToString(),
            ["bind_count"] = compiled.Parameters.Count,
            ["sql.compiled_digest"] = digest
        };
        if (_options.Audit.StoreCompiledSql)
        {
            details["compiledSql"] = compiled.Sql;
        }

        var entry = GovernedQueryStages.BuildEntry(
            AuditEventTypes.GraphQlTreeStatement, rootAccess.UserSid, rootAccess.Metadata.Identifier.ToString(), allowed: true, details);
        await GovernedQueryStages.WriteAsync(_auditWriter, entry, AuditTier.Required, ct).ConfigureAwait(false);
    }
}
