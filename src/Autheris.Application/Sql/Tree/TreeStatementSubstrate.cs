namespace Autheris.Application.Sql.Tree;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.Policy;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>What the statement audit record of a tree statement names: the root access, the tables of the statement and the path.</summary>
internal sealed record TreeStatementAudit(ResolvedTableAccess Root, IReadOnlyCollection<TableIdentifier> Tables, string Kind);

/// <summary>
/// #1859: the execution substrate a GraphQL tree statement shares with <c>GovernedSqlExecutor</c>. Before the statement runs, the keyed
/// compiled-statement digest is computed (no audit key: the statement does not run) and written in a fail-closed audit record; the statement
/// then runs under the overall statement deadline of the data source profile, and a deadline hit surfaces as a <see cref="TimeoutException"/>.
/// </summary>
public sealed class TreeStatementSubstrate
{
    /// <summary>Compiler name in the statement digest and audit record (the AST pipeline records its compiler version instead).</summary>
    public const string CompilerName = "graphql-tree";

    private readonly CompiledSqlAuditDigester _digester;
    private readonly IDataSourceOptionsResolver? _profiles;

    public TreeStatementSubstrate(CompiledSqlAuditDigester digester, IDataSourceOptionsResolver profiles)
        : this(digester, profiles ?? throw new ArgumentNullException(nameof(profiles)), 0)
    {
    }

    private TreeStatementSubstrate(CompiledSqlAuditDigester digester, IDataSourceOptionsResolver? profiles, int _)
    {
        _digester = digester ?? throw new ArgumentNullException(nameof(digester));
        _profiles = profiles;
    }

    /// <summary>A substrate without data source profiles: the deadline is the default <c>QueryTimeoutSeconds</c> (hand-built services, tests).</summary>
    internal static TreeStatementSubstrate Create(
        CompiledSqlAuditDigester digester, IDataSourceOptionsResolver? profiles = null, TimeSpan? deadlineOverride = null) =>
        new(digester, profiles, 0) { DeadlineOverride = deadlineOverride };

    internal static TreeStatementSubstrate Create(IOptions<GatewayOptions> options) => new(new CompiledSqlAuditDigester(options), null, 0);

    /// <summary>Test seam: overrides the resolved overall statement deadline.</summary>
    internal TimeSpan? DeadlineOverride { get; init; }

    /// <summary>
    /// The overall deadline of a tree statement on <paramref name="sourceName"/>: <c>QueryTimeoutSeconds</c> of the data source profile (profile,
    /// then <c>Defaults</c>, then 300 s; capped by <c>Ceilings.QueryTimeoutCeilingSeconds</c>), as for every other governed read.
    /// </summary>
    internal TimeSpan ResolveStatementDeadline(string? sourceName) =>
        _profiles?.Resolve(sourceName).QueryTimeout
        ?? TimeSpan.FromSeconds(HierarchicalDataSourceOptionsResolver.DefaultQueryTimeoutSeconds);

    internal async Task<string> RunAsync(
        CompiledTreeQuery compiled,
        DatabaseDialect dialect,
        TreeStatementAudit audit,
        IAuditWriter auditWriter,
        bool storeCompiledSql,
        Func<CancellationToken, Task<string>> run,
        CancellationToken callerCt)
    {
        await WriteAuditAsync(compiled, dialect, audit, auditWriter, storeCompiledSql, callerCt).ConfigureAwait(false);

        // The deadline bounds connect, session setup, execution and the read.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(callerCt);
        deadline.CancelAfter(DeadlineOverride ?? ResolveStatementDeadline(audit.Root.Metadata.Table.SourceName));
        try
        {
            return await run(deadline.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (deadline.IsCancellationRequested && !callerCt.IsCancellationRequested)
        {
            throw new TimeoutException("The statement exceeded its overall time limit.", ex);
        }
    }

    private async Task WriteAuditAsync(
        CompiledTreeQuery compiled, DatabaseDialect dialect, TreeStatementAudit audit, IAuditWriter auditWriter, bool storeCompiledSql, CancellationToken ct)
    {
        // The digest first: a missing audit key stops the statement before it runs. Neither carries a bound value.
        var digest = _digester.ComputeStatement(CompilerName, dialect.ToString(), compiled.Sql, compiled.Parameters.Keys);
        var details = new Dictionary<string, object?>
        {
            ["path"] = audit.Kind,
            ["tables"] = audit.Tables.Select(static t => t.ToString()).Order(StringComparer.Ordinal).ToArray(),
            ["dataSource"] = audit.Root.Metadata.Table.SourceName,
            ["compiler"] = CompilerName,
            ["dialect"] = dialect.ToString(),
            ["bind_count"] = compiled.Parameters.Count,
            ["sql.compiled_digest"] = digest
        };
        if (storeCompiledSql)
        {
            details["compiledSql"] = compiled.Sql;
        }

        var entry = GovernedQueryStages.BuildEntry(
            AuditEventTypes.GraphQlTreeStatement, audit.Root.UserSid, audit.Root.Metadata.Identifier.ToString(), allowed: true, details);
        await GovernedQueryStages.WriteAsync(auditWriter, entry, AuditTier.Required, ct).ConfigureAwait(false);
    }

    /// <summary>O11: reads the JSON text in chunks and stops at the byte limit (UTF-16 estimate, as elsewhere).</summary>
    internal static async Task<string> ReadBoundedTextAsync(DbDataReader reader, long maxBytes, CancellationToken ct)
    {
        using var textReader = reader.GetTextReader(0);
        var builder = new StringBuilder();
        var buffer = new char[8192];
        int read;
        while ((read = await textReader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false)) > 0)
        {
            builder.Append(buffer, 0, read);
            if (builder.Length * 2L > maxBytes)
            {
                throw new GatewaySecurityException($"Response size exceeds the configured limit of {maxBytes} bytes.", "RESPONSE_TOO_LARGE");
            }
        }

        return builder.ToString();
    }
}
