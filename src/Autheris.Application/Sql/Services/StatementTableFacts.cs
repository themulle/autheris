namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using Autheris.Application.Policy;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Usage;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The table-level facts of one SQL read statement. A statement entry names the data source it ran on; these entries name each table
/// it read, so every report that filters by table (owner audit list, GDPR disclosure report, impact analysis) finds the read.
/// </summary>
internal static class StatementTableFacts
{
    /// <summary>The details key of a statement entry that states its tables are attributed (by entries of the executor or of the calling channel).</summary>
    public const string AuditMarker = "tableEntries";

    /// <summary>One <c>TABLE_QUERY</c> entry per table: compact (no statement text), linked to the statement entry by its keyed digest and trace id.</summary>
    public static IReadOnlyList<AuditLogEntry> BuildAuditEntries(
        Sid actor,
        IReadOnlyList<StatementTable> tables,
        string statementEventType,
        string? statementDigest,
        string channel,
        string? traceId)
    {
        var entries = new List<AuditLogEntry>(tables.Count);
        foreach (var table in tables)
        {
            var details = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["statementEvent"] = statementEventType,
                ["originalSqlHash"] = statementDigest,
                ["channel"] = channel,
                ["dataSource"] = table.DataSource
            };
            entries.Add(GovernedQueryStages.BuildEntry(
                AuditEventTypes.TableQuery,
                actor,
                table.Table.ToString(),
                allowed: true,
                GovernedQueryStages.WithGrantsDetails(details, allowed: true, table.Grants),
                traceId));
        }

        return entries;
    }

    /// <summary>
    /// The statement entry followed by one <c>TABLE_QUERY</c> entry per table of a read statement. The executor writes them together through
    /// the same audit contract (the policy table decides between the required and the asynchronous path), so the group commit of a
    /// synchronous audit coalesces them. A channel that records its own table entries sets <see cref="CallerRecordedFacts.Audit"/>.
    /// </summary>
    public static IReadOnlyList<AuditLogEntry> EntriesOf(
        AuditLogEntry statementEntry,
        GovernedSqlQueryRequest request,
        Autheris.Application.Sql.Internal.GovernedRewrite rewrite,
        string dataSource,
        string statementDigest)
    {
        if (request.CallerRecords.HasFlag(CallerRecordedFacts.Audit) || rewrite.AccessedTables.Count == 0)
        {
            return [statementEntry];
        }

        return
        [
            statementEntry,
            .. BuildAuditEntries(
                statementEntry.ActorSid,
                TablesOf(rewrite, dataSource),
                statementEntry.EventType,
                statementDigest,
                IngressChannels.AuditName(request),
                statementEntry.TraceId)
        ];
    }

    /// <summary>The tables of a single-source rewrite, in statement order.</summary>
    public static IReadOnlyList<StatementTable> TablesOf(Autheris.Application.Sql.Internal.GovernedRewrite rewrite, string dataSource)
    {
        var tables = new List<StatementTable>(rewrite.AccessedTables.Count);
        foreach (var table in rewrite.AccessedTables)
        {
            IReadOnlyList<Autheris.Domain.Interfaces.DecisionGrantRef>? grants = null;
            rewrite.AccessedTableGrants?.TryGetValue(GrantKey(table.Schema, table.TableName), out grants);
            tables.Add(new StatementTable(table, dataSource, grants));
        }

        return tables;
    }

    /// <summary>The grants behind the decision of each table of a rewrite, keyed by schema and table (audit and usage only).</summary>
    public static IReadOnlyDictionary<string, IReadOnlyList<Autheris.Domain.Interfaces.DecisionGrantRef>> GrantsOf(
        IReadOnlyDictionary<TrinoSqlEngine.Governance.TableIdentity, Autheris.Domain.Interfaces.TableAccessDecision> decisions)
    {
        var grants = new Dictionary<string, IReadOnlyList<Autheris.Domain.Interfaces.DecisionGrantRef>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (identity, decision) in decisions)
        {
            grants[GrantKey(identity.Schema, identity.Table)] = decision.Grants;
        }

        return grants;
    }

    private static string GrantKey(string schema, string table) => string.Concat(schema, ".", table);

    /// <summary>
    /// One usage fact per accessed table (each table counts one query). The rows, the admitted cost and the source statistics of the
    /// statement are attached once, to the first table, so the totals of a user equal what the statement delivered and cost.
    /// </summary>
    public static void RecordUsage(IUsageRecorder recorder, Sid actor, StatementReadOutcome outcome)
    {
        for (int i = 0; i < outcome.Tables.Count; i++)
        {
            var table = outcome.Tables[i];
            bool first = i == 0;
            recorder.Record(
                new UsageFact(
                    table.Table,
                    table.DataSource,
                    UsageOutcome.Allow,
                    first ? outcome.Rows : 0,
                    first && outcome.RowsMeasured,
                    first ? outcome.AnalysisCost : 0,
                    GovernedQueryStages.ToGrantRefs(table.Grants),
                    first ? outcome.Source : default),
                actor);
        }
    }
}
