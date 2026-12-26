namespace Autheris.Application.Sql.Tree;

using System;
using System.Collections.Generic;
using System.Data.Common;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Usage;
using Autheris.Domain.Common;

public sealed partial class GovernedTreeQueryService
{
    private sealed class UsageStatsBox
    {
        public SourceExecutionStats Value;
    }

    private static void CaptureSourceStats(DbCommand command, UsageStatsBox? statsBox)
    {
        if (statsBox != null &&
            command is ISourceExecutionStatsProvider statsProvider &&
            statsProvider.LastExecutionStats is { } stats)
        {
            statsBox.Value = stats;
        }
    }

    private void RecordTreeUsage(
        ResolvedTableAccess access,
        UsageOutcome outcome,
        long rows,
        bool rowsMeasured,
        SourceExecutionStats source,
        IReadOnlyDictionary<TableIdentifier, TreeTableAccess>? related = null)
    {
        // The usage fact names the root table only; the related tables of the statement are read too.
        foreach (var (table, read) in related ?? new Dictionary<TableIdentifier, TreeTableAccess>())
        {
            if (table != access.Metadata.Identifier)
            {
                ProtectionClassReads.CountRead(read.Decision);
            }
        }

        _usageRecorder?.Record(
            new UsageFact(
                access.Metadata.Identifier,
                access.Metadata.Table.SourceName ?? string.Empty,
                outcome,
                rows,
                rowsMeasured,
                AnalysisCost: 0,
                Grants: outcome == UsageOutcome.Allow ? GovernedQueryStages.ToGrantRefs(access.Decision) : Array.Empty<GrantRef>(),
                Source: source),
            access.UserSid);
    }
}
