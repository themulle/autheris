namespace Autheris.Application.Olap;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Sql.Federation.Subtrees;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Audit;
using Autheris.Domain.Connectors;

/// <summary>The governed outcome of one table read that its source-read audit record describes.</summary>
internal readonly record struct FederatedTableReadFacts(
    int RowCount,
    bool RlsPushedDown,
    bool InDbMaskingExecuted,
    bool KeySetApplied,
    int KeyCount,
    int KeySetRequests,
    int? RowsBeforeVirtualFilter,
    PathLookupStats? PathLookup);

/// <summary>The audit records of a federated staging read (dual-tier for a same-source subtree). No key values are recorded.</summary>
internal static class FederatedSourceReadAudit
{
    public static IReadOnlyList<FederatedPendingAudit> ForTable(StagingTableRequest req, FederatedTableReadFacts facts)
    {
        bool filterPushedDown = req.PushdownFilter != null || facts.KeySetApplied;
        var details = new Dictionary<string, object?>
        {
            ["table"] = req.Metadata.Identifier.ToString(),   // with the domain: two sources may share schema.table
            ["stagingName"] = req.StagingName,
            ["dataSourceType"] = req.Metadata.Table.DataSourceType.ToString(),
            ["sourceName"] = req.Metadata.Table.SourceName ?? req.Metadata.Identifier.Domain,
            ["rowCount"] = facts.RowCount,
            ["rlsPushedDown"] = facts.RlsPushedDown,
            ["inDbMaskingExecuted"] = facts.InDbMaskingExecuted,
            ["filterPushedDown"] = filterPushedDown,
            ["pushedPredicateCount"] = req.PushdownFilter?.PushdownPredicates?.Count ?? (filterPushedDown ? 1 : 0),
            ["pushedPredicates"] = req.PushdownFilter?.PushdownPredicates != null
                ? req.PushdownFilter.PushdownPredicates.Select(p => new Dictionary<string, string> { ["column"] = p.Column, ["operator"] = p.Operator }).ToList()
                : (object)Array.Empty<Dictionary<string, string>>(),
            ["parameterNames"] = req.ParameterAudit?.ParameterNames ?? (object)Array.Empty<string>(),
            ["listParameterCounts"] = req.ParameterAudit?.ListParameterCounts ?? (object)new Dictionary<string, int>(),
            ["keySetFilter"] = facts.KeySetApplied,
            ["keyCount"] = facts.KeySetApplied ? facts.KeyCount : 0,
            ["batchCount"] = facts.KeySetApplied ? facts.KeySetRequests : 0,
            ["targetColumn"] = facts.KeySetApplied ? req.KeySetPlan?.DrivenKeyColumn : null
        };

        if (req.VirtualFilterPlan is { } vfPlan)
        {
            AddVirtualFilterDetails(details, req, vfPlan, facts);
        }

        return [new FederatedPendingAudit(AuditEventTypes.WebSqlCrossSourceSourceRead, req.Metadata.Identifier.ToString(), JsonSerializer.Serialize(details))];
    }

    public static IReadOnlyList<FederatedPendingAudit> ForSubtree(
        StagingTableRequest req,
        SubtreeExecutionPlan subtree,
        int rowCount,
        long stagedBytes,
        long executionMs,
        bool inDbMaskingExecuted)
    {
        var memberNames = subtree.MemberTables.Select(m => m.Metadata.Identifier.ToString()).ToList();
        var audits = new List<FederatedPendingAudit>(memberNames.Count + 1)
        {
            new(AuditEventTypes.WebSqlCrossSourceSubtreeRead, string.Join(",", memberNames), JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["subtreeId"] = subtree.SubtreeId,
                ["sourceName"] = subtree.SourceName,
                ["stagingName"] = req.StagingName,
                ["dialect"] = subtree.Dialect.ToString(),
                ["memberTables"] = memberNames,
                ["rowCount"] = rowCount,
                ["stagedRowCount"] = rowCount,
                ["stagedBytes"] = stagedBytes,
                ["executionMs"] = executionMs
            }))
        };

        foreach (var member in subtree.MemberTables)
        {
            audits.Add(new FederatedPendingAudit(AuditEventTypes.WebSqlCrossSourceSourceRead, member.Metadata.Identifier.ToString(), JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["table"] = member.Metadata.Identifier.ToString(),
                ["stagingName"] = req.StagingName,
                ["dataSourceType"] = member.Metadata.Table.DataSourceType.ToString(),
                ["sourceName"] = subtree.SourceName,
                ["subtreeId"] = subtree.SubtreeId,
                ["rowCount"] = rowCount,
                ["rlsPushedDown"] = true,
                ["inDbMaskingExecuted"] = inDbMaskingExecuted
            })));
        }

        return audits;
    }

    /// <summary>F-GOV-14 (FR-9): which tier read the table and how many rows the gateway enforcement removed (no key values).</summary>
    private static void AddVirtualFilterDetails(Dictionary<string, object?> details, StagingTableRequest req, VirtualFilterTablePlan vfPlan, FederatedTableReadFacts facts)
    {
        details["vfTier"] = vfPlan.Tier.ToString();
        details["upstreamCalled"] = !vfPlan.SkipUpstream;
        details["pushdownKeyCount"] = vfPlan.PushdownArguments?.Values.OfType<System.Collections.ICollection>().Sum(c => c.Count) ?? 0;
        details["rowsReceived"] = facts.RowsBeforeVirtualFilter ?? 0;
        details["rowsKept"] = facts.RowCount;
        if (facts.PathLookup is { } lookup)
        {
            // CR-01: the upstream was asked once per key; a 404 means "key not present" and is recorded here.
            details["upstreamRequests"] = lookup.Requests;
            details["upstreamKeysNotFound"] = lookup.KeysNotFound;
        }
        else if (vfPlan.SkipUpstream)
        {
            details["upstreamRequests"] = 0;
        }
        else if (req.Metadata.HttpEndpoint is { Pagination: null or { Strategy: HttpPaginationStrategy.None } })
        {
            // CR-05: one request. A paged read issues one request per page and is not counted here.
            details["upstreamRequests"] = 1;
        }
    }
}
