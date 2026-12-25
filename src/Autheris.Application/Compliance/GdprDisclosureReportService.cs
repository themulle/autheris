namespace Autheris.Application.Compliance;

using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public sealed class GdprDisclosureReportService : IGdprDisclosureReportService
{
    internal const string ScopeNotice =
        "Lists the callers that queried the table through this gateway. It does not cover other access paths and is not a complete answer to a GDPR Art. 15 request.";

    private readonly IContainerOwnership _ownershipRepo;
    private readonly IAuditLogRepository _auditRepo;
    private readonly ITableMetadataRepository? _tableMetadataRepo;
    private readonly ILogger<GdprDisclosureReportService>? _logger;
    private readonly int _maxGdprAuditEvents;

    public GdprDisclosureReportService(
        IContainerOwnership ownershipRepo,
        IAuditLogRepository auditRepo,
        ITableMetadataRepository? tableMetadataRepo = null,
        IOptions<GdprReportOptions>? gdprReportOptions = null,
        ILogger<GdprDisclosureReportService>? logger = null)
    {
        _ownershipRepo = ownershipRepo ?? throw new ArgumentNullException(nameof(ownershipRepo));
        _auditRepo = auditRepo ?? throw new ArgumentNullException(nameof(auditRepo));
        _tableMetadataRepo = tableMetadataRepo;
        _logger = logger;
        _maxGdprAuditEvents = gdprReportOptions?.Value?.MaxAuditEvents ?? new GdprReportOptions().MaxAuditEvents;
    }

    /// <summary>
    /// Access and impact analyses are restricted to the table's Data Owner/delegates and GovernanceAdmin.
    /// </summary>
    private async Task<bool> IsAuthorizedForAccessAnalysisAsync(TableIdentifier table, CallerSecurityContext callerContext, CancellationToken ct)
    {
        // The typed flag carries the GovernanceAdmin decision of the authenticating channel (realm role allowlist applied).
        if (callerContext.IsGovernanceAdmin)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(callerContext.UserSid.Value))
        {
            return false;
        }

        return await _ownershipRepo.IsAuthorizedApproverForTableAsync(table, callerContext.UserSid, ct).ConfigureAwait(false);
    }

    public async Task<GdprDisclosureReport> GetGdprDataDisclosureReportAsync(
        TableIdentifier? table,
        Sid? subjectSid,
        int timeWindowDays = 365,
        CallerSecurityContext? callerContext = null,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        using var activity = GatewayDiagnostics.Source.StartActivity("Lineage.GetGdprDisclosureReport");

        if (callerContext is null)
        {
            throw new UnauthorizedAccessException("Caller security context is required.");
        }

        // MISC-11: the audit log carries no data-subject keys, so "who read rows about the subject" cannot be answered from it. The report is
        // honest table-level evidence: the readers of the table that holds the subject's data. Without a table the scope is unresolved.
        if (!table.HasValue)
        {
            throw new GdprSubjectScopeUnresolvedException();
        }

        // GHSA-qx32-576x-5cq2: analysis standing
        bool isAuthorized = await IsAuthorizedForAccessAnalysisAsync(table.Value, callerContext, ct).ConfigureAwait(false);

        if (!isAuthorized)
        {
            if (!subjectSid.HasValue || !subjectSid.Value.Equals(callerContext.UserSid))
            {
                throw new UnauthorizedAccessException($"Caller '{callerContext.UserSid}' is not authorized to view access reports for table '{table.Value}'.");
            }
        }

        var meta = await RequireReadableTableAsync(table.Value, isAuthorized, ct).ConfigureAwait(false);

        var window = Math.Clamp(timeWindowDays, 1, 3650);
        var since = DateTimeOffset.UtcNow.AddDays(-window);
        var targetTableStr = table.Value.ToString();
        var incompletenessReasons = new List<string>();

        // 1. Query Audit Logs by table only (the subject is never used as the actor filter); one extra row detects a cap hit.
        IReadOnlyList<AuditLogEntry> auditLogs;
        if (_auditRepo != null)
        {
            auditLogs = await _auditRepo.QueryAuditLogsAsync(
                targetTable: targetTableStr,
                actorSid: null,
                since: since,
                limit: _maxGdprAuditEvents + 1,
                ct: ct).ConfigureAwait(false);
            if (auditLogs.Count > _maxGdprAuditEvents)
            {
                auditLogs = auditLogs.Take(_maxGdprAuditEvents).ToList();
                incompletenessReasons.Add($"The audit event cap of {_maxGdprAuditEvents} was reached; older recipients may be missing.");
            }
        }
        else
        {
            auditLogs = Array.Empty<AuditLogEntry>();
            incompletenessReasons.Add("The audit log is not available.");
        }

        var allowedQuery = auditLogs
            .Where(a => string.Equals(a.Decision, "ALLOW", StringComparison.OrdinalIgnoreCase));

        if (!isAuthorized)
        {
            incompletenessReasons.Add("Partial view: the report lists only the caller's own accesses and omits the sensitivity categories.");
            // GHSA-qx32-576x-5cq2: actor visibility
            allowedQuery = allowedQuery.Where(a => string.Equals(a.ActorSid.Value, callerContext.UserSid.Value, StringComparison.OrdinalIgnoreCase));
        }
        else
        {
            if (_auditRepo != null)
            {
                await AddUnattributedStatementReasonAsync(since, incompletenessReasons, ct).ConfigureAwait(false);
            }

            allowedQuery = allowedQuery.Where(a => subjectSid is not { } subject || !string.Equals(a.ActorSid.Value, subject.Value, StringComparison.OrdinalIgnoreCase));
        }

        var allowedLogs = allowedQuery.ToList();

        // 2. Determine Data Sensitivity Categories (table metadata: a caller without authority over the table is not told them)
        var (sensitivityCategories, maskingRules) = isAuthorized ? ClassifyTable(meta) : (new HashSet<string>(), null);

        // 3. Aggregate the callers that queried the table
        var recipients = allowedLogs
            .GroupBy(l => l.ActorSid.Value)
            .Select(g =>
            {
                var recipientSid = g.Key;
                var firstAccess = g.Min(x => x.OccurredAt);
                var lastAccess = g.Max(x => x.OccurredAt);
                var totalQueries = g.Count();

                string recipientCategory = "InteractiveUser";
                if (recipientSid.Contains("svc", StringComparison.OrdinalIgnoreCase) ||
                    recipientSid.StartsWith("SP-", StringComparison.OrdinalIgnoreCase) ||
                    recipientSid.Contains("ServicePrincipal", StringComparison.OrdinalIgnoreCase) ||
                    recipientSid.Contains("batch", StringComparison.OrdinalIgnoreCase))
                {
                    recipientCategory = "ServicePrincipal";
                }
                else if (recipientSid.Contains("bi", StringComparison.OrdinalIgnoreCase) ||
                         recipientSid.Contains("dash", StringComparison.OrdinalIgnoreCase))
                {
                    recipientCategory = "DownstreamSystem";
                }

                // Extract accessed columns
                var accessedCols = g
                    .Select(x => x.TargetColumn)
                    .Where(c => !string.IsNullOrWhiteSpace(c))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Select(c => c!)
                    .ToList();

                // Masking rule applied
                string? appliedMask = null;
                if (maskingRules != null && accessedCols.Count > 0)
                {
                    foreach (var col in accessedCols)
                    {
                        if (maskingRules.TryGetValue(col, out var rule))
                        {
                            appliedMask = $"{col}: {rule.RuleType}";
                            break;
                        }
                    }
                }

                return new GdprRecipientAccessRecord(
                    recipientSid,
                    recipientCategory,
                    "Business Operations / Data Gateway Query Execution",
                    firstAccess,
                    lastAccess,
                    totalQueries,
                    accessedCols,
                    appliedMask);
            })
            .OrderByDescending(r => r.TotalQueries)
            .ToList();

        sw.Stop();

        return new GdprDisclosureReport(
            targetTableStr,
            subjectSid?.Value,
            DateTimeOffset.UtcNow,
            window,
            allowedLogs.Count,
            recipients,
            sensitivityCategories.ToList(),
            ScopeNotice,
            IsComplete: incompletenessReasons.Count == 0,
            EvidenceLevel: "TableLevel",
            IncompletenessReasons: incompletenessReasons);
    }

    /// <summary>An unknown table and a table the caller may not see answer alike. Callers with authority over the table see inactive tables too.</summary>
    private async Task<TableMetadata?> RequireReadableTableAsync(TableIdentifier table, bool isAuthorized, CancellationToken ct)
    {
        if (_tableMetadataRepo == null)
        {
            return null;
        }

        var meta = await _tableMetadataRepo.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
        if (meta == null || (!isAuthorized && (!meta.Table.IsActive || meta.Table.DiscoveryHidden)))
        {
            throw new TableNotFoundException(table);
        }

        return meta;
    }

    private static (HashSet<string> Categories, IReadOnlyDictionary<string, MaskingRule>? MaskingRules) ClassifyTable(TableMetadata? meta)
    {
        var categories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (meta != null && ClassificationMetadata.IsTableSensitive(meta))
        {
            categories.Add("PII (Personally Identifiable Information)");
            categories.Add("CONFIDENTIAL_BUSINESS_DATA");
        }

        if (categories.Count == 0)
        {
            categories.Add("STANDARD_OPERATIONAL_DATA");
        }

        return (categories, meta?.ColumnMaskingRules);
    }

    private static readonly string[] StatementEventTypes = [AuditEventTypes.WebSqlQuery];

    /// <summary>
    /// A single-source SQL statement entry names its data source, not its tables; from the version that writes one table-level entry per
    /// table it carries a marker saying so. A statement entry without the marker cannot be attributed to any table, so a window that
    /// contains one cannot be called complete (cross-source statements always had one source-read entry per table). The scan runs
    /// newest first and stops at the first such entry; it is bounded by the event cap of the report.
    /// </summary>
    private async Task AddUnattributedStatementReasonAsync(DateTimeOffset since, List<string> reasons, CancellationToken ct)
    {
        long scanned = 0;
        long? before = null;
        while (true)
        {
            var page = await _auditRepo.QueryAuditLogPageAsync(
                new AuditLogPageQuery(Since: since, BeforeSequence: before, PageSize: AuditLogPageQuery.MaxPageSize, EventTypes: StatementEventTypes),
                ct).ConfigureAwait(false);
            if (page?.Items is null)
            {
                return;
            }

            foreach (var entry in page.Items)
            {
                scanned++;
                // other WEBSQL_QUERY records (materialization, row writes) are not statement entries and carry no statement digest
                var details = entry.EffectiveDetailsJson;
                if (string.Equals(entry.Decision, "ALLOW", StringComparison.OrdinalIgnoreCase) &&
                    details?.Contains("\"originalSqlHash\"", StringComparison.Ordinal) == true &&
                    !details.Contains("\"tableEntries\"", StringComparison.Ordinal))
                {
                    reasons.Add("The evaluated window contains SQL statement records written before table-level audit entries existed; reads of this table through those statements cannot be attributed to it.");
                    return;
                }
            }

            if (page.NextBeforeSequence is not { } next)
            {
                return;
            }

            if (scanned >= _maxGdprAuditEvents)
            {
                reasons.Add($"The window holds more SQL statement records than the audit event cap of {_maxGdprAuditEvents}; whether older statements cannot be attributed to this table could not be checked.");
                return;
            }

            before = next;
        }
    }
}
