namespace Autheris.Application.Olap;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Connectors;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>The per-request staging state of <see cref="OlapStagingService"/> and the acceptance of one staged table.</summary>
public sealed partial class OlapStagingService
{
    /// <summary>The limits, totals and audit callbacks of the staging step of one request.</summary>
    private sealed class StagingContext(
        ClaimsPrincipal user,
        List<ResolvedTable> tables,
        DuckDbOlapOptions options,
        long maxBytesPerTable,
        long maxTotalBytes,
        string sid,
        string sqlHash,
        string traceId,
        List<OlapTableSource> sources,
        Dictionary<string, int> stagedCounts,
        Func<string, string, string, object, Task<bool>> tryAudit,
        Func<OlapStagingOutcome> auditFailure)
    {
        public ClaimsPrincipal User { get; } = user;
        public List<ResolvedTable> Tables { get; } = tables;
        public DuckDbOlapOptions Options { get; } = options;
        public long MaxBytesPerTable { get; } = maxBytesPerTable;
        public long MaxTotalBytes { get; } = maxTotalBytes;
        public string Sid { get; } = sid;
        public string SqlHash { get; } = sqlHash;
        public string TraceId { get; } = traceId;
        public List<OlapTableSource> Sources { get; } = sources;
        public Dictionary<string, int> StagedCounts { get; } = stagedCounts;
        public Func<string, string, string, object, Task<bool>> TryAudit { get; } = tryAudit;
        public Func<OlapStagingOutcome> AuditFailure { get; } = auditFailure;
        public int Rows { get; set; }
        public long Bytes { get; set; }
    }

    /// <summary>
    /// Counts one staged table against the request totals, writes its required <c>OLAP_TABLE_STAGED</c> record and adds it to the
    /// sources. BC-OLAP-08: a denied catalog column is not staged at all, so it behaves like a column that does not exist.
    /// </summary>
    private async Task<OlapStagingOutcome?> AcceptStagedAsync(
        StagingContext ctx, ResolvedTable table, IReadOnlyList<IReadOnlyDictionary<string, object?>> rows, TableMetadata stagedMeta)
    {
        var meta = table.Meta;
        ctx.Rows += rows.Count;
        if (ctx.Rows > ctx.Options.MaxTotalStagedRows)
        {
            logger.LogWarning("OLAP request exceeded total staged rows limit across tables: {Total} > {Max}", ctx.Rows, ctx.Options.MaxTotalStagedRows);
            return new OlapStagingOutcome(400, $"Total staged rows across all tables ({ctx.Rows}) exceeded maximum allowed limit ({ctx.Options.MaxTotalStagedRows}).");
        }

        ctx.Bytes += GovernedConnectorReader.EstimateBytes(rows);
        if (ctx.Bytes > ctx.MaxTotalBytes)
        {
            logger.LogWarning("OLAP request exceeded total staged bytes limit: {Total} > {Max}", ctx.Bytes, ctx.MaxTotalBytes);
            return new OlapStagingOutcome(400, "The requested tables exceed the maximum allowed staging size.", ErrorCode: "OLAP_STAGING_TOO_LARGE");
        }

        if (!await ctx.TryAudit("OLAP_TABLE_STAGED", meta.Identifier.ToQualifiedName(), "ALLOW", new
        {
            sid = ctx.Sid,
            table = meta.Identifier.ToQualifiedName(),
            rowCount = rows.Count,
            sqlSha256 = ctx.SqlHash
        }).ConfigureAwait(false))
        {
            return ctx.AuditFailure();
        }

        ctx.StagedCounts[meta.Identifier.ToString()] = rows.Count;

        var visibleColumns = stagedMeta.Columns
            .Where(c => meta.GetColumn(c.ColumnName) is null || table.Decision.GetColumnAccess(c.ColumnName) != ColumnAccessLevel.Deny)
            .ToList();
        ctx.Sources.Add(new OlapTableSource(
            meta.Identifier,
            rows,
            stagedMeta with { Columns = visibleColumns },
            MaskedColumns: MaskedColumnSet.For(meta, table.Decision)));
        return null;
    }
}
