namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

public sealed partial class GovernedProcedureExecutionService
{
    private void RecordUnknownProcedureUsage(string? name, ClaimsPrincipal user)
    {
        if (_usageRecorder == null)
        {
            return;
        }

        var sid = user.GetUserSid();
        if (sid == null)
        {
            return;
        }

        string? connName = _options.Value.SqlEndpoints.Procedures.ConnectionName;
        string dataSource = connName ?? string.Empty;
        string target = name != null && TargetNameRegex.IsMatch(name) ? name : InvalidTargetMarker;
        var tableId = ResolveProcedureTableId(dataSource, target);
        _usageRecorder.Record(
            new UsageFact(tableId, dataSource, UsageOutcome.DenyAccess, 0, false, 0, Array.Empty<GrantRef>(), default),
            sid.Value);
    }

    /// <summary>The grants for the usage fact of the procedure. A read by the protection class is counted for its table instead.</summary>
    private static IReadOnlyList<GrantRef> ExtractDecisionGrants(IEnumerable<TableAccessDecision> decisions) =>
        [.. decisions.Where(static d => d.IsAllowed)
            .SelectMany(static d => GovernedQueryStages.ToGrantRefs(ProtectionClassReads.CountRead(d)))
            .Where(static g => !g.GrantId.StartsWith(ProtectionClassReads.IdPrefix, StringComparison.Ordinal))
            .DistinctBy(static g => g.GrantId, StringComparer.OrdinalIgnoreCase)];

    private void RecordProcedureUsage(
        ProcedureDefinition definition,
        Sid userSid,
        UsageOutcome outcome,
        long rows,
        bool rowsMeasured,
        IReadOnlyList<GrantRef>? grants = null)
    {
        if (_usageRecorder == null)
        {
            return;
        }

        string dataSource = string.IsNullOrWhiteSpace(definition.DataSource)
            ? (_options.Value.SqlEndpoints.Procedures.ConnectionName ?? string.Empty)
            : definition.DataSource;
        var tableId = ResolveProcedureTableId(dataSource, definition.ProcedureName);
        _usageRecorder.Record(
            new UsageFact(tableId, dataSource, outcome, rows, rowsMeasured, 0, grants ?? Array.Empty<GrantRef>(), default),
            userSid);
    }

    private static TableIdentifier ResolveProcedureTableId(string dataSource, string procedureName)
    {
        string domain = string.IsNullOrWhiteSpace(dataSource) ? "procedures" : dataSource.Replace('.', '_');
        string schema = "procedures";
        string table = InvalidTargetMarker;

        if (!string.IsNullOrWhiteSpace(procedureName))
        {
            var parts = procedureName.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length == 2)
            {
                schema = parts[0];
                table = parts[1];
            }
            else if (parts.Length >= 3)
            {
                schema = parts[^2];
                table = parts[^1];
            }
            else if (parts.Length == 1)
            {
                table = parts[0];
            }
        }

        return TableIdentifier.TryCreate(domain, schema, table, out var tableId)
            ? tableId
            : new TableIdentifier("procedures", "procedures", InvalidTargetMarker);
    }
}
