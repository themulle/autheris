namespace Autheris.Application.Governance.Analysis;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Interfaces;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// The execution verdict of a static analysis, shared by MCP <c>analyze_query</c> and the WebSQL dry run so both answer the same for the
/// same caller and statement: allowed only when the statement is valid and fully authorized; otherwise the first blocking diagnostic
/// (else the first diagnostic, else the fixed policy denial) names the code and message. An allowed statement names the columns that the
/// execution returns masked in <paramref name="MaskedColumns"/>.
/// </summary>
public readonly record struct QueryAnalysisVerdict(bool Allowed, string? ErrorCode, string? Message, IReadOnlyList<QueryMaskedColumn>? MaskedColumns = null)
{
    public string Label => Allowed ? "ALLOWED" : "DENIED";

    public static QueryAnalysisVerdict From(QueryAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (result.ValidationReport.IsValid && result.AccessRequirements.IsFullyAuthorized)
        {
            var masked = result.ValidationReport.OutputColumns
                .Where(static c => c.EffectiveAccessLevel is ColumnAccessLevel.Mask or ColumnAccessLevel.RowDependent)
                .Select(static c => new QueryMaskedColumn(c.Dataset, c.Column))
                .ToList();
            return new QueryAnalysisVerdict(true, null, null, masked.Count > 0 ? masked : null);
        }

        var primary = result.ValidationReport.Diagnostics.FirstOrDefault(static d => d.BlocksExecution)
                      ?? result.ValidationReport.Diagnostics.FirstOrDefault();
        return primary is not null
            ? new QueryAnalysisVerdict(false, primary.Code, primary.Message)
            : new QueryAnalysisVerdict(false, GovernedSqlErrorCodes.PolicyDenied, GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.PolicyDenied));
    }
}

/// <summary>An output column that the caller gets masked, for every row or for some.</summary>
public sealed record QueryMaskedColumn(string Dataset, string Column);
