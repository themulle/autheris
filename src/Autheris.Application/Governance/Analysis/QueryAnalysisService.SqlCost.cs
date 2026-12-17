namespace Autheris.Application.Governance.Analysis;

using System;
using System.Collections.Generic;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Cost;
using Autheris.Application.Sql.Paging;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine.Analysis;

public sealed partial class QueryAnalysisService
{
    /// <summary>The principal-bound inputs every SQL statement of a batch is priced with: its row limit and its admission ceiling.</summary>
    private sealed record SqlCostContext(SqlRowLimit RowLimit, int Ceiling, int? RowCap, bool PolicyUnresolved);

    /// <summary>The cost inputs of one SQL item; <see cref="ReportStatement"/> is set for ad-hoc statements only.</summary>
    private sealed record StatementCost(
        SqlCostContext Context,
        string QueryName,
        bool ReportStatement,
        long? PageSize = null,
        long? PageOffset = null,
        IReadOnlyList<WebSqlIndexHint>? IndexHints = null);

    private const string PagingUnsupported = "unsupported";

    private void PriceStatement(SingleQueryAnalysisOutcome outcome, SqlQueryMetadata metadata, StatementCost sqlCost, long? httpRowBound = null)
    {
        var ctx = sqlCost.Context;
        SqlPagePricing? page = null;
        string? unavailable = null;

        if (sqlCost.ReportStatement && sqlCost.PageSize is not null)
        {
            if (metadata.StatementType != SqlStatementType.Select || !TryPageWindow(sqlCost, out var window))
            {
                unavailable = PagingUnsupported;
            }
            else
            {
                unavailable = WebSqlPageability.UnavailableReason(metadata);
                if (unavailable is null)
                {
                    page = window;
                }
            }
        }

        // #1924: a statement over one declarative HTTP table is priced at the rows that table can return (the same bound execution enforces).
        int cost = WebSqlStatementCost.Estimate(metadata, HttpTableRowBound.Apply(ctx.RowLimit, httpRowBound), page, sqlCost.IndexHints, _gatewayOptions);
        outcome.EstimatedCost = cost;

        if (sqlCost.ReportStatement)
        {
            outcome.StatementCost = new QueryStatementCost(
                sqlCost.QueryName,
                cost,
                ctx.Ceiling,
                cost <= ctx.Ceiling && !ctx.PolicyUnresolved,
                page is not null,
                unavailable);
        }
    }

    /// <summary>The page the statement is priced at: page size within the installation limit and the principal's row cap, offset within the paging maximum.</summary>
    private bool TryPageWindow(StatementCost sqlCost, out SqlPagePricing window)
    {
        window = default;
        long maxRows = _gatewayOptions.WebSql?.MaxAllowedRows > 0 ? _gatewayOptions.WebSql.MaxAllowedRows : int.MaxValue;
        long maxOffset = _gatewayOptions.WebSql?.Paging?.MaxOffset ?? 10_000;
        long size = sqlCost.PageSize ?? 0;
        long offset = sqlCost.PageOffset ?? 0;
        if (size < 1 || size > maxRows || size > int.MaxValue || offset < 0 || offset > maxOffset)
        {
            return false;
        }

        if (sqlCost.Context.RowCap is > 0 and var cap)
        {
            size = Math.Min(size, cap);
        }

        window = new SqlPagePricing((int)size, offset);
        return true;
    }

    /// <summary>
    /// The summary ceiling and admit decision of a batch. A batch with an ad-hoc SQL statement is judged per statement against the SQL
    /// ceiling (plus the GraphQL sum against its own ceiling); any other batch keeps the single summed check against <paramref name="legacyMax"/>.
    /// </summary>
    private static (int MaxAllowedCost, bool WithinLimit) SummarizeCostLimit(
        bool hasAdHocSql,
        int statementItemCount,
        IReadOnlyList<QueryStatementCost> statements,
        SqlCostContext sqlContext,
        int legacyMax,
        int totalCost,
        int graphQlItemCount,
        long graphQlCost,
        string? graphQlName,
        List<QueryValidationDiagnostic> diagnostics,
        string? singleQueryName)
    {
        if (!hasAdHocSql)
        {
            if (totalCost > legacyMax)
            {
                diagnostics.Add(new QueryValidationDiagnostic(
                    QueryDiagnosticCodes.QueryTooComplex,
                    $"The query exceeds the complexity budget of {legacyMax} (calculated cost: {totalCost}).",
                    QueryName: singleQueryName));
            }

            return (legacyMax, totalCost <= legacyMax);
        }

        bool within = statements.Count > 0 && statements.Count == statementItemCount;
        foreach (var statement in statements)
        {
            if (statement.IsWithinCostLimit)
            {
                continue;
            }

            within = false;
            diagnostics.Add(new QueryValidationDiagnostic(
                QueryDiagnosticCodes.QueryTooComplex,
                sqlContext.PolicyUnresolved
                    ? "The cost policy of the principal could not be resolved."
                    : $"The query exceeds the complexity budget of {statement.MaxAllowedCost} (calculated cost: {statement.EstimatedCost}).",
                QueryName: statement.QueryName));
        }

        if (graphQlItemCount > 0 && graphQlCost > legacyMax)
        {
            within = false;
            diagnostics.Add(new QueryValidationDiagnostic(
                QueryDiagnosticCodes.QueryTooComplex,
                $"The query exceeds the complexity budget of {legacyMax} (calculated cost: {Math.Min(graphQlCost, int.MaxValue)}).",
                QueryName: graphQlName));
        }

        return (sqlContext.Ceiling, within);
    }
}
