namespace Autheris.Application.Sql.Services;

using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Sql.Cost;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;

public sealed partial class GovernedSqlExecutor
{
    private readonly IQueryCostQuota? _costQuota;

    private int CalculateEstimatedCost(
        GovernedSqlQueryRequest request,
        SqlQueryMetadata? metadata,
        SqlPagePricing? page = null,
        IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>? indexHints = null)
    {
        if (metadata == null) return 1;

        var rowLimit = request.RowLimit ?? SqlRowLimit.For(_options.Value.WebSql ?? new WebSqlOptions());
        return WebSqlStatementCost.Estimate(metadata, rowLimit, page, indexHints, _options.Value);
    }

    /// <summary>Lowers the row limit and the requested page size to the principal's result-row cap, so a page cannot deliver more rows than a plain read.</summary>
    private GovernedSqlQueryRequest ClampToLease(GovernedSqlQueryRequest request, Autheris.Application.Common.Quota.ScopeExecutionLease lease)
    {
        var clamped = request with { RowLimit = lease.ClampRowLimit(request.RowLimit ?? SqlRowLimit.For(_options.Value.WebSql)) };
        if (request.Page is { } page && lease.MaxResultRows is > 0 and var cap && page.Size > cap)
        {
            clamped = clamped with { Page = page with { Size = cap } };
        }

        return clamped;
    }

    /// <summary>The page window a statement is priced at: only when the rewrite bound that page, so a page that did not apply never lowers the price.</summary>
    private static SqlPagePricing? PagePricingFor(GovernedSqlQueryRequest request, GovernedRewrite rewrite)
    {
        if (request.Page is not { } page)
        {
            return null;
        }

        if (rewrite.BindPageOffset)
        {
            return new SqlPagePricing(page.Size, page.Offset);
        }

        return rewrite.KeysetPage ? new SqlPagePricing(page.Size, 0) : null;
    }

    [Autheris.Application.Policy.Explain.TracesMechanism(Autheris.Domain.Model.DecisionTraceMechanism.CostQuota)]
    private async Task<QueryCostAdmission?> AdmitCostAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        SqlQueryMetadata? metadata,
        SqlPagePricing? page,
        IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>? indexHints,
        CancellationToken ct)
    {
        bool isMeteredTransport = SqlTransports.IsCostMetered(request.Transport);

        if (!isMeteredTransport || request.PlannedTableRead)
        {
            return null;
        }

        if (request.Admission != null)
        {
            return request.Admission;
        }

        if (_costQuota == null)
        {
            return null;
        }

        int cEst = CalculateEstimatedCost(request, metadata, page, indexHints);
        int maxCost = WebSqlStatementCost.InstallationCeiling(_options.Value.WebSql?.Cost);

        QueryCostAdmission admission;
        try
        {
            admission = await _costQuota.AdmitAsync(
                new QueryCostRequest(
                    Principal: user,
                    ApiKey: null,
                    ClientIp: null,
                    EstimatedCost: cEst,
                    TransportMaxCost: maxCost,
                    CapByTierMaxCostPerQuery: false),
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new SqlQuotaUnavailableException();
        }

        if (admission.Outcome == QueryCostOutcome.OverCost)
        {
            throw new SqlCostExceededException(cEst, admission.MaxAllowedCost);
        }
        if (admission.Outcome == QueryCostOutcome.QuotaExhausted)
        {
            throw new SqlQuotaExhaustedException(admission.RetryAfterSeconds);
        }

        return admission;
    }

    private async Task SettleCostAsync(
        QueryCostAdmission? admission,
        long rowsDeliveredOrAffected,
        double elapsedSeconds,
        bool isFailureOrAbort,
        bool servedFromCache = false)
    {
        if (admission == null || _costQuota == null)
        {
            return;
        }

        try
        {
            var costOpts = _options.Value.QueryCost ?? new QueryCostOptions();
            var webSqlCost = _options.Value.WebSql?.Cost ?? new WebSqlCostOptions();

            // A result served from the cache read nothing from the source, so it settles at zero.
            int cAct = servedFromCache
                ? 0
                : SqlStatementCostEstimator.CalculateSettlementCost(
                    rowsDeliveredOrAffected,
                    elapsedSeconds,
                    costOpts,
                    webSqlCost,
                    isFailureOrAbort);

            await _costQuota.SettleAsync(admission, cAct, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception settleEx)
        {
            _logger?.LogWarning(settleEx, "Failed to settle WebSQL cost quota.");
        }
    }

    private async Task ChargeFailureFeeOnDenialAsync(ClaimsPrincipal user)
    {
        if (_costQuota == null)
        {
            return;
        }

        try
        {
            await _costQuota.ChargeFailureFeeAsync(user, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception feeEx)
        {
            _logger?.LogWarning(feeEx, "Failed to charge failure fee on policy denial.");
        }
    }
}
