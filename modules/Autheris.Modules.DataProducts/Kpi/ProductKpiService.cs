namespace Autheris.Modules.DataProducts.Kpi;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.ProductLifecycle;
using Autheris.Application.Products;
using Autheris.Domain.Model;

/// <summary>The load figures of one product in a window. Counts and times only: no node names, no consumer identities, no definitions.</summary>
public sealed record ProductLoadKpi(
    string Schema,
    string Name,
    int WindowDays,
    long Loads,
    long Failures,
    double? SuccessRate,
    double? AverageDurationMs,
    long CostMicros,
    DateTimeOffset? LastLoadAt);

/// <summary>Load KPIs from the load history. The consumer and contract parts of the KPI views are added with the usage and product change.</summary>
public sealed class ProductKpiService(IDataProductRepository products, IProductLoadRunStore runs, TimeProvider? timeProvider = null)
{
    public const int DefaultWindowDays = 30;
    public const int MaxWindowDays = 90;
    public const int MaxProducts = 200;

    private readonly IDataProductRepository _products = products ?? throw new ArgumentNullException(nameof(products));
    private readonly IProductLoadRunStore _runs = runs ?? throw new ArgumentNullException(nameof(runs));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public static int ClampWindow(int? days) => Math.Clamp(days ?? DefaultWindowDays, 1, MaxWindowDays);

    public async Task<ProductLoadKpi> OfProductAsync(DataProduct product, int windowDays, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(product);
        var summary = (await _runs.SummarizeAsync(_time.GetUtcNow().AddDays(-windowDays), product.Id, 1, ct).ConfigureAwait(false)).FirstOrDefault();
        return ToKpi(product, windowDays, summary);
    }

    /// <summary>The first <see cref="MaxProducts"/> products by schema and name, each with its figures (zero when it did not load).</summary>
    public async Task<IReadOnlyList<ProductLoadKpi>> OfAllAsync(int windowDays, CancellationToken ct = default)
    {
        var list = await _products.ListProductsAsync(null, MaxProducts, ct).ConfigureAwait(false);
        var summaries = (await _runs.SummarizeAsync(_time.GetUtcNow().AddDays(-windowDays), null, 1000, ct).ConfigureAwait(false)).ToDictionary(s => s.ProductId);
        return [.. list.Select(p => ToKpi(p, windowDays, summaries.GetValueOrDefault(p.Id)))];
    }

    private static ProductLoadKpi ToKpi(DataProduct product, int windowDays, ProductLoadSummary? s) => s is null || s.Runs == 0
        ? new ProductLoadKpi(product.Schema, product.Name, windowDays, 0, 0, null, null, 0, null)
        : new ProductLoadKpi(
            product.Schema,
            product.Name,
            windowDays,
            s.Runs,
            s.Failed,
            Math.Round((double)(s.Runs - s.Failed) / s.Runs, 4),
            Math.Round((double)s.TotalDurationMs / s.Runs, 1),
            s.TotalCostMicros,
            s.LastStartedAt);
}
