namespace Autheris.Application.Policy.Explain;

/// <summary>
/// Fixed summary texts of the decision trace. They never contain a predicate, parameter, attribute, plugin name, limit,
/// quota or number; every contributor uses one of these constants verbatim. The row-filter texts come from the existing row-filter disclosure.
/// </summary>
internal static class DecisionTraceSummaries
{
    internal const string GrantRowScope = "Access is limited to the rows a grant or access profile allows.";
    internal const string ColumnMasking = "Some columns are masked for you.";
    internal const string VirtualFilter = "A virtual filter further limits the rows.";
    internal const string AuthorizationHook = "An authorization hook narrowed this access.";
    internal const string TenantColumn = "Rows are limited to your tenant.";
    internal const string HitLStepUp = "A human approval step is required before this data is returned.";
    internal const string MinimumGroupSize = "Groups below the minimum group size are suppressed.";
    internal const string RequiredFilterColumns = "Queries must filter on the required columns.";
    internal const string FederatedVirtualFilter = "A virtual filter is enforced in the federated source.";
    internal const string CostQuota = "Queries are metered against a cost quota.";
    internal const string WriteBudget = "Writes are bounded by a write budget.";
}
