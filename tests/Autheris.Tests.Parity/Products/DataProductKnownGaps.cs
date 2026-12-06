namespace Autheris.Tests.Parity.Products;

/// <summary>
/// Cell-level known gaps of the data product rows (strict xfail, D-5). Key: <c>Row|Channel</c>. Every id needs a <c>### PARITY-GAP-NNN</c> draft in
/// <c>parity-gap-registry.md</c>. A Security cell (P3, P4, P5, P7, P12) never appears here (SEC-PAR-05a), and neither does a 5xx or a leak.
/// </summary>
public static class DataProductKnownGaps
{
    private static readonly IReadOnlyDictionary<string, string> Gaps = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        // The host does not register the table cache and the product loading although the configuration enables them (#1645).
        ["P0|Host"] = "PARITY-GAP-073",
        // A product without explicit limits cannot be loaded: the default load limit exceeds the statement cost ceiling (#1646).
        ["P0b|Host"] = "PARITY-GAP-074",
        // The definer decision is never reused by the rewriter, so the definer principal needs a base grant of its own (#1653).
        ["P0c|Host"] = "PARITY-GAP-076",
        // A write procedure product cannot exist on PostgreSQL: the procedure endpoints admit table-valued functions only there (CheckAdmission),
        // while a write procedure must be a stored procedure (ProcedureInvoker.ExecuteWriteAsync). The sync of the P11 declaration is refused.
        ["P11|Rest"] = "PARITY-GAP-075",
        ["P11|Mcp"] = "PARITY-GAP-075",
        // GraphQL has no routing of the reserved product source: the product is no GraphQL root field.
        ["P1|GraphQl"] = "PARITY-GAP-071",
        ["P2|GraphQl"] = "PARITY-GAP-071",
        ["P6|GraphQl"] = "PARITY-GAP-071",
        ["P13|GraphQl"] = "PARITY-GAP-071",
        // OData has no routing of the reserved product source: the path falls back to the default data source.
        ["P1|OData"] = "PARITY-GAP-072",
        ["P2|OData"] = "PARITY-GAP-072",
        ["P6|OData"] = "PARITY-GAP-072",
        ["P13|OData"] = "PARITY-GAP-072",
    };

    public static string? For(string row, string channel) => Gaps.TryGetValue($"{row}|{channel}", out var id) ? id : null;
}
