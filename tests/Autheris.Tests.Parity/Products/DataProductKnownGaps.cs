namespace Autheris.Tests.Parity.Products;

/// <summary>
/// Cell-level known gaps of the data product rows (strict xfail, D-5). Key: <c>Row|Channel</c>. Every id needs a <c>### PARITY-GAP-NNN</c> draft in
/// <c>parity-gap-registry.md</c>. A Security cell (P3, P4, P5, P7, P12) never appears here (SEC-PAR-05a), and neither does a 5xx or a leak.
/// </summary>
public static class DataProductKnownGaps
{
    private static readonly IReadOnlyDictionary<string, string> Gaps = Build();

    private static Dictionary<string, string> Build()
    {
        var gaps = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            // A write procedure product cannot be declared on PostgreSQL: the procedure endpoints admit table-valued functions only there
            // (CheckAdmission), while a write procedure must be a stored procedure (ProcedureInvoker.ExecuteWriteAsync) (#1654).
            ["P11|Rest"] = "PARITY-GAP-075",
            ["P11|Mcp"] = "PARITY-GAP-075",
        };

        // GraphQL and OData have no routing of the reserved product source (#1656): the product is no GraphQL root field and OData falls back to the
        // default source. Only the non-Security cells that need a product read are gapped.
        foreach (var row in new[] { "P1", "P2", "P6", "P13" })
        {
            gaps[$"{row}|GraphQl"] = "PARITY-GAP-071";
            gaps[$"{row}|OData"] = "PARITY-GAP-072";
        }

        return gaps;
    }

    public static string? For(string row, string channel) => Gaps.TryGetValue($"{row}|{channel}", out var id) ? id : null;
}
