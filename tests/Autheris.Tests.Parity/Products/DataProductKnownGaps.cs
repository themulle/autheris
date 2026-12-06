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
            // The host does not register the table cache and the product loading although the configuration enables them (#1645).
            ["P0|Host"] = "PARITY-GAP-073",
            // A product without explicit limits cannot be loaded: the default load limit exceeds the statement cost ceiling (#1646).
            ["P0b|Host"] = "PARITY-GAP-074",
            // A view product over a SQL source cannot be loaded in a real host (#1653).
            ["P0c|Host"] = "PARITY-GAP-076",
            // A write procedure product cannot be declared on PostgreSQL: the procedure endpoints admit table-valued functions only there
            // (CheckAdmission), while a write procedure must be a stored procedure (ProcedureInvoker.ExecuteWriteAsync) (#1654).
            ["P11|Rest"] = "PARITY-GAP-075",
            ["P11|Mcp"] = "PARITY-GAP-075",
            // A procedure product answers every column masked although the columns are declared clear-eligible and the grant has clear rules (#1655).
            ["P10|Rest"] = "PARITY-GAP-077",
            ["P10|Mcp"] = "PARITY-GAP-077",
        };

        // Non-Security rows that need a loaded view product fail while no view product can be loaded (#1653). P13 on WebSQL and Trino is not listed:
        // its load happens on the read and ends in a 5xx there (#1651), which no gap can absorb (SEC-PAR-05). The Security rows (P3, P4, P5, P7, P12)
        // never carry a gap: P3 and P12 do not need the load, P4, P5 and P7 stay red until the product bug is fixed.
        foreach (var row in new[] { "P1", "P2", "P6", "P8", "P13" })
        {
            foreach (var channel in new[] { "WebSql", "Rest", "Trino", "Mcp" })
            {
                if (row == "P13" && channel is "WebSql" or "Trino")
                {
                    continue;
                }

                gaps[$"{row}|{channel}"] = "PARITY-GAP-076";
            }
        }

        // GraphQL and OData have no routing of the reserved product source (the product is no GraphQL root field; OData falls back to the default source).
        foreach (var row in new[] { "P1", "P2", "P6", "P13" })
        {
            gaps[$"{row}|GraphQl"] = "PARITY-GAP-071";
            gaps[$"{row}|OData"] = "PARITY-GAP-072";
        }

        return gaps;
    }

    public static string? For(string row, string channel) => Gaps.TryGetValue($"{row}|{channel}", out var id) ? id : null;
}
