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

        // GraphQL has no routing of the reserved product source (#1656): the product is no GraphQL root field. Only the non-Security cells that need a
        // product read are gapped.
        foreach (var row in new[] { "P1", "P2", "P6", "P13" })
        {
            gaps[$"{row}|GraphQl"] = "PARITY-GAP-071";
        }

        // REST, MCP and OData reject every product read with SQL_POLICY_VIOLATION: the cross-source transport allowlist (default WebSql and Trino) also
        // judges the product load path of these channels (#1669). Non-Security cells only: P4, P5 and P7 stay red until it is fixed (SEC-PAR-05a).
        foreach (var row in new[] { "P1", "P2", "P6", "P8", "P13" })
        {
            foreach (var channel in new[] { "Rest", "Mcp", "OData" })
            {
                gaps[$"{row}|{channel}"] = "PARITY-GAP-078";
            }
        }

        // The ungranted-versus-missing uniformity of GraphQL and OData is a Development-environment existence oracle (#1670); the Security cell P3 asserts
        // the security property only.
        gaps["P3u|GraphQl"] = "PARITY-GAP-079";
        gaps["P3u|OData"] = "PARITY-GAP-079";

        return gaps;
    }

    public static string? For(string row, string channel) => Gaps.TryGetValue($"{row}|{channel}", out var id) ? id : null;
}
