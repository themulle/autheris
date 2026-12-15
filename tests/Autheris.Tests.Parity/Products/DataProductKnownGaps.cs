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
            // A write procedure product cannot be declared on PostgreSQL: write procedures are supported on SQL Server and Databricks only and the sync
            // refuses them with PROCEDURE_WRITE_DIALECT_UNSUPPORTED (#1654); the product host of this suite has no SQL Server.
            ["P11|Rest"] = "PARITY-GAP-075",
            ["P11|Mcp"] = "PARITY-GAP-075",
        };

        // The ungranted-versus-missing uniformity of GraphQL is a Development-environment existence oracle (#1670); the Security cell P3 asserts
        // the security property only. OData answers both cases uniformly since #1777.
        gaps["P3u|GraphQl"] = "PARITY-GAP-079";

        return gaps;
    }

    public static string? For(string row, string channel) => Gaps.TryGetValue($"{row}|{channel}", out var id) ? id : null;
}
