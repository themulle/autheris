using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Keeps docs/reference/channel-coverage.md consistent with the code: the matrices are well formed, the scope-limit
/// row matches the channels whose governed service runs through <c>IScopeQueryExecutionGuard</c>, and every query
/// path the page names as compiled outside the AST engine still exists.
/// </summary>
public sealed class ChannelCoverageDocTests
{
    private const string DocPath = "docs/reference/channel-coverage.md";

    private static readonly string[] Channels =
        ["REST", "OData", "GraphQL", "WebSQL", "Trino", "SQL endp.", "Proc.", "Analytics", "OLAP", "Async", "Arrow", "Stream", "MCP"];

    private static readonly Regex CellValueRegex = new(@"^((Yes|Partial|No|n/a|Own bucket)\b|\?(\s|$))", RegexOptions.Compiled);

    // Source files that enforce the per-scope limits for a channel. A channel is listed when one governed entry decides
    // its scope limits; the others (SQL endpoints, analytics, async jobs) reach the limits through shared executors.
    private static readonly Dictionary<string, string[]> ScopeGuardSources = new(StringComparer.Ordinal)
    {
        ["REST"] = ["src/Autheris.Application/DataSources/Services/GovernedDataQueryService.cs"],
        ["OData"] = ["src/Autheris.Application/OData/ODataHandler.cs"],
        ["GraphQL"] = ["src/Autheris.GraphQL/Interceptors/CostAndQuotaMiddleware.ScopeGuard.cs"],
        ["WebSQL"] = ["src/Autheris.Application/Sql/Services/GovernedSqlExecutor.cs"],
        ["Trino"] = ["src/Autheris.Application/Sql/Services/GovernedSqlExecutor.cs"],
        ["Proc."] = ["src/Autheris.Application/Procedures/Services/GovernedProcedureExecutionService.cs"],
        ["OLAP"] = ["src/Autheris.Application/Olap/OlapStagingService.cs"],
        ["Arrow"] = ["src/Autheris.Api/Endpoints/ArrowExportEndpoints.cs"],
        ["Stream"] = ["src/Autheris.Api/Endpoints/TableStreamEndpoints.cs"],
        ["MCP"] = ["src/Autheris.Application/Mcp/Services/McpToolExecutionHandler.cs"],
    };

    private const string ChangeDetectionSource = "src/Autheris.Application/DataSources/Changes/GovernedChangeDetectionService.cs";

    // Query paths the page names as building their statements outside ISqlEngine.Compile.
    private static readonly string[] NonAstPathSources =
    [
        "src/Autheris.Application/Sql/Tree/TreeSqlCompiler.cs",
        "src/Autheris.Application/Procedures/Services/ProcedureInvoker.cs",
        "src/Autheris.Application/Governance/Writes/BoundedWriteSqlBuilder.cs",
        "src/Autheris.Application/Olap/OlapStagingService.cs",
        "src/Autheris.Application/Sql/Services/CrossSourcePlanner.cs",
    ];

    [Fact]
    public void Matrix_rows_have_one_known_value_per_channel()
    {
        var problems = new List<string>();
        foreach (var row in MatrixRows())
        {
            if (row.Cells.Count != Channels.Length)
            {
                problems.Add($"'{row.Name}' has {row.Cells.Count} cells, expected {Channels.Length}");
                continue;
            }

            for (var i = 0; i < row.Cells.Count; i++)
            {
                if (!CellValueRegex.IsMatch(row.Cells[i]))
                {
                    problems.Add($"'{row.Name}' / {Channels[i]}: '{row.Cells[i]}'");
                }
            }
        }

        MatrixRows().Count.ShouldBeGreaterThan(20, "the scanner must find both matrices");
        problems.ShouldBeEmpty(string.Join("\n", problems));
    }

    [Fact]
    public void Scope_limit_row_matches_the_services_that_run_the_scope_guard()
    {
        var row = MatrixRows().Single(r => r.Name.StartsWith("Scope limits", StringComparison.Ordinal));
        var mismatches = new List<string>();

        foreach (var (channel, sources) in ScopeGuardSources)
        {
            var cell = row.Cells[Array.IndexOf(Channels, channel)];
            var documented = cell.StartsWith("Yes", StringComparison.Ordinal) || cell.StartsWith("Partial", StringComparison.Ordinal);
            var enforced = sources.Any(UsesScopeGuard);
            if (documented != enforced)
            {
                mismatches.Add($"{channel}: matrix says '{cell}', code {(enforced ? "runs" : "does not run")} IScopeQueryExecutionGuard ({string.Join(", ", sources)})");
            }
        }

        mismatches.ShouldBeEmpty(string.Join("\n", mismatches));
    }

    [Fact]
    public void Change_detection_statement_matches_the_scope_guard()
    {
        UsesScopeGuard(ChangeDetectionSource).ShouldBeTrue();
        var doc = RepositoryScan.ReadText(DocPath);
        doc.ShouldContain("Change detection (`/api/v1/data/.../changes/token` and `.../changes`) applies the per-scope limits");
    }

    [Fact]
    public void Named_non_ast_query_paths_exist()
    {
        foreach (var source in NonAstPathSources)
        {
            File.Exists(Path.Combine(RepositoryScan.RepoRoot, source)).ShouldBeTrue($"{source} is named in {DocPath}");
        }

        var doc = RepositoryScan.ReadText(DocPath);
        foreach (var type in new[] { "`TreeSqlCompiler`", "`ProcedureInvoker`", "`BoundedWriteSqlBuilder`", "`OlapStagingService`", "`CrossSourcePlanner`" })
        {
            doc.ShouldContain(type);
        }

        doc.ShouldNotContain("compiled by the same AST engine");
    }

    private static bool UsesScopeGuard(string relativePath) =>
        RepositoryScan.ReadText(relativePath).Contains("IScopeQueryExecutionGuard", StringComparison.Ordinal);

    private sealed record MatrixRow(string Name, IReadOnlyList<string> Cells);

    private static List<MatrixRow> MatrixRows()
    {
        var rows = new List<MatrixRow>();
        var inMatrix = false;
        foreach (var raw in RepositoryScan.ReadText(DocPath).Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("| Control |", StringComparison.Ordinal) || line.StartsWith("| Capability |", StringComparison.Ordinal))
            {
                var header = SplitRow(line).Skip(1).ToArray();
                header.ShouldBe(Channels, $"matrix header in {DocPath}");
                inMatrix = true;
                continue;
            }

            if (!line.StartsWith('|'))
            {
                inMatrix = false;
                continue;
            }

            if (!inMatrix || line.StartsWith("|---", StringComparison.Ordinal))
            {
                continue;
            }

            var cells = SplitRow(line);
            rows.Add(new MatrixRow(cells[0], cells.Skip(1).ToList()));
        }

        return rows;
    }

    // Splits a Markdown table row on pipes that are not inside a backtick span.
    private static List<string> SplitRow(string line)
    {
        var cells = new List<string>();
        var current = new System.Text.StringBuilder();
        var inCode = false;
        foreach (var c in line.Trim().Trim('|'))
        {
            if (c == '`')
            {
                inCode = !inCode;
            }

            if (c == '|' && !inCode)
            {
                cells.Add(current.ToString().Trim());
                current.Clear();
                continue;
            }

            current.Append(c);
        }

        cells.Add(current.ToString().Trim());
        return cells;
    }
}
