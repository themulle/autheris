namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Shouldly;
using Xunit;

/// <summary>
/// Tracks raw <c>DatabaseDialect.&lt;Member&gt;</c> references in <c>src/Autheris.Application/</c>
/// outside <c>Sql/Dialects/</c> using Roslyn syntax analysis. Enforces a shrink-only baseline so
/// dialect-specific branching does not leak out of the dialect abstraction layer.
/// </summary>
public sealed class DialectBranchRatchetTests
{
    private const string Baseline = "dialect-branch-counts.txt";
    private const string ApplicationPrefix = "src/Autheris.Application/";
    private const string DialectsFolderPrefix = "src/Autheris.Application/Sql/Dialects/";

    internal static int CountRawDialectBranches(string sourceText)
    {
        var tree = CSharpSyntaxTree.ParseText(sourceText);
        var root = tree.GetRoot();
        var count = 0;

        foreach (var memberAccess in root.DescendantNodes().OfType<MemberAccessExpressionSyntax>())
        {
            if (IsDatabaseDialectReference(memberAccess.Expression))
            {
                count++;
            }
        }

        return count;
    }

    private static bool IsDatabaseDialectReference(ExpressionSyntax expression) =>
        expression switch
        {
            IdentifierNameSyntax id => string.Equals(id.Identifier.ValueText, "DatabaseDialect", StringComparison.Ordinal),
            MemberAccessExpressionSyntax ma => string.Equals(ma.Name.Identifier.ValueText, "DatabaseDialect", StringComparison.Ordinal),
            QualifiedNameSyntax qn => string.Equals(qn.Right.Identifier.ValueText, "DatabaseDialect", StringComparison.Ordinal),
            _ => false
        };

    [Fact]
    public void Raw_dialect_branch_counts_in_application_do_not_grow()
    {
        var measured = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var file in RepositoryScan.ProductionFiles)
        {
            if (!file.RelativePath.StartsWith(ApplicationPrefix, StringComparison.Ordinal) ||
                file.RelativePath.StartsWith(DialectsFolderPrefix, StringComparison.Ordinal))
            {
                continue;
            }

            var count = CountRawDialectBranches(file.Text);
            if (count > 0)
            {
                measured[file.RelativePath] = count;
            }
        }

        var baseline = RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(Baseline));
        var grownOrNew = measured
            .Where(m => !baseline.TryGetValue(m.Key, out var ceiling) || m.Value > ceiling)
            .OrderBy(m => m.Key, StringComparer.Ordinal)
            .Select(m => $"{m.Key}|{m.Value}")
            .ToList();
        var stale = baseline
            .Where(b => !measured.TryGetValue(b.Key, out var n) || n < b.Value)
            .OrderBy(b => b.Key, StringComparer.Ordinal)
            .Select(b => $"{b.Key}: baseline={b.Value}, actual={(measured.TryGetValue(b.Key, out var n) ? n : 0)}")
            .ToList();

        grownOrNew.ShouldBeEmpty(
            "Move dialect-specific branching into src/Autheris.Application/Sql/Dialects/ instead of adding raw DatabaseDialect.<Member> references:" +
            Environment.NewLine + string.Join(Environment.NewLine, grownOrNew));
        stale.ShouldBeEmpty(
            "Lower or remove these stale entries from Baselines/" + Baseline + " (the ratchet only shrinks):" +
            Environment.NewLine + string.Join(Environment.NewLine, stale));
    }

    [Theory]
    [InlineData("var x = DatabaseDialect.PostgreSql;", 1)]
    [InlineData("var x = Autheris.Domain.Common.DatabaseDialect.Oracle;", 1)]
    [InlineData("switch (d) { case DatabaseDialect.SqlServer: break; case DatabaseDialect.MySql: break; }", 2)]
    [InlineData("// DatabaseDialect.SqlServer\nvar s = \"DatabaseDialect.PostgreSql\";", 0)]
    public void Roslyn_scanner_counts_raw_dialect_member_accesses_only(string code, int expected) =>
        CountRawDialectBranches(code).ShouldBe(expected);

    private static readonly string[] ForbiddenTreeCompilerJsonFragments =
    [
        "jsonb_agg(",
        "jsonb_build_object(",
        "FOR JSON PATH",
        "named_struct(",
        "collect_list(",
        "coalesce(to_json("
    ];

    [Fact]
    public void TreeSqlCompiler_contains_no_raw_dialect_json_aggregate_sql_literals()
    {
        var treeFiles = RepositoryScan.ProductionFiles
            .Where(f => f.RelativePath.StartsWith("src/Autheris.Application/Sql/Tree/TreeSqlCompiler", StringComparison.Ordinal) &&
                        f.RelativePath.EndsWith(".cs", StringComparison.Ordinal))
            .ToList();

        treeFiles.ShouldNotBeEmpty();

        var violations = new List<string>();
        foreach (var file in treeFiles)
        {
            var tree = CSharpSyntaxTree.ParseText(file.Text);
            var root = tree.GetRoot();
            var stringTokens = root.DescendantTokens()
                .Where(t => t.IsKind(SyntaxKind.StringLiteralToken) ||
                            t.IsKind(SyntaxKind.InterpolatedStringTextToken) ||
                            t.IsKind(SyntaxKind.MultiLineRawStringLiteralToken) ||
                            t.IsKind(SyntaxKind.SingleLineRawStringLiteralToken));

            foreach (var token in stringTokens)
            {
                var value = token.ValueText;
                foreach (var fragment in ForbiddenTreeCompilerJsonFragments)
                {
                    if (value.Contains(fragment, StringComparison.OrdinalIgnoreCase))
                    {
                        var line = token.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
                        violations.Add($"{file.RelativePath}:{line}: contains '{fragment}'");
                    }
                }
            }
        }

        violations.ShouldBeEmpty(
            "Route dialect-specific JSON object/aggregate SQL emission through TrinoSqlEngine.Ast.Generators:" +
            Environment.NewLine + string.Join(Environment.NewLine, violations));
    }
}
