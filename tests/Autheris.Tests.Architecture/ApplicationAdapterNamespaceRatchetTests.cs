using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// #1858 (WP4): shrink-only ratchet banning adapter namespaces (<c>DuckDB</c>, <c>Microsoft.ML.OnnxRuntime</c>,
/// <c>Parquet</c>, <c>HotChocolate</c>) in <c>src/Autheris.Application/</c>. Uses Roslyn syntax parsing to inspect
/// both <c>using</c> directives and qualified namespace references. Both new offenders and stale baseline entries fail.
/// </summary>
public sealed class ApplicationAdapterNamespaceRatchetTests
{
    private const string BaselineFile = "application-adapter-namespaces.txt";
    private const string ApplicationPrefix = "src/Autheris.Application/";

    private static readonly string[] ForbiddenPrefixes =
    [
        "DuckDB",
        "Microsoft.ML.OnnxRuntime",
        "Parquet",
        "HotChocolate"
    ];

    [Fact]
    public void ApplicationSources_DoNotAddOrRetainStaleAdapterNamespaceReferences()
    {
        var files = RepositoryScan.ProductionFiles
            .Where(f => f.RelativePath.StartsWith(ApplicationPrefix, StringComparison.Ordinal))
            .ToList();
        files.ShouldNotBeEmpty("Scanner found no C# files under src/Autheris.Application/.");

        var measured = Scan(files).ToHashSet(StringComparer.Ordinal);
        var baseline = RepositoryScan.ReadBaseline(BaselineFile).ToHashSet(StringComparer.Ordinal);

        var problems = Evaluate(measured, baseline);
        problems.ShouldBeEmpty(
            "Autheris.Application must not add new dependencies on DuckDB, Microsoft.ML.OnnxRuntime, Parquet, or HotChocolate. " +
            "Remove stale entries from Baselines/" + BaselineFile + " when a file stops referencing them.");
    }

    [Fact]
    public void Scanner_DetectsUsingAndQualifiedReferences_AndIgnoresCommentsAndStrings()
    {
        var usingFile = new RepositoryScan.SourceFile(
            "src/Autheris.Application/A.cs",
            "using global::DuckDB.NET.Data;\npublic class A {}\n");
        var qualifiedFile = new RepositoryScan.SourceFile(
            "src/Autheris.Application/B.cs",
            "public class B { public void M() { _ = typeof(global::Parquet.Schema.ParquetSchema); } }\n");
        var nestedQualifiedFile = new RepositoryScan.SourceFile(
            "src/Autheris.Application/C.cs",
            "public class C { public HotChocolate.Language.DocumentNode? Doc { get; set; } }\n");
        var onnxFile = new RepositoryScan.SourceFile(
            "src/Autheris.Application/D.cs",
            "using Microsoft.ML.OnnxRuntime.Tensors;\npublic class D {}\n");
        var cleanFile = new RepositoryScan.SourceFile(
            "src/Autheris.Application/E.cs",
            "// using DuckDB.NET.Data;\npublic class E { public string S = \"Parquet.Net\"; }\n");
        var unrelatedPrefixFile = new RepositoryScan.SourceFile(
            "src/Autheris.Application/F.cs",
            "using ParquetExporter;\nusing HotChocolateHelper;\npublic class F {}\n");

        var found = Scan([usingFile, qualifiedFile, nestedQualifiedFile, onnxFile, cleanFile, unrelatedPrefixFile]);

        found.ShouldBe(
        [
            "src/Autheris.Application/A.cs",
            "src/Autheris.Application/B.cs",
            "src/Autheris.Application/C.cs",
            "src/Autheris.Application/D.cs"
        ]);
    }

    [Fact]
    public void Ratchet_FailsOnNewAndStaleEntries()
    {
        var measured = new HashSet<string>(StringComparer.Ordinal) { "src/Autheris.Application/A.cs" };
        var baseline = new HashSet<string>(StringComparer.Ordinal) { "src/Autheris.Application/B.cs" };

        var problems = Evaluate(measured, baseline);

        problems.ShouldContain(p => p.StartsWith("NEW src/Autheris.Application/A.cs", StringComparison.Ordinal));
        problems.ShouldContain(p => p.StartsWith("STALE src/Autheris.Application/B.cs", StringComparison.Ordinal));
        Evaluate(measured, measured).ShouldBeEmpty();
    }

    internal static List<string> Scan(IEnumerable<RepositoryScan.SourceFile> files)
    {
        var matches = new List<string>();
        foreach (var file in files)
        {
            if (ReferencesForbiddenNamespace(file.Text, file.RelativePath))
            {
                matches.Add(file.RelativePath);
            }
        }

        matches.Sort(StringComparer.Ordinal);
        return matches;
    }

    private static bool ReferencesForbiddenNamespace(string sourceText, string path)
    {
        var root = CSharpSyntaxTree.ParseText(sourceText, path: path).GetRoot();

        foreach (var usingDirective in root.DescendantNodes().OfType<UsingDirectiveSyntax>())
        {
            if (usingDirective.Name is { } name && IsForbiddenNamespace(name.ToString()))
            {
                return true;
            }
        }

        foreach (var qualified in root.DescendantNodes().OfType<QualifiedNameSyntax>())
        {
            if (qualified.Parent is QualifiedNameSyntax)
            {
                continue;
            }

            if (IsForbiddenNamespace(qualified.ToString()))
            {
                return true;
            }
        }

        foreach (var memberAccess in root.DescendantNodes().OfType<MemberAccessExpressionSyntax>())
        {
            if (memberAccess.Parent is MemberAccessExpressionSyntax)
            {
                continue;
            }

            if (IsForbiddenNamespace(memberAccess.ToString()))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsForbiddenNamespace(string rawName)
    {
        var name = rawName.Replace(" ", string.Empty, StringComparison.Ordinal);
        if (name.StartsWith("global::", StringComparison.Ordinal))
        {
            name = name["global::".Length..];
        }

        foreach (var prefix in ForbiddenPrefixes)
        {
            if (string.Equals(name, prefix, StringComparison.Ordinal) ||
                name.StartsWith(prefix + ".", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static List<string> Evaluate(IReadOnlySet<string> measured, IReadOnlySet<string> baseline)
    {
        var problems = new List<string>();
        foreach (var added in measured.Except(baseline, StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            problems.Add($"NEW {added}");
        }

        foreach (var stale in baseline.Except(measured, StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            problems.Add($"STALE {stale}");
        }

        return problems;
    }
}
