using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// #1858 (ARCH-LAYER-5): the per-file ratchet (<see cref="SourceSizeRatchetArchitectureTests"/>) is met by splitting a type into
/// partial files. These ratchets measure what the split hides:
/// <list type="bullet">
/// <item>Type size: the lines of every declaration of a type summed across its partial files (nested types count in their own entry
/// and in the enclosing type). Types over <see cref="MaxTypeLines"/> are listed in Baselines/type-size-ceilings.txt.</item>
/// <item>Method size: the lines of a method, constructor, operator or accessor declaration including its signature. Members over
/// <see cref="MaxMethodLines"/> are listed in Baselines/method-size-ceilings.txt.</item>
/// </list>
/// Both cover src/ and the in-tree modules. Ceilings may only fall: an entry that grows or a new oversized entry fails; an entry that
/// shrinks or disappears is a hint to lower or remove it.
/// </summary>
public sealed class TypeAndMethodSizeRatchetArchitectureTests(Xunit.Abstractions.ITestOutputHelper output)
{
    internal const int MaxTypeLines = 1500;
    internal const int MaxMethodLines = 150;

    private static readonly Lazy<Measurement> Measured = new(() => Measure(ProductionSources()));

    [Fact]
    public void Types_StayWithinCeiling()
    {
        var (problems, hints) = Evaluate(Measured.Value.Types, Baseline("type-size-ceilings.txt"), MaxTypeLines);
        Report(hints);
        problems.ShouldBeEmpty($"Types over {MaxTypeLines} lines (summed across partial files) must not appear or grow; split them by responsibility.");
    }

    [Fact]
    public void Methods_StayWithinCeiling()
    {
        var (problems, hints) = Evaluate(Measured.Value.Methods, Baseline("method-size-ceilings.txt"), MaxMethodLines);
        Report(hints);
        problems.ShouldBeEmpty($"Methods over {MaxMethodLines} lines must not appear or grow; extract steps into named methods.");
    }

    [Fact]
    public void Scanner_SumsPartialsAndMeasuresMembers()
    {
        var first = "namespace N;\npublic partial class C\n{\n    public void M()\n    {\n        var a = 1;\n    }\n}\n";
        var second = "namespace N;\npublic partial class C\n{\n    public int P { get { return 1; } }\n    public C(int x) { }\n}\n";
        var nested = "namespace N\n{\n    public class Outer\n    {\n        private sealed class Inner\n        {\n        }\n    }\n}\n";

        var measured = Measure([new("src/A.cs", first), new("src/B.cs", second), new("src/C.cs", nested)]);

        measured.Types["N.C"].ShouldBe(7 + 5);
        measured.Types["N.Outer"].ShouldBe(6);
        measured.Types["N.Outer.Inner"].ShouldBe(3);
        measured.Methods["N.C.M()"].ShouldBe(4);
        measured.Methods["N.C..ctor(int)"].ShouldBe(1);
        measured.Methods["N.C.P.get"].ShouldBe(1);
    }

    [Fact]
    public void Scanner_KeysOverloadsByParameterTypes()
    {
        var source = "namespace N;\nclass C\n{\n    void M(int a) { }\n    void M(string a, global::System.Int32 b) { }\n}\n";

        var measured = Measure([new("src/A.cs", source)]);

        measured.Methods.Keys.Order(StringComparer.Ordinal).ShouldBe(["N.C.M(int)", "N.C.M(string,global::System.Int32)"]);
    }

    [Fact]
    public void Ratchet_FailsOnNewAndGrown_HintsOnShrinkAndRemoval()
    {
        var measured = new Dictionary<string, int>(StringComparer.Ordinal) { ["T"] = 11, ["Small"] = 3 };

        Evaluate(measured, new Dictionary<string, int>(), 10).Problems.ShouldContain(p => p.StartsWith("NEW T"));
        Evaluate(measured, new Dictionary<string, int> { ["T"] = 10 }, 10).Problems.ShouldContain(p => p.StartsWith("GROWN T"));
        Evaluate(measured, new Dictionary<string, int> { ["T"] = 11 }, 10).Problems.ShouldBeEmpty();

        var shrunk = Evaluate(measured, new Dictionary<string, int> { ["T"] = 20, ["Small"] = 12, ["Gone"] = 12 }, 10);
        shrunk.Problems.ShouldBeEmpty();
        shrunk.Hints.Count.ShouldBe(3);
    }

    internal sealed record Measurement(Dictionary<string, int> Types, Dictionary<string, int> Methods);

    internal static Measurement Measure(IEnumerable<RepositoryScan.SourceFile> files)
    {
        var types = new Dictionary<string, int>(StringComparer.Ordinal);
        var methods = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var file in files)
        {
            var root = CSharpSyntaxTree.ParseText(file.Text, path: file.RelativePath).GetRoot();
            foreach (var type in root.DescendantNodes().OfType<BaseTypeDeclarationSyntax>())
            {
                var name = TypeName(type);
                types[name] = types.GetValueOrDefault(name) + Lines(type);
            }

            foreach (var member in root.DescendantNodes().Where(n => n is BaseMethodDeclarationSyntax or AccessorDeclarationSyntax))
            {
                if (member.Ancestors().OfType<BaseTypeDeclarationSyntax>().FirstOrDefault() is not { } owner)
                {
                    continue;
                }

                var key = TypeName(owner) + "." + MemberName(member);
                // identical keys (e.g. #if branches) keep the larger one
                methods[key] = Math.Max(methods.GetValueOrDefault(key), Lines(member));
            }
        }

        return new Measurement(types, methods);
    }

    private static int Lines(SyntaxNode node)
    {
        var span = node.GetLocation().GetLineSpan();
        return span.EndLinePosition.Line - span.StartLinePosition.Line + 1;
    }

    private static string TypeName(BaseTypeDeclarationSyntax type)
    {
        var parts = new List<string>();
        for (SyntaxNode? node = type; node is not null; node = node.Parent)
        {
            switch (node)
            {
                case BaseTypeDeclarationSyntax declaration:
                    var arity = declaration is TypeDeclarationSyntax { TypeParameterList: { } list } ? "`" + list.Parameters.Count : string.Empty;
                    parts.Add(declaration.Identifier.ValueText + arity);
                    break;
                case BaseNamespaceDeclarationSyntax ns:
                    parts.Add(ns.Name.ToString());
                    break;
            }
        }

        parts.Reverse();
        return string.Join(".", parts);
    }

    private static string MemberName(SyntaxNode member) => member switch
    {
        MethodDeclarationSyntax m => m.Identifier.ValueText + Arity(m.TypeParameterList) + Parameters(m.ParameterList),
        ConstructorDeclarationSyntax c => (c.Modifiers.Any(SyntaxKind.StaticKeyword) ? ".cctor" : ".ctor") + Parameters(c.ParameterList),
        DestructorDeclarationSyntax => "Finalize()",
        OperatorDeclarationSyntax o => "op_" + o.OperatorToken.ValueText + Parameters(o.ParameterList),
        ConversionOperatorDeclarationSyntax v => "op_" + v.ImplicitOrExplicitKeyword.ValueText + "_" + v.Type + Parameters(v.ParameterList),
        AccessorDeclarationSyntax a => AccessorOwner(a) + "." + a.Keyword.ValueText,
        _ => member.Kind().ToString()
    };

    private static string AccessorOwner(AccessorDeclarationSyntax accessor) => accessor.Parent?.Parent switch
    {
        PropertyDeclarationSyntax p => p.Identifier.ValueText,
        EventDeclarationSyntax e => e.Identifier.ValueText,
        IndexerDeclarationSyntax i => "this" + Parameters(i.ParameterList),
        _ => "?"
    };

    private static string Arity(TypeParameterListSyntax? list) => list is null ? string.Empty : "``" + list.Parameters.Count;

    private static string Parameters(BaseParameterListSyntax list) =>
        "(" + string.Join(",", list.Parameters.Select(p => p.Type?.ToString().Replace(" ", string.Empty, StringComparison.Ordinal) ?? "?")) + ")";

    private static (List<string> Problems, List<string> Hints) Evaluate(IReadOnlyDictionary<string, int> measured, IReadOnlyDictionary<string, int> baseline, int limit)
    {
        var problems = new List<string>();
        var hints = new List<string>();
        foreach (var (key, lines) in measured.OrderBy(m => m.Key, StringComparer.Ordinal))
        {
            if (!baseline.TryGetValue(key, out var ceiling))
            {
                if (lines > limit)
                {
                    problems.Add($"NEW {key}: {lines} lines (limit {limit})");
                }
            }
            else if (lines > ceiling)
            {
                problems.Add($"GROWN {key}: {lines} lines > ceiling {ceiling}");
            }
            else if (lines <= limit)
            {
                hints.Add($"{key}: now {lines} lines (within limit {limit}); remove the entry");
            }
            else if (lines < ceiling)
            {
                hints.Add($"{key}: {lines} lines < ceiling {ceiling}; lower the ceiling");
            }
        }

        foreach (var key in baseline.Keys.Where(k => !measured.ContainsKey(k)).Order(StringComparer.Ordinal))
        {
            hints.Add($"{key}: no longer exists; remove the entry");
        }

        return (problems, hints);
    }

    private void Report(IEnumerable<string> hints)
    {
        foreach (var hint in hints)
        {
            output.WriteLine("HINT (not a failure): " + hint);
        }
    }

    private static Dictionary<string, int> Baseline(string file) => RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(file));

    private static IEnumerable<RepositoryScan.SourceFile> ProductionSources() =>
        RepositoryScan.ProductionFiles.Concat(
            RepositoryScan.EnumerateFiles("modules", "*.cs")
                .Where(p => !p.Contains(".Tests/", StringComparison.Ordinal))
                .Select(p => new RepositoryScan.SourceFile(p, RepositoryScan.ReadText(p))));
}
