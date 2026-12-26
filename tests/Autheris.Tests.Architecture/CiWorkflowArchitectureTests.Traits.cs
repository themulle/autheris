using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>Reads the category traits of the test projects that the pull request filter selects from.</summary>
public sealed partial class CiWorkflowArchitectureTests
{
    /// <summary>The categories of the integration, unit and module test projects, which one filter of ci.yml selects from.</summary>
    private static readonly Lazy<(Dictionary<string, HashSet<string>> Classes, Dictionary<string, HashSet<string>> Methods)> PullRequestSuiteTraits = new(static () =>
    {
        var moduleTests = Directory.GetDirectories(Path.Combine(RepositoryScan.RepoRoot, "modules"), "*.Tests").Select(static d => $"modules/{Path.GetFileName(d)}").ToList();
        moduleTests.Count.ShouldBeGreaterThan(3, "expected the test projects of the modules");
        var all = (Classes: new Dictionary<string, HashSet<string>>(StringComparer.Ordinal), Methods: new Dictionary<string, HashSet<string>>(StringComparer.Ordinal));
        foreach (var project in moduleTests.Prepend("tests/Autheris.Tests.Unit").Prepend("tests/Autheris.Tests.Integration"))
        {
            var (classes, methods) = ScanTraits(project);
            classes.ShouldNotBeEmpty($"no test class found in {project}");
            foreach (var (name, categories) in classes) all.Classes[name] = categories;
            foreach (var (name, categories) in methods) all.Methods[name] = categories;
        }

        all.Classes.ShouldContainKey("Autheris.Tests.Unit.Security.CatalogSearchMetamorphicTests");
        return all;
    });

    private static (Dictionary<string, HashSet<string>> Classes, Dictionary<string, HashSet<string>> Methods) ScanIntegrationTraits() =>
        ScanTraits("tests/Autheris.Tests.Integration");

    private static (Dictionary<string, HashSet<string>> Classes, Dictionary<string, HashSet<string>> Methods) ScanTraits(string project)
    {
        var rawClasses = new Dictionary<string, (string Namespace, bool IsAbstract, string? BaseName, HashSet<string> Categories, Dictionary<string, HashSet<string>> Methods)>(StringComparer.Ordinal);
        var byShortName = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (var relPath in RepositoryScan.EnumerateFiles(project, "*.cs"))
        {
            string source = RepositoryScan.ReadText(relPath);
            var root = CSharpSyntaxTree.ParseText(source).GetRoot();
            foreach (var cls in root.DescendantNodes().OfType<ClassDeclarationSyntax>())
            {
                string ns = cls.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().FirstOrDefault()?.Name.ToString() ?? Path.GetFileName(project);
                string fullName = $"{ns}.{cls.Identifier.Text}";
                bool isAbstract = cls.Modifiers.Any(m => m.IsKind(SyntaxKind.AbstractKeyword));
                string? baseName = cls.BaseList?.Types
                    .Select(t => t.Type.ToString())
                    .FirstOrDefault(n => !n.StartsWith("IClassFixture", StringComparison.Ordinal) &&
                                         !n.StartsWith("IAsyncLifetime", StringComparison.Ordinal) &&
                                         !n.StartsWith("IDisposable", StringComparison.Ordinal));

                if (!rawClasses.TryGetValue(fullName, out var entry))
                {
                    entry = (ns, isAbstract, baseName, new HashSet<string>(StringComparer.Ordinal), new Dictionary<string, HashSet<string>>(StringComparer.Ordinal));
                }
                else
                {
                    entry = (ns, entry.IsAbstract || isAbstract, entry.BaseName ?? baseName, entry.Categories, entry.Methods);
                }

                foreach (var cat in ExtractCategories(cls.AttributeLists))
                {
                    entry.Categories.Add(cat);
                }

                foreach (var method in cls.Members.OfType<MethodDeclarationSyntax>())
                {
                    if (!IsTestMethod(method.AttributeLists)) continue;
                    if (!entry.Methods.TryGetValue(method.Identifier.Text, out var mCats))
                    {
                        mCats = new HashSet<string>(StringComparer.Ordinal);
                        entry.Methods[method.Identifier.Text] = mCats;
                    }

                    foreach (var cat in ExtractCategories(method.AttributeLists))
                    {
                        mCats.Add(cat);
                    }
                }

                rawClasses[fullName] = entry;
                byShortName[cls.Identifier.Text] = fullName;
            }
        }

        var classes = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var methods = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);

        foreach (var (fullName, info) in rawClasses)
        {
            if (info.IsAbstract) continue;

            var effectiveClassCats = new HashSet<string>(info.Categories, StringComparer.Ordinal);
            var allMethods = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            foreach (var (mName, mCats) in info.Methods)
            {
                allMethods[mName] = new HashSet<string>(mCats, StringComparer.Ordinal);
            }

            string? curBase = info.BaseName;
            while (curBase is not null)
            {
                string? resolvedBase = rawClasses.ContainsKey(curBase) ? curBase : (byShortName.TryGetValue(curBase, out var b) ? b : null);
                if (resolvedBase is null || !rawClasses.TryGetValue(resolvedBase, out var baseInfo)) break;

                foreach (var c in baseInfo.Categories) effectiveClassCats.Add(c);
                foreach (var (mName, mCats) in baseInfo.Methods)
                {
                    if (!allMethods.TryGetValue(mName, out var targetCats))
                    {
                        targetCats = new HashSet<string>(StringComparer.Ordinal);
                        allMethods[mName] = targetCats;
                    }

                    foreach (var c in mCats) targetCats.Add(c);
                }

                curBase = baseInfo.BaseName;
            }

            if (allMethods.Count == 0 && effectiveClassCats.Count == 0) continue;

            classes[fullName] = effectiveClassCats;
            foreach (var (mName, mCats) in allMethods)
            {
                var combined = new HashSet<string>(effectiveClassCats, StringComparer.Ordinal);
                foreach (var c in mCats) combined.Add(c);
                methods[$"{fullName}.{mName}"] = combined;
            }
        }

        return (classes, methods);
    }
}
