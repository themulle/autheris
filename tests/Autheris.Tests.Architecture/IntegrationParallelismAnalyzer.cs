namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

/// <summary>
/// Roslyn model of the integration test project used by the collection-parallelism ratchet (#1695). Every type is
/// reduced to a comment- and string-free token text so token checks cannot be fooled by comments or messages.
/// </summary>
internal static class IntegrationParallelismAnalyzer
{
    public const string SerialCollectionName = "SerialIntegration";
    public const string ParallelPrefix = "Parallel.";

    public static readonly string[] HostTokens =
    [
        "WebApplicationFactory", "WithWebHostBuilder", "CreateClient(", "IntegrationHost", "HostFixture", "TestServer",
        "Host.CreateDefaultBuilder", "Host.CreateApplicationBuilder", "WebApplication.CreateBuilder", "new HostBuilder", "WebHost.",
    ];

    /// <summary>Process-global mutators and listeners (also scanned as plain tokens in parallel lanes).</summary>
    public static readonly string[] GlobalTokens =
    [
        "ClearAllPools", "Stopwatch", "Environment.SetEnvironmentVariable", "AppContext.SetSwitch", "IndividualGrantLimits.",
        "ActivityListener", "MeterListener", "CultureInfo.", "Directory.SetCurrentDirectory", "UseUrls", "UseKestrel",
        "TcpListener", "HttpListener",
    ];

    /// <summary>Production ambient statics: allowed in the default or isolated lane, never in a parallel lane.</summary>
    public static readonly string[] AmbientTokens =
    [
        "new UsageAggregator", "new UsageRecorder", "UsageRequestScope.DefaultAggregator", "DefaultAggregator",
        "new CatalogGraphQlTypeModule", "CatalogGraphQlTypeModule.CurrentLookup", "CurrentLookup",
        "CatalogRelationRegistry.Current", "DataSourceTransportGate.Current",
    ];

    /// <summary>Hard mutators: a class containing one must carry the serial (run-alone) collection.</summary>
    public static readonly Regex[] MutatorPatterns =
    [
        new(@"Environment\.SetEnvironmentVariable"), new(@"AppContext\.SetSwitch"),
        new(@"IndividualGrantLimits\.(Configure|Reset)"), new(@"IndividualGrantLimits\.Current=(?!=)"),
        new(@"new ActivityListener"), new(@"AddActivityListener"), new(@"new MeterListener"),
        new(@"CultureInfo\.\w*Culture=(?!=)"), new(@"Directory\.SetCurrentDirectory"),
    ];

    public enum Lane { Default, Isolated, Parallel, Unlisted }

    public sealed class TypeInfo
    {
        public required string Name { get; init; }

        public required string Fqn { get; init; }

        public bool IsAbstract { get; set; }

        public bool IsIntegrationTest { get; init; }

        public bool IsNested { get; init; }

        public StringBuilder Text { get; } = new();

        public HashSet<string> Identifiers { get; } = new(StringComparer.Ordinal);

        public List<string> BaseNames { get; } = [];

        public List<string> FixtureNames { get; } = [];

        public string? CollectionName { get; set; }

        public string? DefinitionName { get; set; }

        public bool DefinitionDisablesParallelization { get; set; }
    }

    public sealed class Model
    {
        public Dictionary<string, TypeInfo> ByFqn { get; } = new(StringComparer.Ordinal);

        public ILookup<string, TypeInfo> ByName => ByFqn.Values.ToLookup(t => t.Name, StringComparer.Ordinal);

        public IEnumerable<TypeInfo> TestTypes => ByFqn.Values.Where(t => t.IsIntegrationTest);

        public Dictionary<string, TypeInfo> Definitions =>
            ByFqn.Values.Where(t => t.DefinitionName is not null).GroupBy(t => t.DefinitionName!).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
    }

    public sealed record Baseline(HashSet<string> Collections, HashSet<string> Classes, HashSet<string> HelperOk, HashSet<string> AmbientAware, List<string> Problems)
    {
        public static Baseline Parse(IEnumerable<string> lines)
        {
            var b = new Baseline(new(StringComparer.Ordinal), new(StringComparer.Ordinal), new(StringComparer.Ordinal), new(StringComparer.Ordinal), []);
            foreach (var line in lines)
            {
                var idx = line.IndexOf(':', StringComparison.Ordinal);
                var kind = idx < 0 ? string.Empty : line[..idx];
                var value = idx < 0 ? string.Empty : line[(idx + 1)..];
                var set = kind switch
                {
                    "collection" => b.Collections,
                    "class" => b.Classes,
                    "helper-ok" => b.HelperOk,
                    "ambient-aware" => b.AmbientAware,
                    _ => null,
                };
                if (set is null || value.Length == 0)
                {
                    b.Problems.Add("unparsable baseline line: " + line);
                }
                else if (!set.Add(value))
                {
                    b.Problems.Add("duplicate baseline line: " + line);
                }
            }

            return b;
        }
    }

    public static Model Parse(IEnumerable<(string Path, string Text)> files, Func<string, bool> isIntegrationTestPath)
    {
        var model = new Model();
        foreach (var (path, text) in files)
        {
            var root = CSharpSyntaxTree.ParseText(text).GetRoot();
            var isTest = isIntegrationTestPath(path);
            foreach (var decl in root.DescendantNodes().OfType<TypeDeclarationSyntax>())
            {
                var fqn = FullName(decl);
                if (!model.ByFqn.TryGetValue(fqn, out var info))
                {
                    info = new TypeInfo { Name = decl.Identifier.Text, Fqn = fqn, IsIntegrationTest = isTest, IsNested = decl.Parent is TypeDeclarationSyntax };
                    model.ByFqn[fqn] = info;
                }

                Fill(info, decl);
            }
        }

        ResolveRefs(model);
        return model;
    }

    public static string FullName(TypeDeclarationSyntax decl)
    {
        var parts = new List<string> { decl.Identifier.Text };
        for (var n = decl.Parent; n is not null; n = n.Parent)
        {
            switch (n)
            {
                case BaseNamespaceDeclarationSyntax ns:
                    parts.Add(ns.Name.ToString());
                    break;
                case TypeDeclarationSyntax outer:
                    parts.Add(outer.Identifier.Text);
                    break;
            }
        }

        parts.Reverse();
        return string.Join('.', parts);
    }

    private static void Fill(TypeInfo info, TypeDeclarationSyntax decl)
    {
        if (decl.Modifiers.Any(m => m.IsKind(SyntaxKind.AbstractKeyword)))
        {
            info.IsAbstract = true;
        }

        info.Text.Append(Normalize(decl)).Append('\n');
        foreach (var id in decl.DescendantTokens().Where(t => t.IsKind(SyntaxKind.IdentifierToken)))
        {
            info.Identifiers.Add(id.Text);
        }

        if (decl.BaseList is not null)
        {
            foreach (var bt in decl.BaseList.Types.Select(t => t.Type))
            {
                var name = LastName(bt, out var typeArg);
                info.BaseNames.Add(name);
                if (typeArg is not null && name is "IClassFixture" or "ICollectionFixture")
                {
                    info.FixtureNames.Add(typeArg);
                }
            }
        }

        var constName = decl.Members.OfType<FieldDeclarationSyntax>()
            .Where(f => f.Modifiers.Any(m => m.IsKind(SyntaxKind.ConstKeyword)))
            .SelectMany(f => f.Declaration.Variables)
            .Where(v => v.Identifier.Text == "Name")
            .Select(v => (v.Initializer?.Value as LiteralExpressionSyntax)?.Token.ValueText)
            .FirstOrDefault();

        foreach (var attr in decl.AttributeLists.SelectMany(l => l.Attributes))
        {
            var attrName = attr.Name.ToString();
            var args = attr.ArgumentList?.Arguments ?? default;
            if (attrName is "Collection" or "CollectionAttribute" && args.Count > 0)
            {
                info.CollectionName = ResolveCollectionArg(args[0].Expression, constName);
            }
            else if (attrName is "CollectionDefinition" or "CollectionDefinitionAttribute")
            {
                info.DefinitionName = args.Count > 0 ? ResolveCollectionArg(args[0].Expression, constName) : constName;
                info.DefinitionDisablesParallelization = args.Any(a =>
                    a.NameEquals?.Name.Identifier.Text == "DisableParallelization" && a.Expression.IsKind(SyntaxKind.TrueLiteralExpression));
            }
        }
    }

    /// <summary>Literal, or <c>Type.Name</c> (resolved by a "ref:Type" marker finished in <see cref="ResolveRefs"/>).</summary>
    private static string? ResolveCollectionArg(ExpressionSyntax expr, string? ownConst) => expr switch
    {
        LiteralExpressionSyntax lit => lit.Token.ValueText,
        IdentifierNameSyntax { Identifier.Text: "Name" } => ownConst,
        MemberAccessExpressionSyntax { Name.Identifier.Text: "Name" } m => "ref:" + m.Expression,
        _ => "unresolved:" + expr,
    };

    /// <summary>Replaces <c>ref:Type</c> collection names with the referenced definition's name.</summary>
    public static void ResolveRefs(Model model)
    {
        var byName = model.ByName;
        foreach (var t in model.ByFqn.Values.Where(t => t.CollectionName?.StartsWith("ref:", StringComparison.Ordinal) == true))
        {
            var target = t.CollectionName![4..];
            t.CollectionName = byName[target].Select(x => x.DefinitionName).FirstOrDefault(n => n is not null) ?? "unresolved:" + target;
        }
    }

    private static string LastName(TypeSyntax type, out string? firstTypeArg)
    {
        firstTypeArg = null;
        switch (type)
        {
            case GenericNameSyntax g:
                firstTypeArg = g.TypeArgumentList.Arguments.Count > 0 ? LastName(g.TypeArgumentList.Arguments[0], out _) : null;
                return g.Identifier.Text;
            case QualifiedNameSyntax q:
                return LastName(q.Right, out firstTypeArg);
            case SimpleNameSyntax s:
                return s.Identifier.Text;
            default:
                return type.ToString();
        }
    }

    /// <summary>Token text without comments, string contents and whitespace (a single space only between two word tokens).</summary>
    public static string Normalize(SyntaxNode node)
    {
        var sb = new StringBuilder();
        foreach (var token in node.DescendantTokens())
        {
            var text = token.Kind() switch
            {
                SyntaxKind.StringLiteralToken or SyntaxKind.InterpolatedStringTextToken or SyntaxKind.SingleLineRawStringLiteralToken
                    or SyntaxKind.MultiLineRawStringLiteralToken or SyntaxKind.Utf8StringLiteralToken => "\"\"",
                _ => token.Text,
            };
            if (sb.Length > 0 && IsWord(sb[^1]) && text.Length > 0 && IsWord(text[0]))
            {
                sb.Append(' ');
            }

            sb.Append(text);
        }

        return sb.ToString();

        static bool IsWord(char c) => char.IsLetterOrDigit(c) || c == '_';
    }

    public static Lane LaneOf(TypeInfo type, Model model, Baseline baseline)
    {
        var name = type.CollectionName;
        if (name is null)
        {
            return Lane.Default;
        }

        if (name == SerialCollectionName)
        {
            return Lane.Isolated;
        }

        if (model.Definitions.TryGetValue(name, out var def))
        {
            return def.DefinitionDisablesParallelization ? Lane.Isolated
                : baseline.Collections.Contains(name) ? Lane.Parallel : Lane.Unlisted;
        }

        return name.StartsWith(ParallelPrefix, StringComparison.Ordinal) || baseline.Collections.Contains(name) ? Lane.Parallel : Lane.Unlisted;
    }

    // ---- facts -----------------------------------------------------------------------------------------------

    public static List<string> CollectionDefinitionProblems(Model model, Baseline baseline)
    {
        var problems = new List<string>();
        var used = new Dictionary<string, bool>(StringComparer.Ordinal); // name -> disables parallelization
        foreach (var d in model.ByFqn.Values.Where(t => t.DefinitionName is not null))
        {
            used[d.DefinitionName!] = d.DefinitionDisablesParallelization;
            if (d.DefinitionName!.StartsWith(ParallelPrefix, StringComparison.Ordinal))
            {
                problems.Add($"{d.Fqn}: Parallel.* collection names are reserved for per-class opt-ins and must not be defined");
            }
        }

        foreach (var t in model.TestTypes.Where(t => t.CollectionName is not null && !used.ContainsKey(t.CollectionName)
                     && !t.CollectionName.StartsWith(ParallelPrefix, StringComparison.Ordinal)))
        {
            used[t.CollectionName!] = false;
            problems.Add($"{t.Fqn}: collection '{t.CollectionName}' has no [CollectionDefinition] (unresolved or implicit collections run in parallel)");
        }

        foreach (var (name, disables) in used)
        {
            var listed = baseline.Collections.Contains(name);
            if (!disables && !listed && !problems.Any(p => p.Contains($"'{name}'", StringComparison.Ordinal)))
            {
                problems.Add($"collection '{name}' neither sets DisableParallelization = true nor is allow-listed (collection:{name})");
            }

            if (disables && listed)
            {
                problems.Add($"collection '{name}' is allow-listed but also DisableParallelization = true (stale entry)");
            }
        }

        problems.AddRange(baseline.Collections.Where(c => !used.ContainsKey(c)).Select(c => $"stale allow-list entry collection:{c}"));
        return problems;
    }

    public static List<string> OptInProblems(Model model, Baseline baseline)
    {
        var problems = new List<string>();
        var optIns = model.TestTypes.Where(t => t.CollectionName?.StartsWith(ParallelPrefix, StringComparison.Ordinal) == true).ToList();
        foreach (var t in optIns)
        {
            if (t.CollectionName != ParallelPrefix + t.Name)
            {
                problems.Add($"{t.Fqn}: opt-in collection '{t.CollectionName}' must be exactly \"{ParallelPrefix}{t.Name}\"");
            }

            if (!baseline.Classes.Contains(t.Fqn))
            {
                problems.Add($"{t.Fqn}: parallel opt-in is not allow-listed (class:{t.Fqn}); additions need Phase 3 sign-off");
            }
        }

        problems.AddRange(baseline.Classes.Where(c => optIns.All(t => t.Fqn != c)).Select(c => $"stale allow-list entry class:{c}"));
        return problems;
    }

    /// <summary>The class, its project-local base classes and its fixture types (with their bases).</summary>
    public static List<TypeInfo> Scope(TypeInfo type, Model model, bool includeFixtures)
    {
        var byName = model.ByName;
        var result = new List<TypeInfo>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var queue = new Queue<TypeInfo>();
        queue.Enqueue(type);
        while (queue.Count > 0)
        {
            var t = queue.Dequeue();
            if (!seen.Add(t.Fqn))
            {
                continue;
            }

            result.Add(t);
            foreach (var b in t.BaseNames)
            {
                foreach (var bt in byName[b])
                {
                    queue.Enqueue(bt);
                }
            }

            if (includeFixtures)
            {
                foreach (var f in t.FixtureNames)
                {
                    foreach (var ft in byName[f])
                    {
                        queue.Enqueue(ft);
                    }
                }
            }
        }

        if (includeFixtures && type.CollectionName is not null && model.Definitions.TryGetValue(type.CollectionName, out var def))
        {
            foreach (var t in Scope(def, model, true).Where(x => seen.Add(x.Fqn)))
            {
                result.Add(t);
            }
        }

        return result;
    }

    private static bool Exempt(TypeInfo scoped, string token, TypeInfo owner, Baseline baseline) =>
        (token == "ClearAllPools" && scoped.Name == "GovernancePostgresFixture")
        || (Array.IndexOf(AmbientTokens, token) >= 0 && baseline.AmbientAware.Contains(owner.Fqn));

    private static IEnumerable<string> Hits(TypeInfo scoped, IEnumerable<string> tokens)
    {
        var text = scoped.Text.ToString();
        return tokens.Where(tok => text.Contains(tok, StringComparison.Ordinal));
    }

    public static List<TypeInfo> ParallelClasses(Model model, Baseline baseline) =>
        model.TestTypes.Where(t => LaneOf(t, model, baseline) == Lane.Parallel).ToList();

    public static List<string> TokenProblems(Model model, Baseline baseline, IEnumerable<string> tokens)
    {
        var problems = new List<string>();
        var tokenList = tokens.ToArray();
        foreach (var cls in ParallelClasses(model, baseline))
        {
            foreach (var scoped in Scope(cls, model, includeFixtures: true))
            {
                foreach (var hit in Hits(scoped, tokenList).Where(h => !Exempt(scoped, h, cls, baseline)))
                {
                    problems.Add($"{cls.Fqn} (parallel lane) reaches '{hit}' via {scoped.Fqn}");
                }
            }
        }

        return problems;
    }

    public static List<string> MutatorProblems(Model model)
    {
        var problems = new List<string>();
        foreach (var cls in model.TestTypes.Where(t => !t.IsAbstract && !t.IsNested))
        {
            var hit = Scope(cls, model, includeFixtures: false)
                .SelectMany(s => MutatorPatterns.Where(p => p.IsMatch(s.Text.ToString())).Select(p => (s, p)))
                .FirstOrDefault();
            if (hit.p is not null && cls.CollectionName != SerialCollectionName)
            {
                problems.Add($"{cls.Fqn}: process-global mutation ({hit.p}) in {hit.s.Fqn} requires [Collection(SerialIntegrationCollection.Name)]");
            }
        }

        return problems;
    }

    public static List<string> TaintedHelperProblems(Model model, Baseline baseline)
    {
        var all = HostTokens.Concat(GlobalTokens).Concat(AmbientTokens).ToArray();
        var tainted = model.ByFqn.Values
            .Where(t => Hits(t, all).Any(h => !Exempt(t, h, t, baseline)))
            .Select(t => t.Name)
            .ToHashSet(StringComparer.Ordinal);
        var problems = new List<string>();
        foreach (var cls in ParallelClasses(model, baseline))
        {
            var scope = Scope(cls, model, includeFixtures: true);
            var own = scope.Select(s => s.Name).ToHashSet(StringComparer.Ordinal);
            foreach (var s in scope)
            {
                foreach (var id in s.Identifiers.Where(i => tainted.Contains(i) && !own.Contains(i) && !baseline.HelperOk.Contains(i)))
                {
                    problems.Add($"{cls.Fqn} (parallel lane) references tainted helper '{id}' from {s.Fqn}; review it and list helper-ok:{id}");
                }
            }
        }

        return problems;
    }

    public static List<string> BaselineProblems(Model model, Baseline baseline)
    {
        var problems = new List<string>(baseline.Problems);
        problems.AddRange(baseline.HelperOk.Where(h => !model.ByName.Contains(h)).Select(h => $"stale baseline entry helper-ok:{h}"));
        problems.AddRange(baseline.AmbientAware.Where(a => !model.ByFqn.ContainsKey(a)).Select(a => $"stale baseline entry ambient-aware:{a}"));
        return problems;
    }
}
