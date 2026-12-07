using System.Reflection;
using System.Runtime.CompilerServices;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #1703: production code must not hold process-global mutable state (limits, lookups, aggregators) that every host start
/// overwrites; two hosts in one process would cross-wire security-relevant limits and accounting. Such state is injected per host.
/// A static is "mutable" when it can be reassigned: a non-readonly static field or a static property with a setter (its backing
/// field is a non-readonly static field). Request-scoped <c>AsyncLocal</c> holders are <c>static readonly</c> and stay allowed.
/// The existing entries are frozen in <c>Baselines/mutable-statics.txt</c>; the set may only shrink.
/// Regenerate after removing one with <c>AUTHERIS_UPDATE_BASELINES=1</c>.
/// </summary>
public sealed class MutableStaticStateRatchetTests
{
    private const string BaselineFile = "mutable-statics.txt";

    private static readonly string[] ScannedAssemblies = ["Autheris.Domain", "Autheris.Application", "Autheris.GraphQL", "Autheris.Api"];

    /// <summary>The statics removed by #1703; they must never come back under any name in the baseline.</summary>
    private static readonly string[] RemovedByIssue1703 =
    [
        "Autheris.Domain.Model.IndividualGrantLimits._current",
        "Autheris.GraphQL.Catalog.CatalogGraphQlTypeModule.CurrentLookup",
        "Autheris.GraphQL.Catalog.CatalogRelationRegistry._current",
        "Autheris.Application.Usage.UsageRequestScope.DefaultAggregator",
    ];

    internal static SortedSet<string> Measure()
    {
        var found = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var name in ScannedAssemblies)
        {
            var assembly = Assembly.Load(name);
            foreach (var type in assembly.GetTypes())
            {
                if (IsCompilerGenerated(type))
                {
                    continue;
                }

                foreach (var field in type.GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
                {
                    if (field.IsInitOnly || field.IsLiteral)
                    {
                        continue;
                    }

                    found.Add($"{type.FullName}.{MemberName(field.Name)}");
                }
            }
        }

        return found;
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SEC_1703_NoNewMutableStatics_InProductionAssemblies()
    {
        var measured = Measure();
        var path = Path.Combine(RepositoryScan.RepoRoot, "tests", "Autheris.Tests.Architecture", "Baselines", BaselineFile);
        if (string.Equals(Environment.GetEnvironmentVariable("AUTHERIS_UPDATE_BASELINES"), "1", StringComparison.Ordinal))
        {
            var header = "# Issue #1703: reassignable statics (non-readonly static fields, static properties with a setter) in Autheris.Domain,\n" +
                         "# Autheris.Application, Autheris.GraphQL and Autheris.Api. The list may only shrink; inject per-host state instead.\n" +
                         "# Regenerate locally with AUTHERIS_UPDATE_BASELINES=1.\n";
            File.WriteAllText(path, header + string.Concat(measured.Select(static m => m + "\n")));
        }

        var baseline = File.ReadAllLines(path)
            .Select(static l => l.Trim())
            .Where(static l => l.Length > 0 && !l.StartsWith('#'))
            .ToHashSet(StringComparer.Ordinal);

        measured.Except(baseline).ShouldBeEmpty(
            "New process-global mutable static state. Inject it per host (constructor or options) instead; two hosts in one process must not share it (#1703).");
        baseline.Except(measured).ShouldBeEmpty("A mutable static was removed; regenerate the baseline with AUTHERIS_UPDATE_BASELINES=1 so it cannot return.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SEC_1703_TheReplacedGlobals_AreGone()
    {
        var measured = Measure();
        foreach (var removed in RemovedByIssue1703)
        {
            measured.ShouldNotContain(removed);
        }

        Type.GetType("Autheris.GraphQL.Catalog.CatalogRelationRegistry, Autheris.GraphQL").ShouldBeNull("the static relation registry facade is replaced by the injected ICatalogRelationRegistry");
    }

    [Fact]
    public void Scanner_DetectsAReassignableStaticPropertyAndIgnoresReadonlyFields()
    {
        var fields = typeof(ScannerProbe).GetFields(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.DeclaredOnly)
            .Where(static f => !f.IsInitOnly && !f.IsLiteral)
            .Select(static f => MemberName(f.Name))
            .ToList();

        fields.ShouldBe(["Settable"], ignoreOrder: true);
    }

    private static bool IsCompilerGenerated(Type type)
    {
        for (var t = type; t is not null; t = t.DeclaringType)
        {
            if (t.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false) || t.Name.StartsWith('<'))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Maps an auto-property backing field (<c>&lt;Name&gt;k__BackingField</c>) to its property name.</summary>
    private static string MemberName(string fieldName) =>
        fieldName.StartsWith('<') && fieldName.IndexOf(">k__BackingField", StringComparison.Ordinal) is var end and > 0
            ? fieldName[1..end]
            : fieldName;

    private static class ScannerProbe
    {
#pragma warning disable CS0414, CA1802, IDE0044, S2223, S1144
        private static readonly int ReadOnlyField = 1;
        private const int Constant = 2;
        public static int Settable { get; set; }
        public static int GetOnly { get; } = ReadOnlyField + Constant;
#pragma warning restore CS0414, CA1802, IDE0044, S2223, S1144
    }
}
