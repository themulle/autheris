using System.Reflection;
using System.Runtime.CompilerServices;
using Autheris.Application.Audit;
using Autheris.Application.Policy.Pdp;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// #1858 (ARCH-LAYER-6): an optional or nullable constructor dependency lets a missing DI registration degrade a feature silently
/// instead of failing start-up.
/// <list type="bullet">
/// <item>The decision point (<see cref="IAccessDecisionPoint"/>), the audit writer (<see cref="IAuditWriter"/>) and every consent
/// service (<c>Autheris.*.IConsent*</c>) are banned as optional or nullable parameters of public production constructors. The
/// remaining offenders are listed in Baselines/security-ctor-dependency-exemptions.txt ("Type|parameter"); the list may only shrink
/// and a stale entry fails.</item>
/// <item>All other optional or nullable interface parameters of public production constructors are ratcheted per type in
/// Baselines/optional-ctor-dependencies.txt ("Type|count"): a new type or a higher count fails, a lower count is a hint to lower
/// the entry.</item>
/// </list>
/// </summary>
public sealed class ConstructorDependencyArchitectureTests(Xunit.Abstractions.ITestOutputHelper output)
{
    private const string ExemptionFile = "security-ctor-dependency-exemptions.txt";
    private const string RatchetFile = "optional-ctor-dependencies.txt";

    internal static readonly Assembly[] ProductionAssemblies =
    [
        typeof(Autheris.Domain.Common.Sid).Assembly,
        typeof(Autheris.Application.Services.ConsentResolutionService).Assembly,
        typeof(Autheris.Infrastructure.Persistence.GovernanceRepository).Assembly,
        typeof(Autheris.GraphQL.Subscriptions.CdcSubscriptionGovernor).Assembly,
        typeof(Autheris.Api.Extensions.DependencyInjection.GatewayStartupValidator).Assembly,
        typeof(Autheris.Extensions.ExtensionsServiceCollectionExtensions).Assembly,
        typeof(Autheris.Modules.Abstractions.IAutherisModule).Assembly,
        typeof(TrinoSqlEngine.FastSqlEngine).Assembly,
        typeof(Autheris.Modules.Dbt.DbtModule).Assembly,
        typeof(Autheris.Modules.Events.EventsModule).Assembly,
        typeof(Autheris.Modules.Lakehouse.LakehouseModule).Assembly,
        typeof(Autheris.Modules.Lineage.LineageModule).Assembly,
        typeof(Autheris.Modules.OpenMetadata.OpenMetadataModule).Assembly
    ];

    [Fact]
    [Trait("Category", "Security")]
    public void SecurityCriticalDependencies_AreNeverOptionalConstructorParameters()
    {
        var offenders = Scan(ProductionAssemblies).Where(p => p.SecurityCritical).Select(p => p.Type + "|" + p.Parameter).ToHashSet(StringComparer.Ordinal);
        var exempt = RepositoryScan.ReadBaseline(ExemptionFile).Select(StripComment).ToHashSet(StringComparer.Ordinal);

        var problems = EvaluateBan(offenders, exempt);

        problems.ShouldBeEmpty(
            "IAccessDecisionPoint, IAuditWriter and IConsent* must be required constructor parameters (DI provides them; a missing " +
            "registration fails start-up). Exemptions may only be removed.");
    }

    [Fact]
    public void OptionalInterfaceConstructorParameters_DoNotGrow()
    {
        var measured = Scan(ProductionAssemblies)
            .GroupBy(p => p.Type, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var baseline = RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(RatchetFile));

        var (problems, hints) = EvaluateRatchet(measured, baseline);
        foreach (var hint in hints)
        {
            output.WriteLine("HINT (not a failure): " + hint);
        }

        output.WriteLine($"optional/nullable interface constructor parameters: {measured.Values.Sum()} in {measured.Count} types");
        problems.ShouldBeEmpty("Inject required dependencies instead of optional 'I...? x = null' parameters (#1858).");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Scanner_DetectsOptionalAndNullableSecurityParameters()
    {
        var prefix = typeof(ScanSamples).FullName!.Replace('+', '.') + ".";
        var found = Scan([typeof(ConstructorDependencyArchitectureTests).Assembly])
            .Where(p => p.Type.StartsWith(prefix, StringComparison.Ordinal))
            .Select(p => (p.Type[prefix.Length..], p.Parameter, p.SecurityCritical))
            .OrderBy(p => p.Item1, StringComparer.Ordinal).ThenBy(p => p.Parameter, StringComparer.Ordinal)
            .ToList();

        found.ShouldBe(
        [
            ("NullableAudit", "audit", true),
            ("OptionalConsent", "consents", true),
            ("OptionalConsent", "other", false),
            ("OptionalPdp", "pdp", true),
        ]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void BanAndRatchet_FailClosed_OnNewGrownAndStaleEntries()
    {
        EvaluateBan(new HashSet<string> { "A|pdp" }, new HashSet<string>()).ShouldContain(p => p.StartsWith("BANNED A|pdp"));
        EvaluateBan(new HashSet<string> { "A|pdp" }, new HashSet<string> { "A|pdp" }).ShouldBeEmpty();
        EvaluateBan(new HashSet<string>(), new HashSet<string> { "A|pdp" }).ShouldContain(p => p.StartsWith("STALE A|pdp"));

        var measured = new Dictionary<string, int>(StringComparer.Ordinal) { ["A"] = 2 };
        EvaluateRatchet(measured, new Dictionary<string, int>()).Problems.ShouldContain(p => p.StartsWith("NEW A"));
        EvaluateRatchet(measured, new Dictionary<string, int> { ["A"] = 1 }).Problems.ShouldContain(p => p.StartsWith("GROWN A"));
        var shrunk = EvaluateRatchet(measured, new Dictionary<string, int> { ["A"] = 3, ["Gone"] = 1 });
        shrunk.Problems.ShouldBeEmpty();
        shrunk.Hints.Count.ShouldBe(2);
    }

    internal sealed record OptionalParameter(string Type, string Parameter, bool SecurityCritical);

    internal static List<OptionalParameter> Scan(IEnumerable<Assembly> assemblies)
    {
        var context = new NullabilityInfoContext();
        var result = new List<OptionalParameter>();
        foreach (var type in assemblies.SelectMany(LoadableTypes))
        {
            if (!type.IsClass || type.IsAbstract || type.IsDefined(typeof(CompilerGeneratedAttribute), false) || type.FullName is null)
            {
                continue;
            }

            foreach (var parameter in type.GetConstructors(BindingFlags.Public | BindingFlags.Instance).SelectMany(c => c.GetParameters()))
            {
                if (parameter.ParameterType.IsInterface && IsOptionalOrNullable(parameter, context))
                {
                    result.Add(new OptionalParameter(type.FullName.Replace('+', '.'), parameter.Name ?? "?", IsSecurityCritical(parameter.ParameterType)));
                }
            }
        }

        // a parameter that appears in several overloads counts once per type
        return result.Distinct().ToList();
    }

    internal static bool IsSecurityCritical(Type type) =>
        type == typeof(IAccessDecisionPoint)
        || type == typeof(IAuditWriter)
        || (type.Namespace?.StartsWith("Autheris.", StringComparison.Ordinal) == true && type.Name.StartsWith("IConsent", StringComparison.Ordinal));

    private static bool IsOptionalOrNullable(ParameterInfo parameter, NullabilityInfoContext context) =>
        parameter.IsOptional || parameter.HasDefaultValue || context.Create(parameter).WriteState == NullabilityState.Nullable;

    private static IEnumerable<Type> LoadableTypes(Assembly assembly)
    {
        try
        {
            return assembly.GetTypes();
        }
        catch (ReflectionTypeLoadException ex)
        {
            throw new InvalidOperationException($"Types of {assembly.GetName().Name} could not be loaded; the scan must not skip them.", ex);
        }
    }

    private static string StripComment(string line)
    {
        var hash = line.IndexOf('#', StringComparison.Ordinal);
        return (hash >= 0 ? line[..hash] : line).Trim();
    }

    private static List<string> EvaluateBan(IReadOnlySet<string> offenders, IReadOnlySet<string> exempt)
    {
        var problems = offenders.Where(o => !exempt.Contains(o)).Order(StringComparer.Ordinal).Select(o => "BANNED " + o).ToList();
        problems.AddRange(exempt.Where(e => !offenders.Contains(e)).Order(StringComparer.Ordinal)
            .Select(e => $"STALE {e}: no longer optional; remove the exemption from {ExemptionFile}"));
        return problems;
    }

    private static (List<string> Problems, List<string> Hints) EvaluateRatchet(IReadOnlyDictionary<string, int> measured, IReadOnlyDictionary<string, int> baseline)
    {
        var problems = new List<string>();
        var hints = new List<string>();
        foreach (var (type, count) in measured.OrderBy(m => m.Key, StringComparer.Ordinal))
        {
            if (!baseline.TryGetValue(type, out var ceiling))
            {
                problems.Add($"NEW {type}: {count} optional interface constructor parameter(s)");
            }
            else if (count > ceiling)
            {
                problems.Add($"GROWN {type}: {count} > ceiling {ceiling}");
            }
            else if (count < ceiling)
            {
                hints.Add($"{type}: {count} < ceiling {ceiling}; lower the entry in {RatchetFile}");
            }
        }

        foreach (var type in baseline.Keys.Where(k => !measured.ContainsKey(k)).Order(StringComparer.Ordinal))
        {
            hints.Add($"{type}: no optional interface constructor parameters left; remove the entry from {RatchetFile}");
        }

        return (problems, hints);
    }

    /// <summary>Positive controls for the scanner.</summary>
    internal static class ScanSamples
    {
        internal interface IOther
        {
        }

        internal sealed class OptionalPdp(IAccessDecisionPoint? pdp = null)
        {
            public object? Pdp => pdp;
        }

        internal sealed class NullableAudit(IAuditWriter? audit)
        {
            public object? Audit => audit;
        }

        internal sealed class OptionalConsent(Autheris.Application.Common.Interfaces.IConsentRepository? consents = null, IOther? other = null)
        {
            public object? Values => (consents, other);
        }

        internal sealed class Required(IAccessDecisionPoint pdp, IAuditWriter audit)
        {
            public object Values => (pdp, audit);
        }
    }
}
