using Mono.Cecil;
using Mono.Cecil.Cil;
using Mono.Cecil.Rocks;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The stored spelling of an enum is a schema contract, not a C# identifier: governance persistence must not derive it from
/// <c>Enum.ToString()</c>, string interpolation of an enum, or <c>Enum.Parse</c>/<c>Enum.TryParse</c>/<c>Enum.GetName</c>.
/// Renaming a member would otherwise change what is written and make existing rows unreadable or (with a lenient parse)
/// silently mean something else. Stores map explicitly through <c>StoredVocabulary&lt;TEnum&gt;</c>.
/// </summary>
[Trait("Category", "Security")]
public sealed class PersistedVocabularyArchitectureTests
{
    private const string PersistenceNamespace = "Autheris.Infrastructure.Persistence";

    /// <summary>
    /// Enum names that never reach a stored column: diagnostics, exception messages and audit payloads (audit details are part of the
    /// hash chain and keep their representation). Key: declaring type (outermost) and method name.
    /// </summary>
    private static readonly IReadOnlyDictionary<string, string> Allowlist = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["Autheris.Infrastructure.Persistence.AuditChainViolationGate::CreateFaultEvent"] = "audit event detail (hash chain)",
        ["Autheris.Infrastructure.Persistence.ConsentWriteRulesSql::BuildWriteGrantChangedAudit"] = "audit event detail (hash chain)",
        ["Autheris.Infrastructure.Persistence.Catalog.GovernedCatalogProvider::LoadAsync"] = "exception message",
        ["Autheris.Infrastructure.Persistence.ConnectionTlsPolicy::ValidateDialect"] = "exception message",
        ["Autheris.Infrastructure.Persistence.Dialects.SqlDialectRegistry::.ctor"] = "exception message",
        ["Autheris.Infrastructure.Persistence.Dialects.SqlDialectRegistry::GetProvider"] = "exception message",
        ["Autheris.Infrastructure.Persistence.ManagedNtlmSspiContextProvider::TryGenerateContext"] = "diagnostic log",
        ["Autheris.Infrastructure.Persistence.RelationRowAssembler::Validate"] = "exception message",
        ["Autheris.Infrastructure.Persistence.RelationWriteSupport::ValidateKeysOrThrow"] = "exception message",
        ["Autheris.Infrastructure.Persistence.SqlConnectionFactory::ReportViolation"] = "diagnostic message",
        ["Autheris.Infrastructure.Persistence.SqlConnectionFactory::ResolvePassword"] = "exception message",
        ["Autheris.Infrastructure.Persistence.SqlServerWindowsAuthException::get_CategoryName"] = "diagnostic category",
        ["Autheris.Infrastructure.Persistence.SqlSourceDescriber::Describe"] = "diagnostic description"
    };

    [Fact]
    public void Persistence_NeverDerivesStoredValuesFromEnumNames()
    {
        var module = CecilModuleCache.For(typeof(Autheris.Infrastructure.Persistence.GovernanceRepository).Assembly);
        var violations = new List<string>();
        var used = new HashSet<string>(StringComparer.Ordinal);

        foreach (var type in module.GetTypes())
        {
            if (!InPersistence(type))
            {
                continue;
            }

            foreach (var method in type.Methods.Where(static m => m.HasBody && m.Name != "PrintMembers"))
            {
                var key = MatchAllowlist(type, method);
                foreach (var finding in Scan(method))
                {
                    if (key is not null)
                    {
                        used.Add(key);
                        continue;
                    }

                    violations.Add($"{type.FullName}::{method.Name}: {finding}");
                }
            }
        }

        violations.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ShouldBeEmpty(
            "Map persisted enums explicitly with StoredVocabulary<TEnum> (ToStored/TryFromStored); never through enum names.");
        Allowlist.Keys.Except(used, StringComparer.Ordinal).ShouldBeEmpty("Stale allowlist entries");
    }

    [Fact]
    public void Scanner_FlagsEnumToStringAndParse()
    {
        var module = CecilModuleCache.For(typeof(PersistedVocabularyArchitectureTests).Assembly);
        var probe = module.GetType(typeof(VocabularyProbe).FullName!.Replace('+', '/'));
        probe.ShouldNotBeNull();

        Scan(probe.Methods.Single(static m => m.Name == nameof(VocabularyProbe.Write))).ShouldNotBeEmpty();
        Scan(probe.Methods.Single(static m => m.Name == nameof(VocabularyProbe.Interpolate))).ShouldNotBeEmpty();
        Scan(probe.Methods.Single(static m => m.Name == nameof(VocabularyProbe.Read))).ShouldNotBeEmpty();
        Scan(probe.Methods.Single(static m => m.Name == nameof(VocabularyProbe.TryRead))).ShouldNotBeEmpty();
        Scan(probe.Methods.Single(static m => m.Name == nameof(VocabularyProbe.Clean))).ShouldBeEmpty();
    }

    /// <summary>
    /// The allowlist entry that covers <paramref name="method"/>: the outermost declaring type plus the source method, where compiler
    /// generated lambdas, local functions and state machines (<c>&lt;Name&gt;d__1</c>, <c>&lt;Name&gt;b__0</c>) belong to <c>Name</c>.
    /// </summary>
    private static string? MatchAllowlist(TypeDefinition type, MethodDefinition method)
    {
        var outer = type;
        while (outer.DeclaringType is not null)
        {
            outer = outer.DeclaringType;
        }

        var chain = type.FullName + "::" + method.Name;
        foreach (var key in Allowlist.Keys)
        {
            var split = key.IndexOf("::", StringComparison.Ordinal);
            if (!string.Equals(key[..split], outer.FullName, StringComparison.Ordinal))
            {
                continue;
            }

            var name = key[(split + 2)..];
            if ((ReferenceEquals(type, outer) && method.Name == name) || chain.Contains("<" + name + ">", StringComparison.Ordinal))
            {
                return key;
            }
        }

        return null;
    }

    private static bool InPersistence(TypeDefinition type)
    {
        var outer = type;
        while (outer.DeclaringType is not null)
        {
            outer = outer.DeclaringType;
        }

        var ns = outer.Namespace;
        return ns == PersistenceNamespace || ns.StartsWith(PersistenceNamespace + ".", StringComparison.Ordinal);
    }

    private static IEnumerable<string> Scan(MethodDefinition method)
    {
        Instruction? previous = null;
        foreach (var instruction in method.Body.Instructions)
        {
            if (instruction.Operand is MethodReference callee
                && (instruction.OpCode == OpCodes.Call || instruction.OpCode == OpCodes.Callvirt))
            {
                var declaring = callee.DeclaringType.FullName;
                if (declaring == "System.Enum" && callee.Name is "Parse" or "TryParse" or "GetName" or "GetNames" or "ToString")
                {
                    yield return $"Enum.{callee.Name}";
                }
                else if (callee.Name == "ToString" && callee.Parameters.Count == 0 && IsEnumReceiver(previous))
                {
                    yield return "enum ToString()";
                }
                else if (callee.Name == "AppendFormatted"
                    && callee is GenericInstanceMethod generic
                    && generic.GenericArguments.Count == 1
                    && IsEnum(generic.GenericArguments[0]))
                {
                    yield return $"interpolated enum {generic.GenericArguments[0].Name}";
                }
            }

            previous = instruction;
        }
    }

    private static bool IsEnumReceiver(Instruction? previous) =>
        previous is not null
        && (previous.OpCode == OpCodes.Constrained || previous.OpCode == OpCodes.Box)
        && previous.Operand is TypeReference receiver
        && IsEnum(receiver);

    private static bool IsEnum(TypeReference type)
    {
        try
        {
            return type.Resolve()?.IsEnum == true;
        }
        catch (AssemblyResolutionException)
        {
            return false;
        }
    }

    /// <summary>Probe methods that prove the scanner recognises each forbidden shape.</summary>
    internal static class VocabularyProbe
    {
        internal enum Colour
        {
            Red,
            Blue
        }

        internal static string Write(Colour colour) => colour.ToString();

        internal static string Interpolate(Colour colour) => $"c={colour}";

        internal static Colour Read(string value) => Enum.Parse<Colour>(value);

        internal static bool TryRead(string value, out Colour colour) => Enum.TryParse(value, out colour);

        internal static string Clean(Colour colour) => colour == Colour.Red ? "RED" : "BLUE";
    }
}
