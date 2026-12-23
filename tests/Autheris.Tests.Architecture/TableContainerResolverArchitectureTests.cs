using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Protection;
using Autheris.Infrastructure.Persistence;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Which container decides a table is answered by <see cref="TableContainerResolver"/> only. A direct read of the domain assignment gives
/// the governance domain for a table that a data product decides, so no other production code calls it.
/// </summary>
[Trait("Category", "Security")]
public sealed class TableContainerResolverArchitectureTests
{
    private const string DomainRepoInterface = "Autheris.Application.Common.Interfaces.IGovernanceDomainRepository";

    // The set-based read serves callers that handle data products themselves before they ask for the remaining tables.
    private static readonly HashSet<string> BatchReadCallers = new(StringComparer.Ordinal)
    {
        typeof(ProtectionSnapshotProvider).FullName!,
        typeof(ContainerOwnership).FullName!,
        typeof(GovernanceDomainStore).FullName!,
        DomainRepoInterface
    };

    private static string OwningTopLevelType(TypeDefinition type)
    {
        var cur = type;
        while (cur.DeclaringType is not null)
        {
            cur = cur.DeclaringType;
        }

        return cur.FullName;
    }

    private static IEnumerable<TypeDefinition> AllTypes(ModuleDefinition module) => module.GetTypes();

    [Fact]
    public void Container_of_a_table_is_resolved_only_by_the_resolver()
    {
        var assemblies = new[]
        {
            typeof(TableContainerResolver).Assembly,
            typeof(GovernanceDomainStore).Assembly,
            typeof(Autheris.Api.Endpoints.GovernanceDomainEndpoints).Assembly,
            typeof(Autheris.GraphQL.Types.Mutation).Assembly
        };
        var allowedSingle = new HashSet<string>(StringComparer.Ordinal)
        {
            typeof(TableContainerResolver).FullName!,
            typeof(GovernanceDomainStore).FullName!,
            // The default set-based read of the interface delegates to the per-table read.
            DomainRepoInterface
        };

        var violations = new List<string>();
        foreach (var asm in assemblies.DistinctBy(a => a.Location))
        {
            var module = CecilModuleCache.For(asm.Location);
            foreach (var type in AllTypes(module))
            {
                var owner = OwningTopLevelType(type);
                foreach (var method in type.Methods.Where(m => m.HasBody))
                {
                    foreach (var instr in method.Body.Instructions)
                    {
                        if (instr.OpCode.Code is not (Code.Call or Code.Callvirt or Code.Ldftn) || instr.Operand is not MethodReference mr)
                        {
                            continue;
                        }

                        var viaRepository = mr.DeclaringType.FullName == DomainRepoInterface || mr.DeclaringType.FullName == typeof(GovernanceDomainStore).FullName;
                        if (viaRepository && mr.Name == "GetContainerForTableAsync" && !allowedSingle.Contains(owner))
                        {
                            violations.Add($"{owner}::{method.Name}");
                        }

                        if (viaRepository && mr.Name == "GetContainersForTablesAsync" && !BatchReadCallers.Contains(owner))
                        {
                            violations.Add($"{owner}::{method.Name}");
                        }
                    }
                }
            }
        }

        violations.ShouldBeEmpty(
            "The container of a table must be resolved through TableContainerResolver (product-aware), never by a direct domain assignment read: "
            + string.Join(", ", violations.Distinct()));
    }
}
