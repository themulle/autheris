using Mono.Cecil;
using Mono.Cecil.Cil;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// PostgreSQL write procedures are admitted only by the product sync (after the catalog probe) and by the reconciliation of
/// definitions the sync stored. The policy check that admits them must not be called with the admit flag from anywhere else.
/// </summary>
[Trait("Category", "Security")]
public sealed class PostgreSqlWriteAdmissionArchitectureTests
{
    private const string Loader = "Autheris.Application.Procedures.Services.ProcedureDefinitionLoader";

    private static readonly HashSet<string> AllowedOwners = new(StringComparer.Ordinal)
    {
        "Autheris.Application.Products.Sync.ProductSyncService",
        "Autheris.Application.Procedures.Services.ProcedureRegistrationService"
    };

    private static string Owner(TypeDefinition type) => (type.DeclaringType ?? type).FullName;

    private static IEnumerable<ModuleDefinition> ProductionModules()
    {
        yield return CecilModuleCache.For(typeof(Autheris.Application.Procedures.Services.ProcedureDefinitionLoader).Assembly);
        yield return CecilModuleCache.For(typeof(Autheris.Infrastructure.Persistence.GovernanceRepository).Assembly);
        yield return CecilModuleCache.For(typeof(Autheris.GraphQL.Types.Mutation).Assembly);
        yield return CecilModuleCache.For(typeof(Autheris.Api.Security.GatewayAuthSchemes).Assembly);
        yield return CecilModuleCache.For(typeof(Autheris.Extensions.ExtensionsServiceCollectionExtensions).Assembly);
        yield return CecilModuleCache.For(typeof(Autheris.Modules.Lakehouse.LakehouseModule).Assembly);
    }

    /// <summary>Call sites of the two-argument CheckPolicy whose admit argument is not the constant false.</summary>
    private static List<string> AdmittingCallSites()
    {
        var sites = new List<string>();
        foreach (var module in ProductionModules())
        {
            foreach (var type in module.GetTypes())
            {
                foreach (var method in type.Methods.Where(m => m.HasBody))
                {
                    var instructions = method.Body.Instructions;
                    for (int i = 1; i < instructions.Count; i++)
                    {
                        if (instructions[i].Operand is MethodReference callee &&
                            instructions[i].OpCode.Code is Code.Call or Code.Callvirt &&
                            callee.Name == "CheckPolicy" && callee.DeclaringType.FullName == Loader && callee.Parameters.Count == 2 &&
                            instructions[i - 1].OpCode.Code != Code.Ldc_I4_0)
                        {
                            sites.Add(Owner(type));
                        }
                    }
                }
            }
        }

        return sites;
    }

    [Fact]
    public void Postgres_write_admission_flag_is_only_passed_by_sync_and_reconciliation()
    {
        var sites = AdmittingCallSites();

        sites.Where(o => !AllowedOwners.Contains(o)).ShouldBeEmpty("Only the product sync and the reconciliation may admit PostgreSQL write procedures: " + string.Join("; ", sites));
        sites.Distinct().OrderBy(o => o, StringComparer.Ordinal).SequenceEqual(AllowedOwners.OrderBy(o => o, StringComparer.Ordinal))
            .ShouldBeTrue("the guard must see both legitimate call sites");
    }
}
