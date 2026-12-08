using Autheris.Application.Common.Interfaces;
using Mono.Cecil;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The writer kinds that skip authorization (ingestion) or are not request driven (product, proposal) cannot be built from the request
/// surfaces, and the legacy repository table protection write has no production caller left besides the store that implements it.
/// </summary>
[Trait("Category", "Security")]
public sealed class IngestionCallerReachabilityTests
{
    private const string CallerType = "Autheris.Application.Governance.Classification.ColumnClassificationCaller";
    private const string KindType = "Autheris.Application.Governance.Classification.ColumnWriterKind";
    private const string StoreType = "Autheris.Infrastructure.Persistence.GovernanceDomainStore";
    private static readonly string[] AutomatedFactories = ["Ingestion", "Product", "ApprovedProposal"];

    private static System.Reflection.Assembly[] RequestSurfaces() =>
    [
        typeof(Autheris.GraphQL.Types.Mutation).Assembly,
        typeof(Autheris.Api.Security.GatewayAuthSchemes).Assembly,
        typeof(Autheris.Extensions.ExtensionsServiceCollectionExtensions).Assembly
    ];

    private static System.Reflection.Assembly[] AllProduction() =>
    [
        typeof(Autheris.Application.Services.ConsentResolutionService).Assembly,
        typeof(Autheris.Infrastructure.Persistence.GovernanceRepository).Assembly,
        typeof(Autheris.GraphQL.Types.Mutation).Assembly,
        typeof(Autheris.Api.Security.GatewayAuthSchemes).Assembly,
        typeof(Autheris.Extensions.ExtensionsServiceCollectionExtensions).Assembly,
        typeof(Autheris.Modules.Dbt.DbtMetadataIngestionService).Assembly,
        typeof(Autheris.Modules.OpenMetadata.OpenMetadataModule).Assembly,
        typeof(Autheris.Modules.Lakehouse.LakehouseModule).Assembly,
        typeof(Autheris.Modules.Events.EventsModule).Assembly,
        typeof(Autheris.Modules.Lineage.LineageModule).Assembly
    ];

    [Fact]
    public void IngestionFactory_NotReferencedFromApiGraphQlMcp()
    {
        var violations = new List<string>();
        foreach (var assembly in RequestSurfaces())
        {
            var module = CecilModuleCache.For(assembly);
            foreach (var type in module.GetTypes())
            {
                foreach (var reference in type.Methods.Where(static m => m.HasBody)
                             .SelectMany(static m => m.Body.Instructions)
                             .Select(static i => i.Operand))
                {
                    switch (reference)
                    {
                        case MethodReference method when method.DeclaringType.FullName == CallerType && AutomatedFactories.Contains(method.Name):
                            violations.Add($"{module.Assembly.Name.Name}: {type.FullName} -> {CallerType}.{method.Name}");
                            break;
                        case MemberReference member when member.DeclaringType?.FullName == KindType:
                            violations.Add($"{module.Assembly.Name.Name}: {type.FullName} -> ColumnWriterKind.{member.Name}");
                            break;
                    }
                }
            }
        }

        violations.Distinct().ShouldBeEmpty("request surfaces build the manual caller only; the route passes Manual(principal, Tenant)");
    }

    [Fact]
    public void LegacySetTableProtection_NoSrcCallers()
    {
        var violations = new List<string>();
        foreach (var assembly in AllProduction())
        {
            var module = CecilModuleCache.For(assembly);
            foreach (var type in module.GetTypes().Where(static t => !IsStore(t)))
            {
                foreach (var callee in type.Methods.Where(static m => m.HasBody)
                             .SelectMany(static m => m.Body.Instructions)
                             .Select(static i => i.Operand)
                             .OfType<MethodReference>()
                             .Where(static m => m.Name == nameof(IGovernanceDomainRepository.SetTableProtectionAsync)
                                 && m.DeclaringType.FullName is "Autheris.Application.Common.Interfaces.IGovernanceDomainRepository" or StoreType))
                {
                    violations.Add($"{module.Assembly.Name.Name}: {type.FullName} -> {callee.DeclaringType.Name}.{callee.Name}");
                }
            }
        }

        violations.Distinct().ShouldBeEmpty("table protection is written through GovernanceDomainService and IColumnClassificationStore only; the repository member is for seeding and contract tests");
    }

    private static bool IsStore(TypeDefinition type)
    {
        while (type.DeclaringType != null)
        {
            type = type.DeclaringType;
        }

        return type.FullName == StoreType;
    }
}
