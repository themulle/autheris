using System.Reflection;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Mono.Cecil;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Column classification codes and column protection have exactly one write path: <see cref="IColumnClassificationService"/> over
/// <see cref="IColumnClassificationStore"/>. The repositories keep no column write member, and the factory that skips authorization
/// (<c>ColumnClassificationCaller.Ingestion</c>) cannot be reached from the request surfaces.
/// </summary>
[Trait("Category", "Security")]
public sealed class ColumnClassificationWritePathTests
{
    private const string CallerType = "Autheris.Application.Governance.Classification.ColumnClassificationCaller";
    private const string WriterType = "Autheris.Application.Policy.Classification.IngestionColumnWriter";
    private static readonly string[] CallerFactories = ["Product", "ApprovedProposal", "Ingestion"];

    /// <summary>The Application-internal helper that builds the ingestion caller for the two ingestion modules.</summary>
    private static readonly string[] AllowedTypes = [CallerType, WriterType];

    private static readonly string[] AllowedAssemblies = ["Autheris.Modules.Dbt", "Autheris.Modules.OpenMetadata"];

    [Fact]
    public void ColumnWrites_OnlyThroughColumnClassificationStore()
    {
        string[] forbidden = ["SetProtectionAsync", "AssignColumnClassificationAsync", "RemoveColumnClassificationAsync", "SetColumnProtectionAsync"];

        foreach (var repository in new[] { typeof(IGovernanceDomainRepository), typeof(IClassificationRepository) })
        {
            repository.GetMethods().Select(static m => m.Name).Intersect(forbidden).ShouldBeEmpty($"{repository.Name} must not declare a column write");
        }

        typeof(GovernanceDomainService)
            .GetMethods(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)
            .Select(static m => m.Name).Intersect(forbidden).ShouldBeEmpty("GovernanceDomainService must not write a column directly");

        typeof(IColumnClassificationStore).GetMethods().Select(static m => m.Name).Order(StringComparer.Ordinal).ShouldBe(["ApplyAsync", "ApplyTableProtectionAsync"]);
    }

    [Fact]
    public void ProductAndProposalCallers_AreInternal()
    {
        var caller = typeof(ColumnClassificationCaller);

        caller.GetConstructors(BindingFlags.Instance | BindingFlags.Public).ShouldBeEmpty("a public constructor would let any caller pick its source");
        caller.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.DeclaredOnly)
            .Select(static m => m.Name).ShouldBe(["Manual"], "only the manual factory is public");
        foreach (var name in CallerFactories)
        {
            var factory = caller.GetMethod(name, BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)
                ?? throw new InvalidOperationException($"{name} factory is missing.");
            factory.IsPublic.ShouldBeFalse($"{name} must stay internal");
        }
    }

    [Fact]
    public void IngestionCaller_NotReferencedFromApiGraphQlMcp()
    {
        var modules = new[]
        {
            typeof(Autheris.Domain.Common.TableIdentifier).Assembly,
            typeof(Autheris.Application.Services.ConsentResolutionService).Assembly,
            typeof(Autheris.Infrastructure.Persistence.GovernanceRepository).Assembly,
            typeof(Autheris.GraphQL.Types.Mutation).Assembly,
            typeof(Autheris.Api.Security.GatewayAuthSchemes).Assembly,
            typeof(Autheris.Extensions.ExtensionsServiceCollectionExtensions).Assembly,
            typeof(Autheris.Modules.Lakehouse.LakehouseModule).Assembly,
            typeof(Autheris.Modules.Events.EventsModule).Assembly,
            typeof(Autheris.Modules.Lineage.LineageModule).Assembly
        };

        var violations = new List<string>();
        foreach (var assembly in modules)
        {
            var module = CecilModuleCache.For(assembly);
            if (AllowedAssemblies.Contains(module.Assembly.Name.Name, StringComparer.Ordinal))
            {
                continue;
            }

            foreach (var type in module.GetTypes())
            {
                var root = Root(type);
                if (AllowedTypes.Contains(root, StringComparer.Ordinal))
                {
                    continue;
                }

                foreach (var callee in type.Methods.Where(static m => m.HasBody)
                             .SelectMany(static m => m.Body.Instructions)
                             .Select(static i => i.Operand)
                             .OfType<MethodReference>()
                             .Where(IsIngestionEntry))
                {
                    violations.Add($"{module.Assembly.Name.Name}: {root} -> {callee.DeclaringType.Name}.{callee.Name}");
                }
            }
        }

        violations.Distinct().ShouldBeEmpty("only the dbt and OpenMetadata modules may build the ingestion caller");
    }

    private static bool IsIngestionEntry(MethodReference method) =>
        (method.DeclaringType.FullName == CallerType && method.Name == "Ingestion") || method.DeclaringType.FullName == WriterType;

    private static string Root(TypeDefinition type)
    {
        while (type.DeclaringType != null)
        {
            type = type.DeclaringType;
        }

        return type.FullName;
    }
}
