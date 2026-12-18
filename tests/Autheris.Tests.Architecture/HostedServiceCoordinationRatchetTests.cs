namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Autheris.Application.Runtime.Hosting;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

public sealed class HostedServiceCoordinationRatchetTests
{
    private static readonly Assembly[] ProductionAssemblies =
    [
        typeof(Autheris.Domain.Options.GatewayOptions).Assembly,
        typeof(HostedServiceCoordinationAttribute).Assembly,
        typeof(Autheris.Infrastructure.Persistence.GovernanceRepository).Assembly,
        typeof(Autheris.GraphQL.Types.ConsentRequestPayload).Assembly,
        typeof(Autheris.Extensions.ExtensionsServiceCollectionExtensions).Assembly,
        typeof(Program).Assembly,
        typeof(Autheris.Modules.Abstractions.IAutherisModule).Assembly,
        typeof(Autheris.Modules.Dbt.DbtModule).Assembly,
        typeof(Autheris.Modules.Events.EventsModule).Assembly,
        typeof(Autheris.Modules.Lakehouse.LakehouseModule).Assembly,
        typeof(Autheris.Modules.Lineage.LineageModule).Assembly,
        typeof(TrinoSqlEngine.ISqlEngine).Assembly,
    ];

    [Fact]
    public void Every_background_service_declares_a_coordination_mode()
    {
        var backgroundServiceType = typeof(BackgroundService);
        var discovered = new List<Type>();

        foreach (var assembly in ProductionAssemblies)
        {
            var concreteServices = assembly.GetTypes()
                .Where(t => t is { IsClass: true, IsAbstract: false } && backgroundServiceType.IsAssignableFrom(t));
            discovered.AddRange(concreteServices);
        }

        discovered.Count.ShouldBeGreaterThan(20, "Ratchet must discover production BackgroundService types instead of passing vacuously.");

        var missing = new List<string>();
        foreach (var type in discovered.OrderBy(t => t.FullName, StringComparer.Ordinal))
        {
            var attr = type.GetCustomAttribute<HostedServiceCoordinationAttribute>(inherit: true);
            if (attr is null || string.IsNullOrWhiteSpace(attr.Rationale))
            {
                missing.Add(type.FullName ?? type.Name);
            }
        }

        missing.ShouldBeEmpty(
            "Every concrete BackgroundService must declare [HostedServiceCoordination(mode, rationale)] directly or via a base class:\n" +
            string.Join("\n", missing));
    }

    [Fact]
    public void No_background_service_uses_unfenced_TryAcquireLockAsync()
    {
        var backgroundServiceNames = ProductionAssemblies
            .SelectMany(a => a.GetTypes())
            .Where(t => t is { IsClass: true, IsAbstract: false } && typeof(BackgroundService).IsAssignableFrom(t))
            .Select(t => t.Name)
            .ToHashSet(StringComparer.Ordinal);

        backgroundServiceNames.Count.ShouldBeGreaterThan(20, "Ratchet must discover production BackgroundService names.");

        var sourceFiles = RepositoryScan.ProductionFiles
            .Concat(RepositoryScan.EnumerateFiles("modules", "*.cs")
                .Where(p => !p.Contains(".Tests/", StringComparison.Ordinal))
                .Select(p => new RepositoryScan.SourceFile(p, RepositoryScan.ReadText(p))))
            .ToList();

        var offenders = new List<string>();
        foreach (var file in sourceFiles)
        {
            var root = CSharpSyntaxTree.ParseText(file.Text, path: file.RelativePath).GetRoot();
            foreach (var cls in root.DescendantNodes().OfType<ClassDeclarationSyntax>())
            {
                if (!backgroundServiceNames.Contains(cls.Identifier.ValueText))
                {
                    continue;
                }

                foreach (var invocation in cls.DescendantNodes().OfType<InvocationExpressionSyntax>())
                {
                    var name = invocation.Expression switch
                    {
                        MemberAccessExpressionSyntax member => member.Name.Identifier.ValueText,
                        IdentifierNameSyntax id => id.Identifier.ValueText,
                        _ => null
                    };

                    if (string.Equals(name, "TryAcquireLockAsync", StringComparison.Ordinal))
                    {
                        var line = invocation.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
                        offenders.Add($"{file.RelativePath}:{line} ({cls.Identifier.ValueText})");
                    }
                }
            }
        }

        offenders.ShouldBeEmpty(
            "BackgroundService classes must use fenced IDistributedLease (ClusterLeaseRunner / TryAcquireLeaseAsync) instead of unfenced TryAcquireLockAsync:\n" +
            string.Join("\n", offenders));
    }
}
