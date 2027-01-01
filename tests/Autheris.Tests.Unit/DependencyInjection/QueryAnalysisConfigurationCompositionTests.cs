namespace Autheris.Tests.Unit.DependencyInjection;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Analysis;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// The query analysis service of the real registration reads <c>Gateway:Governance:QueryAnalysis:AllowedTargetScopes</c> from configuration.
/// </summary>
public sealed class QueryAnalysisConfigurationCompositionTests
{
    private static ServiceProvider Compose(params string[] allowedScopes)
    {
        var values = new Dictionary<string, string?>();
        for (var i = 0; i < allowedScopes.Length; i++)
        {
            values[$"Gateway:Governance:QueryAnalysis:AllowedTargetScopes:{i}"] = allowedScopes[i];
        }

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddAutherisCatalog();
        services.Replace(ServiceDescriptor.Scoped(_ => InertDependency.Of<ISqlCompileParityCheck>()));
        services.Replace(ServiceDescriptor.Scoped(_ => InertDependency.Of<IGraphQlCostAnalysisEngine>()));
        services.AddSingleton(InertDependency.Of<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>());
        services.AddSingleton<ITableMetadataRepository>(new InMemoryTableMetadataRepository());
        services.AddSingleton<IConsentRepository>(new InMemoryConsentRepository());
        services.AddSingleton<IAuditLogRepository>(new InMemoryAuditLogRepository());
        return services.BuildServiceProvider();
    }

    private static Task<QueryAnalysisResult> AnalyzeAsync(IServiceProvider scoped, string targetScope) =>
        scoped.GetRequiredService<IQueryAnalysisService>().AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql("SELECT 1 FROM demo.main.orders", name: "q")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-USER")], "Bearer")),
            targetPrincipal: null,
            targetScope: targetScope);

    [Fact]
    public void AllowedTargetScopes_AreBoundFromConfiguration()
    {
        using var provider = Compose("Apps.Read");

        provider.GetRequiredService<IOptions<QueryAnalysisSettings>>().Value.AllowedTargetScopes.ShouldBe(["Apps.Read"]);
    }

    [Fact]
    public async Task ComposedService_AcceptsConfiguredTargetScope_AndRefusesAnotherOne()
    {
        using var provider = Compose("Apps.Read");
        using var scope = provider.CreateScope();

        // The scope check comes first; the inert cost engine of this host slice may fail afterwards, which is not a refusal.
        var accepted = await Record.ExceptionAsync(() => AnalyzeAsync(scope.ServiceProvider, "Apps.Read"));
        accepted.ShouldNotBeOfType<ArgumentException>();
        var refused = await Should.ThrowAsync<ArgumentException>(() => AnalyzeAsync(scope.ServiceProvider, "Admin.All"));
        refused.Message.ShouldContain("AllowedTargetScopes");
    }

    [Fact]
    public async Task ComposedService_WithoutConfiguredScopes_RefusesEveryTargetScope()
    {
        using var provider = Compose();
        using var scope = provider.CreateScope();

        await Should.ThrowAsync<ArgumentException>(() => AnalyzeAsync(scope.ServiceProvider, "Apps.Read"));
    }
}
