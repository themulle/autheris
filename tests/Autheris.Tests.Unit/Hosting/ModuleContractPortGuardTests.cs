namespace Autheris.Tests.Unit.Hosting;

using Autheris.Api.Hosting;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>The contract state and its enforcement belong to the host: no module can register, replace or remove them.</summary>
[Trait("Category", "Security")]
public sealed class ModuleContractPortGuardTests
{
    public static TheoryData<Type> Ports() => new()
    {
        typeof(IDataContractStore),
        typeof(IDataContractSnapshotProvider),
        typeof(IDataContractEngine),
        typeof(IContractReadGate),
        typeof(IMetadataProposalStore),
        typeof(IMetadataProposalDecisionService),
        typeof(Autheris.Application.Governance.ProductLifecycle.IProductLifecycleStore),
        typeof(Autheris.Application.Governance.ProductLifecycle.IProductLoadRunStore),
        typeof(Autheris.Application.Governance.ProductLifecycle.IProductRefreshQueue),
        typeof(Autheris.Application.Catalog.Glossary.IGlossaryStore),
        typeof(Autheris.Application.Catalog.Semantic.IDbtHealthStore),
        typeof(Autheris.Application.Catalog.Glossary.GlossaryProvider),
    };

    [Theory]
    [MemberData(nameof(Ports))]
    public void The_port_is_protected(Type port)
    {
        var services = new ServiceCollection();
        services.AddSingleton(port, static _ => new object());

        ModuleSecurityGuards.CaptureProtectedServicesSnapshot(services).Count.ShouldBe(1);
    }

    [Theory]
    [MemberData(nameof(Ports))]
    public void A_module_cannot_replace_the_port(Type port)
    {
        var services = new ServiceCollection();
        services.AddSingleton(port, static _ => new object());
        var before = ModuleSecurityGuards.CaptureProtectedServicesSnapshot(services);

        services.Clear();
        services.AddSingleton(port, static _ => new object());

        Should.Throw<ModuleLoadException>(() => ModuleSecurityGuards.VerifyProtectedServicesUnchanged("dataproducts", services, before));
    }

    [Theory]
    [MemberData(nameof(Ports))]
    public void A_module_cannot_add_a_second_registration_of_the_port(Type port)
    {
        var services = new ServiceCollection();
        var before = ModuleSecurityGuards.CaptureProtectedServicesSnapshot(services);

        services.AddSingleton(port, static _ => new object());

        Should.Throw<ModuleLoadException>(() => ModuleSecurityGuards.VerifyProtectedServicesUnchanged("dataproducts", services, before));
    }
}
