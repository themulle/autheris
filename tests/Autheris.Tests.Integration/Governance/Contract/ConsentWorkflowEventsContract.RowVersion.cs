using System;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using FluentAssertions;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Compare-and-set of the admin writes of routes and external systems on their <c>row_version</c>.</summary>
public abstract partial class ConsentWorkflowEventsContract
{
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Route_and_system_writes_compare_row_version()
    {
        if (!Store.IsAvailable) return;

        var route = new ConsentWorkflowRoute(
            Store.TenantA.Value, WorkflowRouteScopeKind.Domain, "rv-" + Guid.NewGuid().ToString("N")[..8], ConsentWorkflowMode.Internal,
            null, 30, 14, true, "admin-a", FixedNow);
        var created = await Store.ConsentWorkflowAdmin.UpsertWorkflowRouteAsync(route, 0);
        created.RowVersion.Should().Be(1);

        // A second create-only write and a write based on a stale version are refused and change nothing.
        await ((Func<Task>)(() => Store.ConsentWorkflowAdmin.UpsertWorkflowRouteAsync(route with { MaxDurationDays = 10 }, 0)))
            .Should().ThrowAsync<ResourcePreconditionFailedException>();
        var updated = await Store.ConsentWorkflowAdmin.UpsertWorkflowRouteAsync(route with { MaxDurationDays = 20 }, 1);
        updated.RowVersion.Should().Be(2);
        await ((Func<Task>)(() => Store.ConsentWorkflowAdmin.UpsertWorkflowRouteAsync(route with { MaxDurationDays = 5 }, 1)))
            .Should().ThrowAsync<ResourcePreconditionFailedException>();
        var stored = await Store.ConsentWorkflowAdmin.GetWorkflowRouteAsync(Store.TenantA, route.ScopeKind, route.ScopeRef);
        stored!.MaxDurationDays.Should().Be(20);
        stored.RowVersion.Should().Be(2);

        var system = new ExternalWorkflowSystem(
            Guid.NewGuid(), Store.TenantA.Value, "Rv", "rv-" + Guid.NewGuid().ToString("N")[..8], "https://rv.example.com/hook", "protected", true,
            "admin-a", FixedNow, null);
        (await Store.ConsentWorkflowAdmin.UpsertExternalWorkflowSystemAsync(system, 0)).RowVersion.Should().Be(1);
        await ((Func<Task>)(() => Store.ConsentWorkflowAdmin.UpsertExternalWorkflowSystemAsync(system with { Name = "Stale" }, 0)))
            .Should().ThrowAsync<ResourcePreconditionFailedException>();
        (await Store.ConsentWorkflowAdmin.UpsertExternalWorkflowSystemAsync(system with { Name = "Next" }, 1)).RowVersion.Should().Be(2);
        var read = await Store.ConsentWorkflowConfig.GetExternalWorkflowSystemAsync(Store.TenantA, system.Id);
        read!.Name.Should().Be("Next");
        read.RowVersion.Should().Be(2);
    }
}
