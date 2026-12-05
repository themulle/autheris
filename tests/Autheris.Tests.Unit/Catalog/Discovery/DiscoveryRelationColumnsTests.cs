namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

public sealed class DiscoveryRelationColumnsTests
{
    private static readonly TableIdentifier Patients = new("crm", "dbo", "patients");
    private static readonly TableIdentifier Vault = new("crm", "dbo", "vault");

    private static (DiscoveryService Service, CatalogCaller Caller) Create()
    {
        var repo = new FakeDiscoveryTableRepository();
        repo.Tables.Add(DiscoveryTestBuilder.MakeTable(
            "crm", "patients", columns: [("id", false, false), ("email", false, false), ("ssn", false, false), ("internal_ref", false, true)]));
        repo.Tables.Add(DiscoveryTestBuilder.MakeTable("crm", "vault", columns: [("id", false, false)]));
        var pdp = new FakeAccessDecisionPoint(r => r.Object.Identifier.TableName == "vault"
            ? TableAccessDecision.Denied(r.Object.Identifier, "no grant")
            : TableAccessDecision.Allowed(
                r.Object.Identifier,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
                {
                    ["email"] = ColumnAccessLevel.Mask,
                    ["ssn"] = ColumnAccessLevel.Deny
                },
                hasUnconstrainedColumnAllow: true));
        var service = DiscoveryTestBuilder.CreateService(tables: repo, pdp: pdp);
        return (service, DiscoveryTestBuilder.Caller(DiscoveryTestBuilder.User("S-1-5-21-1541-1", "tenant-a")));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ResolveVisibleColumns_GateDenied_Empty()
    {
        var (service, caller) = Create();

        // Positive control: the same candidates resolve for a permitted caller.
        (await service.ResolveVisibleColumnsAsync([Patients], caller)).ShouldContainKey(Patients);

        var anonymous = DiscoveryTestBuilder.Caller(DiscoveryTestBuilder.Anonymous());
        (await service.ResolveVisibleColumnsAsync([Patients], anonymous)).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ResolveVisibleColumns_DefaultInterfaceImplementation_Empty()
    {
        IDiscoveryService fake = new MinimalDiscoveryService();

        var (_, caller) = Create();

        (await fake.ResolveVisibleColumnsAsync([Patients], caller)).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ResolveVisibleColumns_DeniedColumn_Absent()
    {
        var (service, caller) = Create();

        var result = await service.ResolveVisibleColumnsAsync([Patients, Vault], caller);

        result[Patients].OrderBy(static c => c).ShouldBe(["email", "id"]);
        result[Vault].ShouldBeEmpty();
        (await service.ResolveVisibleColumnsAsync([], caller)).ShouldBeEmpty();
    }

    private sealed class MinimalDiscoveryService : IDiscoveryService
    {
        public ValueTask<DiscoveryPage> ListAsync(DiscoveryQuery query, CatalogCaller caller, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<DiscoveryKeysetPage> ListKeysetAsync(DiscoveryKeysetQuery query, CatalogCaller caller, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<DiscoveryFacets> FacetsAsync(DiscoveryAccessState? access, CatalogCaller caller, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<DiscoveryObject?> GetAsync(TableIdentifier id, CatalogCaller caller, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<IReadOnlyList<DiscoveryObject>> SearchAsync(string text, DiscoverySearchOptions options, CatalogCaller caller, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
