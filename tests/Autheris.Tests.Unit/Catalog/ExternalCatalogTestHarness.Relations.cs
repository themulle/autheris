namespace Autheris.Tests.Unit.Catalog;

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Catalog.External;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Catalog.Discovery;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

internal sealed partial class ExternalCatalogTestHarness
{
    public async Task<ExecutedCatalogResponse> ListRelationsAsync(
        ClaimsPrincipal caller,
        string id,
        string? direction = null,
        string? q = null,
        string? cursor = null,
        int? pageSize = null,
        string? groupBy = null)
    {
        if (!(await AuthorizeAsync(caller, GatewayPolicies.CatalogRead)).Succeeded)
        {
            return ForbiddenResponse();
        }

        var ctx = CreateHttpContext(
            caller,
            ifNoneMatch: null,
            ("cursor", cursor),
            ("limit", pageSize?.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        var reader = _services.GetRequiredService<ExternalCatalogReader>();
        var result = await ExternalCatalogApiEndpoints.ListRelationsAsync(
            id, ctx, reader, direction, q, groupBy, CancellationToken.None);
        return await ExecuteResultAsync(ctx, result);
    }
}

/// <summary>Issue #1050: a catalog snapshot of the fake repository's current tables (built on every request, like a fresh refresh).</summary>
internal sealed class LiveCatalogSnapshotProvider(FakeDiscoveryTableRepository tables, IReadOnlyList<TableRelation>? relations = null) : Autheris.Application.Catalog.ICatalogSnapshotProvider
{
    public Autheris.Application.Catalog.CatalogSnapshot CurrentSnapshot => Build();
    public bool IsInitialized => true;
    public bool IsDegraded => false;
    public ValueTask<Autheris.Application.Catalog.CatalogSnapshot> GetSnapshotAsync(CancellationToken ct = default) => ValueTask.FromResult(Build());
    public Task RefreshAsync(CancellationToken ct = default) => Task.CompletedTask;
    public void SignalChange() { }

    private Autheris.Application.Catalog.CatalogSnapshot Build() =>
        Autheris.Application.Catalog.CatalogSnapshot.Create(new Autheris.Application.Catalog.CatalogVersion(1, 1), tables.Tables.Where(static t => t.Table.IsActive).ToList(), relations ?? []);
}
