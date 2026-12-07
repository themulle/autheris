namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>A key or required-filter change reaches only a table of the request tenant; foreign and unknown tables answer alike.</summary>
[Trait("Category", "Security")]
public sealed class CatalogDatasetKeysTenantIsolationTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TableIdentifier Own = new("sales", "dbo", "orders");
    private static readonly TableIdentifier Foreign = new("hr", "dbo", "salaries");
    private static readonly Guid ForeignGuid = Guid.NewGuid();
    private static readonly Guid OwnGuid = Guid.NewGuid();
    private static readonly TableIdentifier Shared = new("ref", "dbo", "countries");

    private static TableMetadata Meta(TableIdentifier id, Guid guid, string? owner) => new()
    {
        Identifier = id,
        OwnerTenantId = owner,
        Table = new Table { Id = guid, SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
        Columns = [new TableColumn { TableId = guid, ColumnName = "id", DataType = "int" }]
    };

    private static InMemoryTableMetadataRepository Repo() => new(Meta(Own, OwnGuid, "tenant-a"), Meta(Foreign, ForeignGuid, "tenant-b"), Meta(Shared, Guid.NewGuid(), null));

    private static DefaultHttpContext Http(string role = "GovernanceAdmin")
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-1"), new Claim("tenant_id", TenantA.Value), new Claim(ClaimTypes.Role, role)], "Bearer"));
        var http = new DefaultHttpContext { User = principal, RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        http.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: TenantA);
        http.Items[SecurityPrincipalContext.TenantIdItemKey] = TenantA;
        http.Response.Body = new MemoryStream();
        return http;
    }

    private static async Task<(int Status, string Body)> RunAsync(IResult result, HttpContext http)
    {
        await result.ExecuteAsync(http);
        http.Response.Body.Position = 0;
        var body = await new StreamReader(http.Response.Body).ReadToEndAsync();
        body = System.Text.RegularExpressions.Regex.Replace(body, "\"(correlationId|traceId)\":\"[^\"]*\"", "\"$1\":\"x\"");
        return (http.Response.StatusCode, body);
    }

    private static Task<(int Status, string Body)> SetKeysAsync(string id, InMemoryTableMetadataRepository repo, InMemoryAuditWriter audit, string role = "GovernanceAdmin")
    {
        var http = Http(role);
        return RunAsync(
            CatalogApiEndpoints.SetDatasetKeysHandler(id, new SetDatasetKeysDto(PrimaryKey: ["id"]), repo, audit, http, CancellationToken.None).GetAwaiter().GetResult(),
            http);
    }

    [Fact]
    public async Task SetKeys_ForeignTenantTable_ByName_Returns404LikeUnknown()
    {
        // SEC-1625-22
        var repo = Repo();
        var audit = new InMemoryAuditWriter();

        var foreign = await SetKeysAsync("hr.dbo.salaries", repo, audit);
        var unknown = await SetKeysAsync("hr.dbo.nothere", repo, audit);

        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
        foreign.ShouldBe(unknown);
        repo.KeyReplacements.ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task SetKeys_ForeignTenantTable_ByGuid_Returns404LikeUnknown()
    {
        // SEC-1625-22
        var repo = Repo();
        var audit = new InMemoryAuditWriter();

        var foreign = await SetKeysAsync(ForeignGuid.ToString("D"), repo, audit);
        var unknown = await SetKeysAsync(Guid.NewGuid().ToString("D"), repo, audit);

        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
        foreign.ShouldBe(unknown);
        repo.KeyReplacements.ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task SetRequiredFilters_ForeignTenantTable_Returns404LikeUnknown()
    {
        // SEC-1625-22
        var repo = Repo();
        var audit = new InMemoryAuditWriter();

        async Task<(int Status, string Body)> CallAsync(string id)
        {
            var http = Http();
            return await RunAsync(
                await CatalogApiEndpoints.SetDatasetRequiredFiltersHandler(id, new SetDatasetRequiredFiltersDto(RequiredFilterColumns: ["id"]), repo, audit, http, CancellationToken.None),
                http);
        }

        var foreign = await CallAsync("hr.dbo.salaries");
        var unknown = await CallAsync("hr.dbo.nothere");

        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
        foreign.ShouldBe(unknown);
        repo.UpsertCalls.ShouldBe(0);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task SetKeys_OwnTenantTable_Succeeds()
    {
        // SEC-1625-22
        var repo = Repo();
        var audit = new InMemoryAuditWriter();

        var result = await SetKeysAsync("sales.dbo.orders", repo, audit);

        result.Status.ShouldBe(StatusCodes.Status200OK);
        repo.KeyReplacements.ShouldHaveSingleItem().ShouldBe(Own);
    }

    [Fact]
    public async Task SetRequiredFilters_ForeignTenantTable_ByGuid_Returns404LikeUnknown()
    {
        var repo = Repo();
        var audit = new InMemoryAuditWriter();

        async Task<(int Status, string Body)> CallAsync(string id)
        {
            var http = Http();
            return await RunAsync(
                await CatalogApiEndpoints.SetDatasetRequiredFiltersHandler(id, new SetDatasetRequiredFiltersDto(RequiredFilterColumns: ["id"]), repo, audit, http, CancellationToken.None),
                http);
        }

        var foreign = await CallAsync(ForeignGuid.ToString("D"));
        var unknown = await CallAsync(Guid.NewGuid().ToString("D"));

        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
        foreign.ShouldBe(unknown);
        repo.UpsertCalls.ShouldBe(0);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task SetKeys_OwnTenantTable_ByGuid_Succeeds()
    {
        var repo = Repo();
        var result = await SetKeysAsync(OwnGuid.ToString("D"), repo, new InMemoryAuditWriter());

        result.Status.ShouldBe(StatusCodes.Status200OK);
        repo.KeyReplacements.ShouldHaveSingleItem().ShouldBe(Own);
    }

    [Fact]
    public async Task SetKeys_SharedTable_TenantBoundAdmin_Returns404LikeUnknown()
    {
        var repo = Repo();
        var audit = new InMemoryAuditWriter();

        var shared = await SetKeysAsync("ref.dbo.countries", repo, audit);
        var unknown = await SetKeysAsync("ref.dbo.nothere", repo, audit);

        shared.Status.ShouldBe(StatusCodes.Status404NotFound);
        shared.ShouldBe(unknown);
        repo.KeyReplacements.ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task SetKeys_SharedTable_ClusterAdmin_Succeeds()
    {
        var repo = Repo();
        var result = await SetKeysAsync("ref.dbo.countries", repo, new InMemoryAuditWriter(), role: "ClusterAdmin");

        result.Status.ShouldBe(StatusCodes.Status200OK);
        repo.KeyReplacements.ShouldHaveSingleItem().ShouldBe(Shared);
    }

    [Fact]
    public async Task SetKeys_ForeignTenantTable_ClusterAdminWithoutTenantSelection_Returns404()
    {
        var repo = Repo();
        var result = await SetKeysAsync("hr.dbo.salaries", repo, new InMemoryAuditWriter(), role: "ClusterAdmin");

        result.Status.ShouldBe(StatusCodes.Status404NotFound);
        repo.KeyReplacements.ShouldBeEmpty();
    }
}
