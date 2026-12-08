namespace Autheris.Tests.Unit.Governance.Classification;

using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using static ColumnClassificationFixture;
using DomainColumnId = Autheris.Domain.Common.ColumnId;

[Trait("Category", "Security")]
public sealed partial class ColumnAddressEndpointSecurityTests
{
    private const string Body = """{"codes":{"add":["PII"]}}""";
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    private const string Rule = """{"maskFunction":"REDACT"}""";

    private static HttpContext WithAudit(HttpContext http, AuditContext? audit = null)
    {
        http.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        http.Response.Body = new MemoryStream();
        if (audit is not null)
        {
            http.Features.Set(audit);
        }

        return http;
    }

    private static Task<IResult> Patch(ColumnClassificationFixture f, HttpContext http, string address) =>
        ClassificationAdminEndpoints.PatchColumnClassificationAsync(address, null, http, f.Service, f.Tables, CancellationToken.None);

    private static Task<IResult> Put(ColumnClassificationFixture f, HttpContext http, string address) =>
        ClassificationAdminEndpoints.PutColumnMaskOverrideAsync(
            address, "PII", JsonSerializer.Deserialize<ClassificationAdminEndpoints.MaskRuleRequest>(Rule, Web),
            null, http, Admin(f), f.Capabilities, f.Domains, f.Tables, CancellationToken.None);

    private static Task<IResult> Delete(ColumnClassificationFixture f, HttpContext http, string address) =>
        ClassificationAdminEndpoints.DeleteColumnMaskOverrideAsync(address, "PII", null, http, Admin(f), f.Capabilities, f.Domains, f.Tables, CancellationToken.None);

    private static ClassificationAdminService Admin(ColumnClassificationFixture f) =>
        new(f.Classifications, f.Tables, null, f.Time);

    private static async Task<(int Status, string Body)> Render(IResult result, HttpContext http)
    {
        var status = (result as IStatusCodeHttpResult)?.StatusCode ?? 0;
        http.Response.Body = new MemoryStream();
        await result.ExecuteAsync(http);
        http.Response.Body.Position = 0;
        var text = await new StreamReader(http.Response.Body).ReadToEndAsync();

        // The request correlation ids differ per call; everything else must be byte-identical.
        return (status, Correlation().Replace(text, "\"correlationId\":\"-\",\"traceId\":\"-\""));
    }

    [System.Text.RegularExpressions.GeneratedRegex("\"correlationId\":\"[^\"]*\",\"traceId\":\"[^\"]*\"")]
    private static partial System.Text.RegularExpressions.Regex Correlation();

    private static async Task<(int Status, string Body)> PatchRendered(ColumnClassificationFixture f, SecurityPrincipalContext principal, string address)
    {
        var http = WithAudit(Http(principal, body: Body));
        return await Render(await Patch(f, http, address), http);
    }

    private static int Status(IResult result) => ((IStatusCodeHttpResult)result).StatusCode ?? 0;

    [Fact]
    public async Task Patch_GuidColumnId_Returns400BeforeLookup()
    {
        var f = Create();
        var http = WithAudit(Http(GovernanceAdmin(), body: Body));

        var (status, body) = await Render(await Patch(f, http, ColumnId.ToString()), http);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain(ColumnId.ToString());
        f.Tables.GetCalls.ShouldBeEmpty();
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Patch_DoubleEncoded_Returns400()
    {
        var f = Create();

        var (status, _) = await PatchRendered(f, GovernanceAdmin(), "crm.public.orders.em%252Eail");

        status.ShouldBe(StatusCodes.Status400BadRequest);
        f.Tables.GetCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Patch_ForeignTenantColumn_Returns404SameBodyAsUnknown()
    {
        var foreign = Create(tableOwnerTenant: "tenant-b");
        var own = Create();

        var foreignResponse = await PatchRendered(foreign, GovernanceAdmin(), ColumnDottedId);
        var unknownColumn = await PatchRendered(own, GovernanceAdmin(), "crm.public.orders.nope");
        var unknownDataset = await PatchRendered(own, GovernanceAdmin(), "crm.public.missing.email");

        foreignResponse.Status.ShouldBe(StatusCodes.Status404NotFound);
        unknownColumn.ShouldBe(foreignResponse);
        unknownDataset.ShouldBe(foreignResponse);
        foreign.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Patch_GlobalScopeNonAdmin_SameResponseForKnownAndUnknownColumn()
    {
        var f = Create();

        async Task<(int Status, string Body)> Global(string address)
        {
            var http = WithAudit(Http(GovernanceAdmin(), body: Body));
            var result = await ClassificationAdminEndpoints.PatchColumnClassificationAsync(address, "global", http, f.Service, f.Tables, CancellationToken.None);
            return await Render(result, http);
        }

        var known = await Global(ColumnDottedId);
        var unknown = await Global("crm.public.orders.nope");

        known.Status.ShouldBe(StatusCodes.Status403Forbidden);
        unknown.ShouldBe(known);
        f.Tables.GetCalls.ShouldBeEmpty();
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Patch_UnknownColumnOnVisibleDataset_Returns404()
    {
        var f = Create();

        var (status, _) = await PatchRendered(f, GovernanceAdmin(), "crm.public.orders.nope");

        status.ShouldBe(StatusCodes.Status404NotFound);
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Patch_CallerWithoutClassifyAuthority_Returns404SameBodyAsUnknown()
    {
        var f = Create();

        var denied = await PatchRendered(f, Stranger(), ColumnDottedId);
        var unknown = await PatchRendered(f, GovernanceAdmin(), "crm.public.orders.nope");

        denied.Status.ShouldBe(StatusCodes.Status404NotFound);
        denied.ShouldBe(unknown);
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Patch_SameTenantInvisibleDataset_Returns404()
    {
        // A table without an owner tenant is only manageable through the container authority the stranger does not hold.
        var f = Create(tableOwnerTenant: null);

        var (status, _) = await PatchRendered(f, Stranger(), ColumnDottedId);

        status.ShouldBe(StatusCodes.Status404NotFound);
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Patch_ColumnNameCaseInsensitive_Resolves()
    {
        var f = Create();
        var columnOnly = WithAudit(Http(GovernanceAdmin(), body: Body));
        (await Render(await Patch(f, columnOnly, "crm.public.orders.EMAIL"), columnOnly)).Status.ShouldBe(StatusCodes.Status200OK);
        f.Store.Writes.ShouldHaveSingleItem().TableColumnId.ShouldBe(ColumnId.ToString());
    }

    [Fact]
    public async Task Patch_AmbiguousCaseInsensitiveColumn_Returns404()
    {
        var f = Create();
        f.Tables.Add(new TableMetadata
        {
            Identifier = Orders,
            OwnerTenantId = "tenant-a",
            Table = new Table { Id = f.TableId, SourceName = "crm", SchemaName = "public", TableName = "orders", IsActive = true },
            Columns =
            [
                new TableColumn { Id = ColumnId, TableId = f.TableId, ColumnName = "Email" },
                new TableColumn { Id = Guid.NewGuid(), TableId = f.TableId, ColumnName = "EMAIL" }
            ]
        });

        (await PatchRendered(f, GovernanceAdmin(), "crm.public.orders.eMail")).Status.ShouldBe(StatusCodes.Status404NotFound);
        f.Store.Writes.ShouldBeEmpty();

        // An exact match wins over the other spelling.
        (await PatchRendered(f, GovernanceAdmin(), "crm.public.orders.Email")).Status.ShouldBe(StatusCodes.Status200OK);
        f.Store.Writes.ShouldHaveSingleItem().TableColumnId.ShouldBe(ColumnId.ToString());
    }

    [Fact]
    public async Task Patch_InvalidId_AuditTargetIsNotRawInput()
    {
        var f = Create();
        var invalid = new AuditContext();
        var http = WithAudit(Http(GovernanceAdmin(), body: Body), invalid);

        await Patch(f, http, ColumnId.ToString());

        invalid.Target.ShouldBe(CatalogApiEndpoints.InvalidIdentifierAuditTarget);

        var valid = new AuditContext();
        await Patch(f, WithAudit(Http(GovernanceAdmin(), body: Body), valid), "crm.public.orders.EMAIL");
        valid.Target.ShouldBe(ColumnDottedId);
    }

    [Fact]
    public async Task MaskOverridePut_GuidColumnId_Returns400()
    {
        var f = Create();
        var http = WithAudit(Http(GovernanceAdmin()));

        Status(await Put(f, http, ColumnId.ToString())).ShouldBe(StatusCodes.Status400BadRequest);
        f.Classifications.ColumnMaskOverrides.ShouldBeEmpty();
        f.Tables.GetCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task MaskOverridePut_ForeignTenant_Returns404()
    {
        var foreign = Create(tableOwnerTenant: "tenant-b");
        var own = Create();
        var foreignHttp = WithAudit(Http(GovernanceAdmin()));
        var unknownHttp = WithAudit(Http(GovernanceAdmin()));

        var foreignResponse = await Render(await Put(foreign, foreignHttp, ColumnDottedId), foreignHttp);
        var unknown = await Render(await Put(own, unknownHttp, "crm.public.orders.nope"), unknownHttp);

        foreignResponse.Status.ShouldBe(StatusCodes.Status404NotFound);
        unknown.ShouldBe(foreignResponse);
        foreign.Classifications.ColumnMaskOverrides.ShouldBeEmpty();
    }

    [Fact]
    public async Task MaskOverridePut_CallerWithoutClassifyAuthority_Returns404()
    {
        var f = Create();

        Status(await Put(f, WithAudit(Http(Stranger())), ColumnDottedId)).ShouldBe(StatusCodes.Status404NotFound);
        f.Classifications.ColumnMaskOverrides.ShouldBeEmpty();
    }

    [Fact]
    public async Task MaskOverrideDelete_UnknownColumn_Returns404()
    {
        var f = Create();

        Status(await Delete(f, WithAudit(Http(GovernanceAdmin())), "crm.public.orders.nope")).ShouldBe(StatusCodes.Status404NotFound);
        Status(await Delete(f, WithAudit(Http(GovernanceAdmin())), ColumnId.ToString())).ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task Responses_EchoCanonicalColumnId()
    {
        var f = Create();

        var patchHttp = WithAudit(Http(GovernanceAdmin(), "?dryRun=true", Body));
        var patch = await Render(await Patch(f, patchHttp, "crm.public.orders.EMAIL"), patchHttp);
        JsonDocument.Parse(patch.Body).RootElement.GetProperty("columnId").GetString().ShouldBe(ColumnDottedId);

        var putHttp = WithAudit(Http(GovernanceAdmin()));
        var put = await Render(await Put(f, putHttp, "crm.public.orders.EMAIL"), putHttp);
        put.Status.ShouldBe(StatusCodes.Status200OK);
        JsonDocument.Parse(put.Body).RootElement.GetProperty("columnId").GetString().ShouldBe(ColumnDottedId);
        f.Classifications.ColumnMaskOverrides.ShouldHaveSingleItem().TableColumnId.ShouldBe(ColumnId.ToString());
        DomainColumnId.Format(Orders, "email").ShouldBe(ColumnDottedId);
    }
}
