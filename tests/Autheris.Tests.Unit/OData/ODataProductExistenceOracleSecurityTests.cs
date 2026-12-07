namespace Autheris.Tests.Unit.OData;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.OData;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Application.Services;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// #1670 regression guards: outside Development every OData answer for a product or table the caller cannot read is the same 403
/// ACCESS_DENIED with the same fixed text, whether the object is ungranted, missing, inactive, or not queryable over OData.
/// </summary>
public sealed class ODataProductExistenceOracleSecurityTests
{
    private const string BaseUrl = "http://localhost/odata/v4";
    private const string Denied = "Access denied.";

    private static readonly TenantId Tenant = new("T1");
    private static readonly TableIdentifier GrantedLookingProduct = ProductSource.ObjectOf(Tenant, "sales", "kpi");
    private static readonly TableIdentifier MissingProduct = ProductSource.ObjectOf(Tenant, "sales", "gone");
    private static readonly TableIdentifier InactiveProduct = ProductSource.ObjectOf(Tenant, "sales", "retired");
    private static readonly TableIdentifier ProcedureProduct = ProductSource.ObjectOf(Tenant, "sales", "proc");
    private static readonly TableIdentifier UngrantedTable = new("sales", "dbo", "secrets");
    private static readonly TableIdentifier MissingTable = new("sales", "dbo", "nothing");

    private static string Json(object? value) => JsonSerializer.Serialize(value);

    private static readonly string DeniedPayload = Json(ODataResponseFormatter.FormatErrorResponse("ACCESS_DENIED", Denied));

    private static TableMetadata Meta(TableIdentifier id, bool active = true, DiscoveryObjectKind kind = DiscoveryObjectKind.Table) => new()
    {
        Identifier = id,
        Table = new Table
        {
            SourceName = id.Domain,
            SchemaName = id.Schema,
            TableName = id.TableName,
            SourceType = "SqlServer",
            IsActive = active,
            ObjectKind = kind
        },
        PrimaryKeyColumns = ["id"],
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
    };

    private static ClaimsPrincipal User() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ALICE"),
            new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-ALICE"),
            new Claim("objectSid", "S-1-5-21-ALICE"),
            new Claim(ClaimTypes.Name, "alice"),
            new Claim("tenant_id", "T1")
        ], "TestAuth", ClaimTypes.Name, ClaimTypes.Role)));

    private static ODataHandler CreateHandler()
    {
        var metadataRepo = new InMemoryTableMetadataRepository(
            Meta(GrantedLookingProduct),
            Meta(InactiveProduct, active: false),
            Meta(ProcedureProduct, kind: DiscoveryObjectKind.Procedure),
            Meta(UngrantedTable));

        var service = new GatewayExecutionService(
            metadataRepo,
            new InMemoryConsentRepository(),
            new InMemoryAuditLogRepository(),
            StubConsentResolutionService.Fixed(TableAccessDecision.Denied(UngrantedTable, [Denied])),
            new InMemoryConsentCacheService(),
            StubColumnMaskingProvider.Null,
            options: Options.Create(new GatewayOptions()),
            dataSourceExecutors: []);

        return ODataHandlerTestFactory.Create(metadataRepo, service, NullLogger<ODataHandler>.Instance, new TestHostEnvironment(Environments.Production));
    }

    private static async Task<ODataQueryResult> QueryAsync(TableIdentifier table)
    {
        var result = await CreateHandler().ExecuteEntitySetQueryAsync(
            User(), BaseUrl, table, top: 10, skip: 0, select: null, includeCount: false, headers: null);
        return result;
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("ungrantedProduct")]
    [InlineData("missingProduct")]
    [InlineData("inactiveProduct")]
    [InlineData("ungrantedTable")]
    [InlineData("missingTable")]
    public async Task QualifiedRoute_UngrantedProduct_MissingProduct_InactiveProduct_UngrantedTable_MissingTable_Production_Identical403AccessDenied(string which)
    {
        var table = which switch
        {
            "ungrantedProduct" => GrantedLookingProduct,
            "missingProduct" => MissingProduct,
            "inactiveProduct" => InactiveProduct,
            "ungrantedTable" => UngrantedTable,
            _ => MissingTable
        };

        var result = await QueryAsync(table);

        result.Success.ShouldBeFalse();
        result.StatusCode.ShouldBe(403);
        result.ErrorCode.ShouldBe("ACCESS_DENIED");
        result.ErrorMessage.ShouldBe(Denied);
        Json(result.Payload).ShouldBe(DeniedPayload);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FlatRoute_Ungranted_And_Missing_Production_Identical403()
    {
        // The flat route resolves a name inside the caller's authorized set, so an ungranted and a missing name both stay unresolved.
        var handler = CreateHandler();
        var services = new ServiceCollection()
            .AddSingleton<IHostEnvironment>(new TestHostEnvironment(Environments.Production))
            .BuildServiceProvider();

        var bodies = new List<string>();
        foreach (var name in new[] { "sales_dbo_secrets", "sales_dbo_nothing" })
        {
            var context = new DefaultHttpContext { RequestServices = services, User = User() };
            var result = await ODataEndpoints.HandleFlatEntitySetRequestAsync(name, handler, context);

            result.ShouldBeAssignableTo<IStatusCodeHttpResult>()!.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
            bodies.Add(JsonSerializer.Serialize(result.ShouldBeAssignableTo<IValueHttpResult>()!.Value));
        }

        bodies[0].ShouldBe(bodies[1]);
        bodies[0].ShouldContain("ACCESS_DENIED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task KindCheck_ProcedureProduct_Production_SameBodyAsMissing()
    {
        var procedure = await QueryAsync(ProcedureProduct);
        var missing = await QueryAsync(MissingProduct);

        procedure.StatusCode.ShouldBe(403);
        procedure.ErrorCode.ShouldBe(missing.ErrorCode);
        procedure.ErrorMessage.ShouldBe(missing.ErrorMessage);
        Json(procedure.Payload).ShouldBe(Json(missing.Payload));
        Json(procedure.Payload).ShouldBe(DeniedPayload);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Production_Response_ContainsNoProductOrTableName_NoPRODUCT_Code()
    {
        foreach (var table in new[] { GrantedLookingProduct, MissingProduct, InactiveProduct, ProcedureProduct, UngrantedTable, MissingTable })
        {
            var result = await QueryAsync(table);
            var text = Json(result.Payload) + "|" + result.ErrorCode + "|" + result.ErrorMessage;

            text.ShouldNotContain("PRODUCT_");
            text.ShouldNotContain("kpi");
            text.ShouldNotContain("retired");
            text.ShouldNotContain("secrets");
            text.ShouldNotContain("nothing");
            text.ShouldNotContain("gone");
            text.ShouldNotContain("proc");
        }
    }
}
