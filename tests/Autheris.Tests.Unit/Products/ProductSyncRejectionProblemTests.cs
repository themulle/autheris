using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Products.Sync;
using Autheris.Application.Security;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

/// <summary>
/// A rejected Git sync commit answers 422 with its documented stable code and the machine-readable reason (issue #1636): a client
/// tells a content rejection from a technical failure without parsing the English detail.
/// </summary>
public sealed class ProductSyncRejectionProblemTests
{
    private const string Commit1 = "0123456789abcdef";
    private const string Commit2 = "fedcba9876543210";

    private const string OrdersViewYaml =
        "schema: sales\nname: orders_view\nkind: view\nproduct_owner: S-1-5-21-1001\nlimits:\n  max_rows: 1000\ndefinition: |\n  SELECT o.id, o.total FROM crm.public.orders o\n";

    private readonly ProductHarness _h = new();
    private readonly ProductSyncService _sync;

    public ProductSyncRejectionProblemTests()
    {
        _h.Owned[ProductHarness.Alice.Value] = [ProductHarness.Orders, ProductHarness.Customers];
        _sync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
    }

    [Fact]
    public void Both_sync_rejection_codes_are_registered_so_they_reach_the_client()
    {
        ApiErrorCodes.Resolve(StatusCodes.Status422UnprocessableEntity, ProductSyncRejectedException.StableCode).ShouldBe("PRODUCT_SYNC_REJECTED");
        ApiErrorCodes.Resolve(StatusCodes.Status422UnprocessableEntity, HttpApiSyncRejectedException.StableCode).ShouldBe("HTTP_API_SYNC_REJECTED");
    }

    [Fact]
    public async Task Product_sync_plan_rejection_carries_code_and_reason()
    {
        var body = JsonSerializer.Serialize(new { commit = Commit1, kind = "products", files = Array.Empty<object>() });

        var result = await ProductEndpoints.SyncAsync(CreateEndpointContext(body, dryRun: true), _sync);

        var problem = ProblemOf(result, StatusCodes.Status422UnprocessableEntity);
        problem.GetProperty("code").GetString().ShouldBe("PRODUCT_SYNC_REJECTED");
        problem.GetProperty("reason").GetString().ShouldBe(ProductSyncReasons.EmptyCommit);
        problem.TryGetProperty("fileIndex", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Product_sync_apply_rejection_carries_code_and_reason()
    {
        await _sync.ApplyAsync(new ProductSyncRequest(
            _h.Caller(ProductHarness.SyncIdentity, viaSync: true),
            Commit1,
            [new ProductSyncFile("sales/orders.product.yaml", OrdersViewYaml)],
            Repository: "org/sales-repo"));
        var body = JsonSerializer.Serialize(new
        {
            commit = Commit2,
            kind = "products",
            repository = "org/sales-repo",
            retire = new[] { "org/sales-repo" },
            files = Array.Empty<object>()
        });

        var result = await ProductEndpoints.SyncAsync(CreateEndpointContext(body), _sync);

        var problem = ProblemOf(result, StatusCodes.Status422UnprocessableEntity);
        problem.GetProperty("code").GetString().ShouldBe("PRODUCT_SYNC_REJECTED");
        problem.GetProperty("reason").GetString().ShouldBe(ProductSyncReasons.PlanHashRequired);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Product_sync_rejection_body_never_carries_file_content()
    {
        const string marker = "secret_marker_value";
        var body = JsonSerializer.Serialize(new
        {
            commit = Commit1,
            kind = "products",
            files = new[]
            {
                new { path = "sales/orders.product.yaml", content = OrdersViewYaml },
                new { path = "sales/broken.product.yaml", content = $"schema: [{marker}\n  : :" }
            }
        });

        var result = await ProductEndpoints.SyncAsync(CreateEndpointContext(body, dryRun: true), _sync);

        var problem = ProblemOf(result, StatusCodes.Status422UnprocessableEntity);
        problem.GetProperty("code").GetString().ShouldBe("PRODUCT_SYNC_REJECTED");
        problem.GetProperty("reason").GetString().ShouldBe(ProductSyncReasons.YamlInvalid);
        problem.GetProperty("fileIndex").GetInt32().ShouldBe(1);
        problem.GetRawText().ShouldNotContain(marker);
        problem.GetRawText().ShouldNotContain("broken.product.yaml");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Write_procedure_on_postgresql_answers_dedicated_reason_without_source_details()
    {
        // the dedicated reason belongs to the closed set, so it reaches the client; the answer carries nothing but code, reason and file index
        var problem = Serialize(ApiProblems.Unprocessable(
            ApiErrorCodes.ProductSyncRejected,
            "The commit was rejected; nothing was applied.",
            null,
            SyncRejectionProblem.Extensions(ProductSyncReasons.ProcedureWriteDialectUnsupported, 2)));

        problem.GetProperty("code").GetString().ShouldBe("PRODUCT_SYNC_REJECTED");
        problem.GetProperty("reason").GetString().ShouldBe("PROCEDURE_WRITE_DIALECT_UNSUPPORTED");
        problem.GetProperty("fileIndex").GetInt32().ShouldBe(2);
        problem.GetRawText().ShouldNotContain("Host=");
        problem.GetRawText().ShouldNotContain("PostgreSql");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("<script>alert(1)</script>")]
    [InlineData("plan_hash_required")]
    [InlineData("UNKNOWN_REASON")]
    [InlineData("S-1-5-21-1001")]
    [InlineData("")]
    [InlineData(null)]
    public void Sync_rejection_never_echoes_an_unknown_or_input_derived_reason(string? reason)
    {
        var problem = Serialize(ApiProblems.Unprocessable(
            ApiErrorCodes.ProductSyncRejected, "The commit was rejected; nothing was applied.", null, SyncRejectionProblem.Extensions(reason, 0)));

        problem.TryGetProperty("reason", out _).ShouldBeFalse();
        problem.GetProperty("fileIndex").GetInt32().ShouldBe(0);
        if (!string.IsNullOrEmpty(reason))
        {
            problem.GetRawText().ShouldNotContain(reason);
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    [InlineData(null)]
    public void Sync_rejection_omits_a_negative_file_index(int? fileIndex)
    {
        var extensions = SyncRejectionProblem.Extensions(HttpApiSyncReasons.StaleCommit, fileIndex);

        extensions.ShouldNotContainKey("fileIndex");
        extensions["reason"].ShouldBe(HttpApiSyncReasons.StaleCommit);
    }

    [Fact]
    public void Every_declared_reason_constant_is_echoed()
    {
        foreach (var type in new[] { typeof(ProductSyncReasons), typeof(HttpApiSyncReasons) })
        {
            foreach (var field in type.GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static))
            {
                var value = (string)field.GetRawConstantValue()!;
                SyncRejectionProblem.IsKnownReason(value).ShouldBeTrue(value);
            }
        }
    }

    private static JsonElement ProblemOf(IResult result, int expectedStatus)
    {
        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(expectedStatus);
        return Serialize(result);
    }

    private static JsonElement Serialize(IResult result) => JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value!);

    private static DefaultHttpContext CreateEndpointContext(string body, bool dryRun = false)
    {
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, ProductHarness.SyncIdentity.Value)], "test");
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(identity) };
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = ProductHarness.SyncIdentity,
            TenantId = ProductHarness.Tenant,
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(["DataProductSync"]),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Test"
        };
        if (dryRun)
        {
            context.Request.QueryString = new QueryString("?dryRun=true");
        }

        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Request.ContentType = "application/json";
        return context;
    }
}
