using System;
using System.Linq;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// #1935: the composed host maps exactly one secret write route, <c>PUT /api/v1/catalog/secrets</c>. It requires an authenticated caller
/// (the per-kind policy is decided in the handler), carries the fail-closed <c>SECRET_WRITTEN</c> audit policy and a body limit, and no other
/// route writes secrets.
/// </summary>
[Collection("HostStartupSequential")]
public sealed class SecretRouteContractTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void SecretWriteRoute_RequiresAuthentication_IsAuditedFailClosed_AndIsTheOnlySecretsRoute()
    {
        using var inventory = RuntimeEndpointInventory.Build();

        var routes = inventory.Routes
            .Where(r => (r.RoutePattern.RawText ?? string.Empty).Contains("secrets", StringComparison.OrdinalIgnoreCase))
            .ToList();

        var route = routes.ShouldHaveSingleItem();
        route.RoutePattern.RawText!.TrimEnd('/').ShouldBe("/api/v1/catalog/secrets");
        route.Metadata.GetMetadata<IHttpMethodMetadata>()!.HttpMethods.ShouldBe(["PUT"]);
        route.Metadata.GetOrderedMetadata<IAuthorizeData>().ShouldNotBeEmpty();
        route.Metadata.GetMetadata<IAllowAnonymous>().ShouldBeNull();
        var audit = route.Metadata.GetMetadata<AuditPolicy>().ShouldNotBeNull();
        audit.EventType.ShouldBe(AuditEventTypes.SecretWritten);
        AuditPolicyTable.For(AuditEventTypes.SecretWritten).ShouldBe(AuditFailurePolicy.FailClosed);
        route.Metadata.GetMetadata<IRequestSizeLimitMetadata>().ShouldNotBeNull().MaxRequestBodySize.ShouldBe(64 * 1024);
    }
}
