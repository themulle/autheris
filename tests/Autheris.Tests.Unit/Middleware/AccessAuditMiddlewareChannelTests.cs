using Autheris.Api.Middleware;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Middleware;

[Trait("Category", "Security")]
public sealed class AccessAuditMiddlewareChannelTests
{
    [Theory]
    [InlineData("/api/v1/webhooks/openmetadata")]
    [InlineData("/api/v1/webhooks/dbt-cloud")]
    [InlineData("/API/V1/WEBHOOKS/dbt-cloud")]
    public void V1Webhooks_AreWebhookChannel(string path)
    {
        // SEC-1624-07
        AccessAuditMiddleware.ResolvePathChannel(path).ShouldBe("Webhook");
    }

    [Theory]
    [InlineData("/api/webhooks/openmetadata")]
    [InlineData("/api/v1/governance/principals")]
    [InlineData("/api/v1/me/session")]
    [InlineData("/api/v1/auth/login")]
    [InlineData("/api/v1/dev/info")]
    public void OtherPaths_AreRestChannel(string path) =>
        AccessAuditMiddleware.ResolvePathChannel(path).ShouldBe("REST");
}
