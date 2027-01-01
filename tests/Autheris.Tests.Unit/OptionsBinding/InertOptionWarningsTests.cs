using System.Collections.Generic;
using Autheris.Api.Configuration;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.OptionsBinding;

[Trait("Category", "Security")]
public sealed class InertOptionWarningsTests
{
    [Fact]
    public void DefaultSubqueryStrategy_ProducesNoWarning()
    {
        InertOptionWarnings.Collect(new GatewayOptions()).ShouldBeEmpty();
    }

    [Fact]
    public void UnknownWorkflowProfile_IsReported()
    {
        var options = new GatewayOptions
        {
            Classification = new ClassificationOptions { Workflow = new WorkflowOptions { ActiveProfile = "NO_SUCH_PROFILE" } }
        };

        InertOptionWarnings.Collect(options).ShouldHaveSingleItem().ShouldContain("ActiveProfile");
    }

    [Fact]
    public void SettingsThatNothingReads_AreReported()
    {
        var options = new GatewayOptions
        {
            RateLimiting = new RateLimitingOptions { PreAuthIpRateLimit = new PreAuthIpRateLimitOptions { QueueLimit = 5 } },
            Webhooks = new WebhooksOptions { Subscriptions = [new WebhookSubscription { Id = "a" }, new WebhookSubscription { Id = "b", PropagateTraceContext = true }] },
            WebSql = new WebSqlOptions { CrossSource = new CrossSourceOptions { MaxTablesPerSubtree = 5 } }
        };

        var warnings = InertOptionWarnings.Collect(options);

        warnings.Count.ShouldBe(3);
        warnings[0].ShouldContain("QueueLimit");
        warnings[1].ShouldContain("PropagateTraceContext");
        warnings[2].ShouldContain("MaxTablesPerSubtree");
    }

    [Fact]
    public void ChangedConsumerSetting_IsReported()
    {
        var options = new GatewayOptions
        {
            CdcStream = new CdcStreamOptions { Consumers = new CdcStreamConsumersOptions { IdentityMaxAgeDays = 7 } }
        };

        InertOptionWarnings.Collect(options).ShouldHaveSingleItem().ShouldContain("Consumers");
    }
}
