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
    public void ChangedConsumerSetting_IsReported()
    {
        var options = new GatewayOptions
        {
            CdcStream = new CdcStreamOptions { Consumers = new CdcStreamConsumersOptions { IdentityMaxAgeDays = 7 } }
        };

        InertOptionWarnings.Collect(options).ShouldHaveSingleItem().ShouldContain("Consumers");
    }
}
