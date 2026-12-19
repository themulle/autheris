namespace Autheris.Tests.Unit.Policy;

using System;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class FederatedMaskingPolicyTests
{
    [Fact]
    public void IsUnmappedResultMaskingEnabled_NullOptions_ThrowsArgumentNullException()
    {
        Should.Throw<ArgumentNullException>(() => FederatedMaskingPolicy.IsUnmappedResultMaskingEnabled(null!));
    }

    [Theory]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    public void IsUnmappedResultMaskingEnabled_ReturnsExpectedResult(
        bool enableResultMasking,
        bool disableColumnMasking,
        bool expected)
    {
        var options = new GatewayOptions
        {
            Insecure = new InsecureGettingStartedOptions
            {
                danger_disable_column_masking = disableColumnMasking
            },
            Federation = new FederationOptions
            {
                EnableResultMasking = enableResultMasking
            }
        };

        FederatedMaskingPolicy.IsUnmappedResultMaskingEnabled(options).ShouldBe(expected);
    }
}
