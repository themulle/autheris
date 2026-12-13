namespace Autheris.Tests.Unit.Data;

using Autheris.Application.Services;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>VF-12: read paths scope HMAC pseudonyms with the configured DataMasking:HmacKeyId, never the literal "default".</summary>
public sealed class HmacKeyIdScopingVf12Tests
{
    [Fact]
    public void MaskingProvider_ExposesTheConfiguredHmacKeyId()
    {
        IColumnMaskingProvider provider = new ColumnMaskingProvider(Options.Create(new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacKeyId = "key-rotated-7" }
        }));

        provider.DefaultHmacKeyId.ShouldBe("key-rotated-7");
    }

    [Fact]
    public void WithEffectiveHmacKeyId_WithProviderKeyId_UsesItInsteadOfDefault()
    {
        var rule = new MaskingRule { RuleType = "HMAC_SHA256" };

        var scoped = GatewayExecutionService.WithEffectiveHmacKeyId(rule, "key-rotated-7");

        scoped.HmacKeyId.ShouldBe("key-rotated-7");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void WithEffectiveHmacKeyId_WithoutKeyId_FallsBackToDefault(string? keyId)
    {
        var scoped = GatewayExecutionService.WithEffectiveHmacKeyId(new MaskingRule { RuleType = "HMAC_SHA256" }, keyId);

        scoped.HmacKeyId.ShouldBe("default");
    }
}
