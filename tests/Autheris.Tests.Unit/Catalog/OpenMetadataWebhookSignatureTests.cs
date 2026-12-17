namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Security.Cryptography;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Security;
using Shouldly;
using Xunit;

/// <summary>The OpenMetadata wire format (body-only HMAC-SHA256, optional <c>sha256=</c>) on the shared <see cref="InboundWebhookVerifier"/>.</summary>
[Trait("Category", "Security")]
public sealed class OpenMetadataWebhookSignatureTests
{
    private const string Secret = "my-om-secret-for-unit-tests";
    private const string Payload = """{"eventType":"entityUpdated","entityType":"table"}""";

    private static string Hex(string payload, string secret) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(payload)));

    private static InboundWebhookVerification Verify(string payload, string? signature, string? secret, bool bypass = false)
    {
        // The replay store is covered by InboundWebhookVerifierTests; here only the signature format is under test.
        var profile = WebhookEndpoints.OpenMetadataProfile with { UsesReplayStore = false };
        var secretBytes = string.IsNullOrWhiteSpace(secret) ? [] : Encoding.UTF8.GetBytes(secret);
        return new InboundWebhookVerifier(null)
            .VerifyAsync(profile, Encoding.UTF8.GetBytes(payload), new InboundWebhookDelivery(signature), secretBytes, bypass)
            .AsTask().GetAwaiter().GetResult();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Valid_hmac_with_and_without_sha256_prefix_accepted()
    {
        var validHex = Hex(Payload, Secret);

        Verify(Payload, validHex, Secret).IsVerified.ShouldBeTrue();
        Verify(Payload, $"sha256={validHex}", Secret).IsVerified.ShouldBeTrue();
        Verify(Payload, validHex.ToUpperInvariant(), Secret).IsVerified.ShouldBeTrue();
        Verify(Payload + " ", validHex, Secret).IsVerified.ShouldBeFalse();
        Verify(Payload, validHex, "wrong-secret").IsVerified.ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("invalid_sig")]
    [InlineData("zz")]
    [InlineData("abcdef")]
    [InlineData("gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg")]
    [InlineData(null)]
    [InlineData("   ")]
    public void Non_hex_or_wrong_length_signature_rejected(string? signature)
    {
        Verify(Payload, signature, Secret).IsVerified.ShouldBeFalse();
        if (signature is not null)
        {
            Verify(Payload, "sha256=" + signature, Secret).IsVerified.ShouldBeFalse();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Literal_bypassed_signature_is_rejected_when_bypass_off()
    {
        Verify("{}", "bypassed", Secret).IsVerified.ShouldBeFalse();
        Verify("{}", "bypassed", Secret, bypass: true).IsVerified.ShouldBeTrue();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void Blank_secret_returns_false(string? secret)
    {
        Verify(Payload, Hex(Payload, string.Empty), secret).IsVerified.ShouldBeFalse();
        Verify(Payload, Hex(Payload, Secret), secret).IsVerified.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Exception_returns_false_without_secret_in_log()
    {
        const string sensitiveSecret = "super-sensitive-om-secret-999";
        var validHex = Hex("{\"other\":1}", sensitiveSecret);

        var result = Verify(Payload, validHex, sensitiveSecret);

        result.IsVerified.ShouldBeFalse();
        result.Reason.ShouldBe("SIGNATURE");
        result.Reason.ShouldNotContain(sensitiveSecret);
        result.Reason.ShouldNotContain(validHex);
    }
}
