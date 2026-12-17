namespace Autheris.Tests.Unit.Dbt;

using System;
using System.Security.Cryptography;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Security;
using Shouldly;
using Xunit;

/// <summary>The dbt Cloud wire format (body-only HMAC-SHA256; bare hex in <c>Authorization</c>) on the shared <see cref="InboundWebhookVerifier"/>.</summary>
[Trait("Category", "Security")]
public sealed class DbtCloudWebhookSignatureTests
{
    private const string Secret = "super-secret-dbt-token-12345";
    private const string Payload = """{"eventId":"evt_1","eventType":"job_run.completed"}""";

    internal static string Hex(string payload, string secret) =>
        Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();

    private static bool Verify(string payload, string? signature, string? secret, bool bypass = false, bool allowSha256Prefix = true)
    {
        // The replay store is covered by InboundWebhookVerifierTests; here only the signature format is under test.
        var profile = WebhookEndpoints.DbtCloudProfile with { UsesReplayStore = false };
        var secretBytes = string.IsNullOrWhiteSpace(secret) ? [] : Encoding.UTF8.GetBytes(secret);
        return new InboundWebhookVerifier(null)
            .VerifyAsync(profile, Encoding.UTF8.GetBytes(payload), new InboundWebhookDelivery(signature, allowSha256Prefix), secretBytes, bypass)
            .AsTask().GetAwaiter().GetResult().IsVerified;
    }

    [Fact]
    public void ValidateSignature_WithValidHmac_ReturnsTrue()
    {
        var signature = Hex(Payload, Secret);

        Verify(Payload, signature, Secret).ShouldBeTrue();
        Verify(Payload, "sha256=" + signature, Secret).ShouldBeTrue();
        Verify(Payload, signature.ToUpperInvariant(), Secret).ShouldBeTrue();
    }

    [Fact]
    public void ValidateSignature_WithInvalidHmac_ReturnsFalse()
    {
        var invalid = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

        Verify(Payload, invalid, Secret).ShouldBeFalse();
        Verify(Payload, Hex(Payload, "other-secret"), Secret).ShouldBeFalse();
        Verify(Payload + " ", Hex(Payload, Secret), Secret).ShouldBeFalse();
    }

    [Fact]
    public void Invalid_or_missing_signature_header_is_rejected()
    {
        Verify(Payload, "invalid-sig", Secret).ShouldBeFalse();
        Verify(Payload, null, Secret).ShouldBeFalse();
        Verify(Payload, "  ", Secret).ShouldBeFalse();
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData(null)]
    public void Blank_secret_rejects_every_signature(string? secret)
    {
        Verify(Payload, Hex(Payload, string.Empty), secret).ShouldBeFalse();
        Verify(Payload, Hex(Payload, Secret), secret).ShouldBeFalse();
    }

    [Theory]
    [InlineData("zz")]
    [InlineData("abc")]
    [InlineData("0123456789abcdef")]
    [InlineData("gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg")]
    public void Non_hex_or_wrong_length_value_is_rejected(string header)
    {
        Verify(Payload, header, Secret).ShouldBeFalse();
        Verify(Payload, "sha256=" + header, Secret).ShouldBeFalse();
    }

    [Fact]
    public void Prefix_is_rejected_when_not_allowed()
    {
        var signature = Hex(Payload, Secret);

        Verify(Payload, "sha256=" + signature, Secret, allowSha256Prefix: false).ShouldBeFalse();
        Verify(Payload, signature, Secret, allowSha256Prefix: false).ShouldBeTrue();
    }

    [Fact]
    public void Bypass_is_the_only_way_to_accept_an_unverified_payload()
    {
        Verify(Payload, "invalid", Secret, bypass: true).ShouldBeTrue();
        Verify(Payload, "invalid", string.Empty, bypass: true).ShouldBeTrue();
        Verify(Payload, "invalid", Secret, bypass: false).ShouldBeFalse();
    }
}
