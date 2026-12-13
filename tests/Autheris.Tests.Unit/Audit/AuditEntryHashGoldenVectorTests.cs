namespace Autheris.Tests.Unit.Audit;

using System;
using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Audit;
using Shouldly;
using Xunit;

/// <summary>
/// Guards the allocation-free audit hashing path: the digest must stay byte-identical to hashing the UTF-8 bytes of
/// <see cref="AuditCanonicalizer.BuildCanonicalPayload"/>, for SHA-256 and HMAC-SHA-256, with and without a sequence.
/// </summary>
[Trait("Category", "Security")]
public sealed class AuditEntryHashGoldenVectorTests
{
    private static readonly byte[] Key = Encoding.UTF8.GetBytes("audit-key-0123456789");
    private static readonly DateTimeOffset At = new DateTimeOffset(2026, 11, 17, 10, 20, 30, TimeSpan.Zero).AddTicks(1234567);
    private const string Id = "11111111-2222-3333-4444-555555555555";

    [Fact]
    public void Hmac_sequenced_matches_golden_vector()
    {
        string hash = AuditChainEngine.ComputeEntryHash(
            Key, 7, Id, "GENESIS_00", At, "AUTH", "S-1-5-21-1", "dbo.orders", "region", "ALLOW", "trace-1", "{\"a\":\"x|y\\n\"}");
        hash.ShouldBe("102F508AFB4DC8F2577FA2B40354A39C77563FECF8F8601F05BC8DA0C7992CC5");
    }

    [Fact]
    public void Sha256_sequenced_matches_golden_vector()
    {
        string hash = AuditChainEngine.ComputeEntryHash(
            null, 7, Id, "GENESIS_00", At, "AUTH", "S-1-5-21-1", "dbo.orders", "region", "ALLOW", "trace-1", "{\"a\":\"x|y\\n\"}");
        hash.ShouldBe("9E16DC5300A27307947DA839F2810924C58EB8D90D36C12B0560A62DA6C6E4AA");
    }

    [Fact]
    public void Hmac_unsequenced_with_escapes_unicode_and_nulls_matches_golden_vector()
    {
        string hash = AuditCanonicalizer.ComputeEntryHash(
            Key, null, Id, "GENESIS_00", At, "é|\t\r\n\\", "ü😀", null, "", null, null, null);
        hash.ShouldBe("FD0A5F1EB360481E1A3FEE24D74ECB65D4466D7F629836475BF23F078F48AFA2");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(300)]
    [InlineData(5000)]
    [InlineData(70000)]
    public void Digest_equals_hash_of_the_canonical_payload_for_any_details_length(int detailsLength)
    {
        var details = new StringBuilder();
        for (int i = 0; i < detailsLength; i++)
        {
            details.Append(i % 7 switch { 0 => '|', 1 => '\\', 2 => '\n', 3 => 'é', 4 => '\t', _ => 'x' });
        }

        string payload = AuditCanonicalizer.BuildCanonicalPayload(
            42, Id, "prev", At, "EV", "S-1", "t", "c", "DENY", "tr", details.ToString());
        byte[] bytes = Encoding.UTF8.GetBytes(payload);

        AuditChainEngine.ComputeEntryHash(Key, 42, Id, "prev", At, "EV", "S-1", "t", "c", "DENY", "tr", details.ToString())
            .ShouldBe(Convert.ToHexString(HMACSHA256.HashData(Key, bytes)));
        AuditChainEngine.ComputeEntryHash(null, 42, Id, "prev", At, "EV", "S-1", "t", "c", "DENY", "tr", details.ToString())
            .ShouldBe(Convert.ToHexString(SHA256.HashData(bytes)));
    }

    [Fact]
    public void Empty_non_null_key_stays_an_hmac_key_in_the_canonicalizer()
    {
        string payload = AuditCanonicalizer.BuildCanonicalPayload(1, Id, "p", At, "E", "a", "t", "c", "d", "tr", "{}");
        AuditCanonicalizer.ComputeEntryHash(Array.Empty<byte>(), 1, Id, "p", At, "E", "a", "t", "c", "d", "tr", "{}")
            .ShouldBe(Convert.ToHexString(HMACSHA256.HashData(Array.Empty<byte>(), Encoding.UTF8.GetBytes(payload))));
    }
}
