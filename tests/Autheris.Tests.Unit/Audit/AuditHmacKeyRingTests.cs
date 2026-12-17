using System.Data;
using System.Globalization;
using System.Security.Cryptography;
using Autheris.Domain.Common;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Audit;

/// <summary>Audit HMAC key rotation (#1862): entries verify with the key their key id names; unknown ids and tampering fail closed.</summary>
public sealed class AuditHmacKeyRingTests
{
    private static readonly byte[] LegacyKey = RandomNumberGenerator.GetBytes(32);
    private static readonly byte[] KeyV1 = RandomNumberGenerator.GetBytes(32);
    private static readonly byte[] KeyV2 = RandomNumberGenerator.GetBytes(32);

    private sealed record Row(long Seq, string Id, string OccurredAt, string PrevHash, string EntryHash, string DetailsJson, string? KeyId);

    private static List<Row> Chain(params (byte[] Key, string? KeyId)[] writers)
    {
        var rows = new List<Row>();
        var prev = AuditSqlCore.AuditGenesisHash;
        for (int i = 0; i < writers.Length; i++)
        {
            var seq = i + 1L;
            var id = Guid.NewGuid().ToString();
            var at = new DateTimeOffset(2026, 12, 17, 10, 0, i, TimeSpan.Zero);
            var details = "{\"n\":" + seq.ToString(CultureInfo.InvariantCulture) + "}";
            var hash = AuditSqlCore.ComputeAuditEntryHash(writers[i].Key, seq, id, prev, at, "QUERY", "S-1", "T", null, "ALLOW", "trace", details);
            rows.Add(new Row(seq, id, UtcTimestamp.ToText(at), prev, hash, details, writers[i].KeyId));
            prev = hash;
        }

        return rows;
    }

    private static async Task<(bool Success, string? Violation)> VerifyAsync(IEnumerable<Row> rows, AuditHmacKeyRing ring)
    {
        using var table = new DataTable();
        foreach (var name in new[] { "id", "occurred_at", "event_type", "actor_sid", "target_table", "target_column", "decision", "trace_id", "details_json", "prev_hash", "entry_hash" })
        {
            table.Columns.Add(name, typeof(string));
        }

        table.Columns.Add("seq", typeof(long));
        table.Columns.Add("key_id", typeof(string));
        foreach (var r in rows)
        {
            table.Rows.Add(r.Id, r.OccurredAt, "QUERY", "S-1", "T", DBNull.Value, "ALLOW", "trace", r.DetailsJson, r.PrevHash, r.EntryHash, r.Seq, (object?)r.KeyId ?? DBNull.Value);
        }

        await using var reader = table.CreateDataReader();
        string? violation = null;
        var result = await AuditSqlCore.VerifyAuditRowsAsync(reader, null, null, 0, string.Empty, ring, v => violation ??= v, CancellationToken.None);
        return (result.Success, violation);
    }

    private static AuditHmacKeyRing RotatedRing() =>
        AuditHmacKeyRing.Create("v2", KeyV2, new Dictionary<string, byte[]> { ["legacy"] = LegacyKey, ["v1"] = KeyV1 });

    [Fact]
    [Trait("Category", "Security")]
    public async Task Rows_signed_with_rotated_keys_verify_by_key_id()
    {
        var rows = Chain((LegacyKey, null), (LegacyKey, null), (KeyV1, "v1"), (KeyV1, "v1"), (KeyV2, "v2"));

        var (success, violation) = await VerifyAsync(rows, RotatedRing());

        success.ShouldBeTrue(violation);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Unknown_key_id_fails_closed()
    {
        var unknown = RandomNumberGenerator.GetBytes(32);
        var rows = Chain((KeyV1, "v1"), (unknown, "v9"));

        var (success, violation) = await VerifyAsync(rows, RotatedRing());

        success.ShouldBeFalse();
        violation.ShouldNotBeNull().ShouldContain("Unknown audit HMAC key id at position 2");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Removed_retired_key_fails_closed_instead_of_falling_back()
    {
        var rows = Chain((KeyV1, "v1"), (KeyV2, "v2"));
        var ringWithoutV1 = AuditHmacKeyRing.Create("v2", KeyV2, null);

        var (success, violation) = await VerifyAsync(rows, ringWithoutV1);

        success.ShouldBeFalse();
        violation.ShouldNotBeNull().ShouldContain("position 1");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Tampered_entry_fails_under_rotated_keys()
    {
        var rows = Chain((LegacyKey, null), (KeyV1, "v1"), (KeyV2, "v2"));
        rows[1] = rows[1] with { DetailsJson = "{\"n\":99}" };

        var (success, violation) = await VerifyAsync(rows, RotatedRing());

        success.ShouldBeFalse();
        violation.ShouldNotBeNull().ShouldContain("Invalid entry_hash at position 2");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Relabelled_key_id_fails()
    {
        var rows = Chain((KeyV1, "v1"), (KeyV2, "v2"));
        rows[1] = rows[1] with { KeyId = "v1" };

        (await VerifyAsync(rows, RotatedRing())).Success.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Rows_without_key_id_verify_with_legacy_key_only()
    {
        var rows = Chain((KeyV1, null));

        (await VerifyAsync(rows, RotatedRing())).Success.ShouldBeFalse();
        (await VerifyAsync(Chain((LegacyKey, null)), RotatedRing())).Success.ShouldBeTrue();
    }

    [Fact]
    public async Task Without_a_legacy_entry_rows_without_key_id_use_the_active_key()
    {
        var ring = AuditHmacKeyRing.Create("v1", KeyV1, null);

        (await VerifyAsync(Chain((KeyV1, null), (KeyV1, "v1")), ring)).Success.ShouldBeTrue();
        ring.LegacyKey.ShouldBe(KeyV1);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("legacy")]
    [InlineData("has space")]
    [InlineData("x/y")]
    public void Malformed_or_reserved_active_key_id_is_rejected(string keyId) =>
        Should.Throw<InvalidOperationException>(() => AuditHmacKeyRing.Create(keyId, KeyV1, null));

    [Fact]
    public void Retired_key_repeating_the_active_id_is_rejected() =>
        Should.Throw<InvalidOperationException>(() => AuditHmacKeyRing.Create("v1", KeyV1, new Dictionary<string, byte[]> { ["v1"] = KeyV2 }));

    [Fact]
    public void Verification_keys_start_with_the_active_key_and_are_distinct()
    {
        var keys = RotatedRing().VerificationKeys().ToList();

        keys[0].ShouldBe(KeyV2);
        keys.Count.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Anchor_signed_with_a_retired_key_verifies_and_a_forged_one_does_not()
    {
        var store = new InMemoryAuditChainAnchorStore();
        store.Save(AuditSqlCore.CreateSignedAnchor(KeyV1, 7, "hash-7"));

        AuditSqlCore.TryLoadVerifiedAnchor(store, [KeyV2, KeyV1], null, out var invalid).ShouldNotBeNull();
        invalid.ShouldBeFalse();

        AuditSqlCore.TryLoadVerifiedAnchor(store, [KeyV2], null, out invalid).ShouldBeNull();
        invalid.ShouldBeTrue();
    }
}
