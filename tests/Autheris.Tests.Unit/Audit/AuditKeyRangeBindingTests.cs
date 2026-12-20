using System.Data;
using System.Globalization;
using System.Security.Cryptography;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Audit;

/// <summary>
/// #2011: two-phase audit HMAC key rotation (a verify-only next key) and audit keys bound to their sequence range: keys follow their
/// role order along the chain, a key never returns, and anchors and purge checkpoints verify only with a key valid at their position.
/// </summary>
public sealed class AuditKeyRangeBindingTests
{
    private static readonly byte[] KeyV1 = RandomNumberGenerator.GetBytes(32);
    private static readonly byte[] KeyV2 = RandomNumberGenerator.GetBytes(32);
    private static readonly byte[] KeyV3 = RandomNumberGenerator.GetBytes(32);

    private sealed record Row(long Seq, string Id, string OccurredAt, string PrevHash, string EntryHash, string DetailsJson, string? KeyId);

    private static List<Row> Chain(params (byte[] Key, string? KeyId)[] writers)
    {
        var rows = new List<Row>();
        var prev = AuditSqlCore.AuditGenesisHash;
        for (int i = 0; i < writers.Length; i++)
        {
            var seq = i + 1L;
            var id = Guid.NewGuid().ToString();
            var at = new DateTimeOffset(2026, 12, 20, 10, 0, i, TimeSpan.Zero);
            var details = "{\"n\":" + seq.ToString(CultureInfo.InvariantCulture) + "}";
            var hash = AuditSqlCore.ComputeAuditEntryHash(writers[i].Key, seq, id, prev, at, "QUERY", "S-1", "T", null, "ALLOW", "trace", details);
            rows.Add(new Row(seq, id, UtcTimestamp.ToText(at), prev, hash, details, writers[i].KeyId));
            prev = hash;
        }

        return rows;
    }

    private static async Task<(bool Success, string? Violation)> VerifyAsync(
        IEnumerable<Row> rows,
        AuditHmacKeyRing ring,
        AuditChainAnchor? anchor = null,
        AuditHmacKey? anchorKey = null,
        AuditPurgeCheckpoint? checkpoint = null,
        AuditHmacKey? checkpointKey = null)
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
        var result = await AuditSqlCore.VerifyAuditRowsAsync(
            reader, checkpoint, anchor, 0, string.Empty, ring, v => violation ??= v, CancellationToken.None, null, anchorKey, checkpointKey);
        return (result.Success, violation);
    }

    private static AuditHmacKeyRing PhaseOneRing() => AuditHmacKeyRing.Create("v1", KeyV1, null, "v2", KeyV2);

    private static AuditHmacKeyRing PhaseTwoRing() => AuditHmacKeyRing.Create("v2", KeyV2, new Dictionary<string, byte[]> { ["v1"] = KeyV1 });

    private static (AuditChainAnchor? Anchor, AuditHmacKey? Key) LoadAnchor(AuditHmacKeyRing ring, byte[] signingKey, Row at)
    {
        var store = new InMemoryAuditChainAnchorStore();
        store.Save(AuditSqlCore.CreateSignedAnchor(AuditHmacKeyRing.DeriveAnchorKey(signingKey), at.Seq, at.EntryHash));
        var anchor = AuditSqlCore.TryLoadVerifiedAnchor(store, ring, null, out var invalid, out var key);
        invalid.ShouldBeFalse();
        return (anchor, key);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_retired_legacy_key_without_an_active_key_id_fails_at_start()
    {
        var ex = Should.Throw<InvalidOperationException>(() =>
            AuditHmacKeyRing.Create(null, KeyV2, new Dictionary<string, byte[]> { ["legacy"] = KeyV1 }));

        ex.Message.ShouldContain("AuditHmacKeyId");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("v1")]
    [InlineData("legacy")]
    [InlineData("bad id")]
    public void A_next_key_id_that_is_reserved_malformed_or_repeats_the_active_id_is_rejected(string nextId) =>
        Should.Throw<InvalidOperationException>(() => AuditHmacKeyRing.Create("v1", KeyV1, null, nextId, KeyV2));

    [Fact]
    public void A_next_key_needs_both_id_and_key()
    {
        Should.Throw<InvalidOperationException>(() => AuditHmacKeyRing.Create("v1", KeyV1, null, "v2", null));
        Should.Throw<InvalidOperationException>(() => AuditHmacKeyRing.Create("v1", KeyV1, null, null, KeyV2));
    }

    [Fact]
    public void A_retired_key_repeating_the_next_key_id_is_rejected() =>
        Should.Throw<InvalidOperationException>(() =>
            AuditHmacKeyRing.Create("v1", KeyV1, new Dictionary<string, byte[]> { ["v2"] = KeyV3 }, "v2", KeyV2));

    [Fact]
    public void The_next_key_comes_from_the_options()
    {
        var secrets = new Dictionary<string, byte[]> { ["next-ref"] = KeyV2 };
        var ring = AuditHmacKeyRing.FromOptions(
            new GovernanceDbOptions { AuditHmacKeyId = "v1", AuditHmacNextKeyId = "v2", AuditHmacNextKeyVaultRef = "next-ref" },
            KeyV1,
            new DictionarySecretProvider(secrets),
            isDevOrTest: false);

        ring.Next.ShouldNotBeNull();
        ring.Next!.Id.ShouldBe("v2");
        ring.TryResolve("v2", out var key).ShouldBeTrue();
        key.ShouldBe(KeyV2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_replica_holding_the_next_key_verifies_entries_and_anchors_of_replicas_already_on_it()
    {
        var rows = Chain((KeyV1, "v1"), (KeyV1, "v1"), (KeyV2, "v2"), (KeyV2, "v2"));
        var ring = PhaseOneRing();
        var (anchor, anchorKey) = LoadAnchor(ring, KeyV2, rows[^1]);

        var (success, violation) = await VerifyAsync(rows, ring, anchor, anchorKey);

        success.ShouldBeTrue(violation);
        anchorKey!.Role.ShouldBe(AuditHmacKeyRole.Next);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task After_the_switch_the_old_key_verifies_its_own_range_as_retired_key()
    {
        var rows = Chain((KeyV1, "v1"), (KeyV1, "v1"), (KeyV2, "v2"));
        var ring = PhaseTwoRing();
        var (anchor, anchorKey) = LoadAnchor(ring, KeyV2, rows[^1]);

        (await VerifyAsync(rows, ring, anchor, anchorKey)).Success.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_retired_key_after_the_rotation_point_fails()
    {
        var rows = Chain((KeyV1, "v1"), (KeyV2, "v2"), (KeyV1, "v1"));

        var (success, violation) = await VerifyAsync(rows, PhaseTwoRing());

        success.ShouldBeFalse();
        violation!.ShouldContain("newer key");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_retired_key_never_returns_after_another_retired_key()
    {
        var ring = AuditHmacKeyRing.Create("v3", KeyV3, new Dictionary<string, byte[]> { ["v1"] = KeyV1, ["v2"] = KeyV2 });

        (await VerifyAsync(Chain((KeyV1, "v1"), (KeyV2, "v2"), (KeyV3, "v3")), ring)).Success.ShouldBeTrue();
        (await VerifyAsync(Chain((KeyV1, "v1"), (KeyV2, "v2"), (KeyV1, "v1"), (KeyV3, "v3")), ring)).Success.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_active_key_after_the_next_key_fails()
    {
        (await VerifyAsync(Chain((KeyV1, "v1"), (KeyV2, "v2"), (KeyV1, "v1")), PhaseOneRing())).Success.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task An_anchor_signed_with_a_retired_key_past_its_range_fails()
    {
        var rows = Chain((KeyV1, "v1"), (KeyV1, "v1"), (KeyV2, "v2"), (KeyV2, "v2"));
        var ring = PhaseTwoRing();

        var (forged, forgedKey) = LoadAnchor(ring, KeyV1, rows[^1]);
        forgedKey!.Role.ShouldBe(AuditHmacKeyRole.Retired);
        var (success, violation) = await VerifyAsync(rows, ring, forged, forgedKey);
        success.ShouldBeFalse();
        violation!.ShouldContain("retired audit HMAC key");

        // Within its range the retired key still verifies the anchor (written before the rotation point).
        var (inRange, inRangeKey) = LoadAnchor(ring, KeyV1, rows[1]);
        (await VerifyAsync(rows, ring, inRange, inRangeKey)).Success.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_purge_checkpoint_signed_with_a_retired_key_whose_range_was_purged_fails()
    {
        var all = Chain((KeyV1, "v1"), (KeyV1, "v1"), (KeyV2, "v2"), (KeyV2, "v2"));
        var surviving = all.Skip(2).ToList();
        var ring = PhaseTwoRing();
        var at = new DateTimeOffset(2026, 12, 20, 11, 0, 0, TimeSpan.Zero);

        AuditPurgeCheckpoint Checkpoint(byte[] key) => new(3, surviving[0].PrevHash, 2, at, at, AuditChainEngine.ComputePurgeCheckpointSignature(key, 3, surviving[0].PrevHash, 2, at, at));

        var store = new InMemoryAuditChainAnchorStore();
        store.SavePurgeCheckpoint(Checkpoint(KeyV1));
        var retiredCheckpoint = AuditSqlCore.TryLoadVerifiedPurgeCheckpoint(store, ring, null, out _, out var retiredKey);
        (await VerifyAsync(surviving, ring, checkpoint: retiredCheckpoint, checkpointKey: retiredKey)).Success.ShouldBeFalse();

        var activeStore = new InMemoryAuditChainAnchorStore();
        activeStore.SavePurgeCheckpoint(Checkpoint(KeyV2));
        var activeCheckpoint = AuditSqlCore.TryLoadVerifiedPurgeCheckpoint(activeStore, ring, null, out _, out var activeKey);
        (await VerifyAsync(surviving, ring, checkpoint: activeCheckpoint, checkpointKey: activeKey)).Success.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task An_attested_anchor_that_does_not_match_the_chain_fails()
    {
        var rows = Chain((KeyV1, "v1"), (KeyV1, "v1"), (KeyV1, "v1"));
        var ring = AuditHmacKeyRing.Create("v1", KeyV1, null);
        var anchorKey = ring.Active;
        var anchor = AuditSqlCore.CreateSignedAnchor(anchorKey.AnchorKey, 3, rows[2].EntryHash);
        var goodAttestation = AuditSqlCore.CreateSignedAnchor(anchorKey.AnchorKey, 2, rows[1].EntryHash) with { ExternalSignature = "sig" };

        (await VerifyAsync(rows, ring, anchor with { Attested = goodAttestation }, anchorKey)).Success.ShouldBeTrue();
        (await VerifyAsync(rows, ring, anchor with { Attested = goodAttestation with { EntryHash = "rewritten" } }, anchorKey)).Success.ShouldBeFalse();
    }

    private sealed class DictionarySecretProvider(Dictionary<string, byte[]> secrets) : Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretRef) => secrets[secretRef];
    }
}
