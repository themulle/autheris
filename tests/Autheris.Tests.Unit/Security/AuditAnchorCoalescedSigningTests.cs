using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Audit;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

/// <summary>
/// #2011 M-6: the external (KMS/HSM) anchor signature is coalesced and made outside the audit write path. Saves write the HMAC anchor
/// carrying the newest signed anchor; the latest anchor is signed at most once per interval (earlier past the unsigned budget), and a
/// failing signer is reported without failing writes. Loads still reject unsigned or forged anchors.
/// </summary>
[Trait("Category", "Security")]
public sealed class AuditAnchorCoalescedSigningTests
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(2);
    private static readonly byte[] AnchorKey = AuditHmacKeyRing.DeriveAnchorKey(RandomNumberGenerator.GetBytes(32));

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero));

    private static AuditChainAnchor Anchor(long seq) => AuditSqlCore.CreateSignedAnchor(AnchorKey, seq, "hash-" + seq);

    private SigningAuditChainAnchorStore Store(IAuditChainAnchorStore inner, IAuditAnchorSigner signer, long maxUnsigned = 1000) =>
        new(inner, signer, _time, null, Interval, maxUnsigned);

    [Fact]
    public async Task Saves_after_the_first_do_not_sign_on_the_write_path_and_the_latest_anchor_is_signed_after_the_interval()
    {
        var signer = new CountingSigner();
        var inner = new InMemoryAuditChainAnchorStore();
        var store = Store(inner, signer);

        store.Save(Anchor(1));
        signer.Calls.ShouldBe(1, "the first anchor of a chain is signed inline");
        for (long seq = 2; seq <= 5; seq++)
        {
            await store.SaveAsync(Anchor(seq));
        }

        signer.Calls.ShouldBe(1, "later saves never call the signer on the write path");
        var loaded = store.Load()!;
        loaded.Sequence.ShouldBe(5);
        loaded.ExternalSignature.ShouldBeNull();
        loaded.Attested!.Sequence.ShouldBe(1);
        store.Status.UnsignedSequences.ShouldBe(4);

        _time.Advance(Interval);
        await store.WhenIdleAsync();

        signer.Calls.ShouldBe(2, "one signature covers the coalesced anchors");
        var signed = inner.Load()!;
        signed.Sequence.ShouldBe(5);
        signed.ExternalSignature.ShouldNotBeNullOrEmpty();
        store.Load()!.Sequence.ShouldBe(5);
        store.Status.UnsignedSequences.ShouldBe(0);
        store.Status.IsHealthy.ShouldBeTrue();
    }

    [Fact]
    public async Task The_unsigned_budget_signs_before_the_interval()
    {
        var signer = new CountingSigner();
        var inner = new InMemoryAuditChainAnchorStore();
        var store = Store(inner, signer, maxUnsigned: 10);

        store.Save(Anchor(1));
        await store.SaveAsync(Anchor(5));
        await store.SaveAsync(Anchor(20));
        await store.WhenIdleAsync();

        signer.Calls.ShouldBe(2);
        inner.Load()!.ExternalSignature.ShouldNotBeNullOrEmpty();
    }

    [Fact]
    public async Task A_failing_signer_is_reported_and_retried_without_failing_writes()
    {
        var signer = new CountingSigner();
        var inner = new InMemoryAuditChainAnchorStore();
        var store = Store(inner, signer);
        store.Save(Anchor(1));

        signer.Fail = true;
        await store.SaveAsync(Anchor(2));
        _time.Advance(Interval);
        await WaitHelper.WaitUntil(() => !store.Status.IsHealthy, TimeSpan.FromSeconds(30));

        store.Status.ConsecutiveFailures.ShouldBe(1);
        await store.SaveAsync(Anchor(3)); // writes continue
        store.Load()!.Attested!.Sequence.ShouldBe(1);

        signer.Fail = false;
        _time.Advance(Interval);
        await store.WhenIdleAsync();

        store.Status.IsHealthy.ShouldBeTrue();
        inner.Load()!.Sequence.ShouldBe(3);
        inner.Load()!.ExternalSignature.ShouldNotBeNullOrEmpty();
    }

    [Fact]
    public void Anchors_without_a_valid_signature_or_attestation_are_rejected()
    {
        var signer = new CountingSigner();
        var inner = new InMemoryAuditChainAnchorStore();
        var store = Store(inner, signer);
        store.Save(Anchor(1));
        var attested = inner.Load()!;

        inner.Save(Anchor(2));
        store.Load()!.Sequence.ShouldBeLessThan(0, "an HMAC-only anchor without attestation");

        inner.Save(Anchor(3) with { Attested = attested with { EntryHash = "forged" } });
        store.Load()!.Sequence.ShouldBeLessThan(0, "a forged attestation");

        inner.Save(Anchor(4) with { Attested = attested with { Attested = attested } });
        store.Load()!.Sequence.ShouldBeLessThan(0, "a nested attestation");

        var ahead = Store(new InMemoryAuditChainAnchorStore(), signer);
        ahead.Save(Anchor(50));
        var future = ((InMemoryAuditChainAnchorStore)ahead.Inner).Load()!;
        inner.Save(Anchor(5) with { Attested = future });
        store.Load()!.Sequence.ShouldBeLessThan(0, "an attestation past the anchor");

        inner.Save(Anchor(6) with { Attested = attested });
        store.Load()!.Sequence.ShouldBe(6);
    }

    [Fact]
    public async Task A_worm_directory_keeps_the_signed_copy_of_an_anchor_and_prefers_it()
    {
        var dir = Path.Combine(Path.GetTempPath(), "autheris-anchor-" + Guid.NewGuid().ToString("N"));
        try
        {
            var signer = new CountingSigner();
            var worm = new WormDirectoryAuditChainAnchorStore(dir, a => SigningAuditChainAnchorStore.TryVerify(signer, a, out _, out _));
            var store = Store(worm, signer);
            store.Save(Anchor(1));
            await store.SaveAsync(Anchor(2));

            _time.Advance(Interval);
            await store.WhenIdleAsync();

            Directory.GetFiles(dir, "anchor-*.json").Length.ShouldBe(3);
            var newest = worm.Load()!;
            newest.Sequence.ShouldBe(2);
            newest.ExternalSignature.ShouldNotBeNullOrEmpty();
        }
        finally
        {
            foreach (var f in Directory.Exists(dir) ? Directory.GetFiles(dir) : [])
            {
                File.SetAttributes(f, FileAttributes.Normal);
            }

            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, true);
            }
        }
    }

    [Fact]
    public void A_worm_directory_load_accepts_multi_entry_batches_and_detects_a_removed_anchor()
    {
        var dir = Path.Combine(Path.GetTempPath(), "autheris-anchor-" + Guid.NewGuid().ToString("N"));
        try
        {
            var worm = new WormDirectoryAuditChainAnchorStore(dir);
            var first = AuditSqlCore.CreateSignedAnchor(AnchorKey, 5, "hash-5");
            var second = AuditSqlCore.CreateSignedAnchor(AnchorKey, 12, "hash-12", previousSequence: 5);
            var third = AuditSqlCore.CreateSignedAnchor(AnchorKey, 30, "hash-30", previousSequence: 12);
            worm.Save(first);
            worm.Save(second);
            worm.Save(third);

            worm.Load()!.Sequence.ShouldBe(30, "anchors of group-commit batches jump by more than one sequence");

            // The link is covered by the anchor HMAC.
            var verifier = new InMemoryAuditChainAnchorStore();
            verifier.Save(third);
            AuditSqlCore.TryLoadVerifiedAnchor(verifier, [AnchorKey], null, out var invalid).ShouldNotBeNull();
            invalid.ShouldBeFalse();
            verifier.Save(third with { PreviousSequence = 7 });
            AuditSqlCore.TryLoadVerifiedAnchor(verifier, [AnchorKey], null, out invalid).ShouldBeNull();
            invalid.ShouldBeTrue();

            foreach (var f in Directory.GetFiles(dir, "anchor-00000000000000000012-*"))
            {
                File.SetAttributes(f, FileAttributes.Normal);
                File.Delete(f);
            }

            worm.Load()!.Sequence.ShouldBeLessThan(0, "the anchor after the removed one names it as its predecessor");
        }
        finally
        {
            foreach (var f in Directory.Exists(dir) ? Directory.GetFiles(dir) : [])
            {
                File.SetAttributes(f, FileAttributes.Normal);
            }

            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, true);
            }
        }
    }

    private sealed class CountingSigner : IAuditAnchorSigner
    {
        private readonly AsymmetricAuditAnchorSigner _inner;
        private int _calls;

        public CountingSigner()
        {
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            _inner = new AsymmetricAuditAnchorSigner(Encoding.UTF8.GetBytes(ec.ExportPkcs8PrivateKeyPem()));
        }

        public int Calls => Volatile.Read(ref _calls);

        public volatile bool Fail;

        public string Sign(ReadOnlySpan<byte> data)
        {
            Interlocked.Increment(ref _calls);
            if (Fail)
            {
                throw new InvalidOperationException("signer unavailable");
            }

            return _inner.Sign(data);
        }

        public bool Verify(ReadOnlySpan<byte> data, string signature) => _inner.Verify(data, signature);
    }
}
