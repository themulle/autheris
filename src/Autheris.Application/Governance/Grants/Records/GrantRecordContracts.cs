namespace Autheris.Application.Governance.Grants.Records;

using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Grants;
using Autheris.Domain.Model;

public sealed class GrantRecordUnavailableException : InvalidOperationException
{
    public GrantRecordUnavailableException() : base("Grant record signing or persistence is unavailable (fail-closed).") { }
    public GrantRecordUnavailableException(string message) : base(message) { }
    public GrantRecordUnavailableException(string message, Exception? innerException) : base(message, innerException) { }
}

public sealed record GrantRecordInput(
string ScopeJson, string RequestedBy, string DecisionJson, DateTimeOffset DecidedAt,
    string? ObjectId = null, string? GranteeType = null, string? GranteeRef = null, Guid? RequestId = null,
    ConsentGrantSource? GrantSource = null, Guid? ProfileAssignmentId = null,
    DateTimeOffset? ValidFrom = null, DateTimeOffset? ValidUntil = null, GrantRecordType? RecordType = null);

public sealed record GrantSignatureResult(string Signature, string KeyId);
public sealed record GrantChainVerificationResult(bool IsValid, int VerifiedCount, long LastSeq, string LastHash, long? BrokenAtSeq = null, string? FailureReason = null, int NotReverifiableCount = 0, string? Note = null);

public sealed class GrantVerificationKeySetting
{
    /// <summary>Retired verification key identifier.</summary>
    public string KeyId { get; set; } = string.Empty;
    /// <summary>Retired ECDSA P-256 public key PEM.</summary>
    public string PublicKeyPem { get; set; } = string.Empty;
}

public sealed class GrantRecordSigningSettings
{
    public const string SectionName = "Gateway:Governance:GrantRecords";
    /// <summary>ECDSA P-256 private key PEM used to sign grant ledger records.</summary>
    public string SigningKey { get; set; } = string.Empty;
    /// <summary>
    /// Signing key reference. An Azure Key Vault or Managed HSM EC P-256 key identifier with version
    /// (<c>https://&lt;vault&gt;.vault.azure.net/keys/&lt;name&gt;/&lt;version&gt;</c>) signs remotely and the private key never enters the
    /// process; any other value is a secret-provider reference resolving the ECDSA P-256 signing key PEM.
    /// </summary>
    public string SigningKeyVaultRef { get; set; } = string.Empty;
    /// <summary>Optional key identifier recorded in signed grant ledger rows; defaults to public key SHA-256 prefix.</summary>
    public string KeyId { get; set; } = string.Empty;
    /// <summary>Retired ECDSA P-256 public verification keys retained for rotated signature verification.</summary>
    public List<GrantVerificationKeySetting> PreviousPublicKeys { get; init; } = [];
}

public sealed record GrantPublicKeyJwk(string Kty, string Crv, string Use, string Alg, string Kid, string X, string Y);

public interface IGrantRecordSigner { string ActiveKeyId { get; } void EnsureSigningKeyAvailable(); GrantSignatureResult Sign(ReadOnlySpan<byte> data); bool Verify(ReadOnlySpan<byte> data, string signatureBase64, string keyId); IReadOnlyList<GrantPublicKeyJwk> GetPublicKeys() => Array.Empty<GrantPublicKeyJwk>(); }
public interface IGrantRecordStore { Task<(long LastSeq, string LastHash)> LockAndReadHeadAsync(DbTransaction transaction, CancellationToken ct = default); Task AppendRecordAndAdvanceHeadAsync(DbTransaction transaction, GrantRecord record, CancellationToken ct = default); Task UpdateConsentGrantRecordSeqAsync(DbTransaction transaction, Guid consentId, long seq, CancellationToken ct = default); Task InsertConsentRowAsync(DbTransaction transaction, Consent consent, long grantRecordSeq, CancellationToken ct = default) => throw new NotSupportedException("InsertConsentRowAsync must be implemented by the grant record store."); Task<IReadOnlyList<GrantRecord>> ReadChainAsync(CancellationToken ct = default); Task<Autheris.Domain.Audit.LegacyChainHead?> ReadLegacyChainHeadAsync(CancellationToken ct = default) => Task.FromResult<Autheris.Domain.Audit.LegacyChainHead?>(null); async Task<IReadOnlyList<GrantRecord>> ReadConsentChainAsync(Guid consentId, CancellationToken ct = default) => [.. (await ReadChainAsync(ct).ConfigureAwait(false)).Where(r => r.ConsentId == consentId)]; async Task<GrantRecord?> ReadBySeqAsync(long seq, CancellationToken ct = default) => (await ReadChainAsync(ct).ConfigureAwait(false)).FirstOrDefault(r => r.Seq == seq); async Task<IReadOnlyList<GrantRecord>> ReadRangeAsync(long fromSeq, long? toSeq, CancellationToken ct = default) => [.. (await ReadChainAsync(ct).ConfigureAwait(false)).Where(r => r.Seq >= fromSeq && (!toSeq.HasValue || r.Seq <= toSeq.Value))]; }
public interface IGrantWriter { Task<GrantRecord> InsertAndGrantAsync(DbTransaction transaction, Consent consent, GrantRecordInput input, CancellationToken ct = default); Task<GrantRecord> GrantAsync(DbTransaction transaction, Consent consent, GrantRecordInput input, CancellationToken ct = default); Task<GrantRecord> RevokeAsync(DbTransaction transaction, Consent consent, GrantRecordInput input, CancellationToken ct = default); Task<GrantRecord> RecordRejectionAsync(DbTransaction transaction, GrantRecordInput input, CancellationToken ct = default); Task<GrantRecord> RecordExpiryAsync(DbTransaction transaction, Consent? consent, GrantRecordInput input, CancellationToken ct = default); }
public interface IGrantChainVerifier { Task<GrantChainVerificationResult> VerifyChainAsync(CancellationToken ct = default); }

public static class GrantRecordChain
{
    public static readonly string GenesisHash = new('0', 64);

    public static string ComputeRecordHash(GrantRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Concat(record.PrevHash, "|", GrantRecordCanonicalizer.Canonicalize(record)))));
    }

    /// <summary>
    /// Verifies a full chain in sequence order. With <paramref name="legacyHead"/> (the head verified by the single-domain conversion), the
    /// records up to that head are legacy records written with the previous canonical layout: they were verified by the conversion, so here
    /// only their sequence, stored links, signatures and the verified head hash are checked; the records after it are verified completely.
    /// </summary>
    public static GrantChainVerificationResult VerifyOrderedRecords(IReadOnlyList<GrantRecord> records, IGrantRecordSigner signer, Autheris.Domain.Audit.LegacyChainHead? legacyHead = null)
    {
        ArgumentNullException.ThrowIfNull(records); ArgumentNullException.ThrowIfNull(signer);
        var (expectedSeq, expectedPrev) = (1L, GenesisHash);
        var legacyThroughSeq = legacyHead?.LastSeq ?? 0;
        foreach (var r in records)
        {
            var legacy = r.Seq <= legacyThroughSeq;
            var reason = r.Seq != expectedSeq ? "Sequence gap or out-of-order grant record."
                : !string.Equals(r.PrevHash, expectedPrev, StringComparison.Ordinal) ? "Previous hash link mismatch."
                : legacy && r.Seq == legacyThroughSeq && !string.Equals(r.RecordHash, legacyHead!.LastHash, StringComparison.Ordinal) ? "Legacy chain head does not match the head verified at migration."
                : !legacy && !string.Equals(r.RecordHash, ComputeRecordHash(r), StringComparison.Ordinal) ? "Record hash mismatch."
                : !signer.Verify(Encoding.UTF8.GetBytes(r.RecordHash), r.Signature, r.KeyId) ? "Invalid grant record signature."
                : null;
            if (reason is not null) return new GrantChainVerificationResult(false, (int)(expectedSeq - 1), expectedSeq - 1, expectedPrev, r.Seq, reason);
            (expectedPrev, expectedSeq) = (r.RecordHash, expectedSeq + 1);
        }
        if (expectedSeq - 1 < legacyThroughSeq) return new GrantChainVerificationResult(false, records.Count, expectedSeq - 1, expectedPrev, expectedSeq, "Grant chain ends before the legacy head verified at migration.");
        return new GrantChainVerificationResult(true, records.Count, expectedSeq - 1, expectedPrev);
    }
}

public sealed class GrantChainVerifier(IGrantRecordStore store, IGrantRecordSigner signer) : IGrantChainVerifier
{
    private readonly IGrantRecordStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly IGrantRecordSigner _signer = signer ?? throw new ArgumentNullException(nameof(signer));
    public async Task<GrantChainVerificationResult> VerifyChainAsync(CancellationToken ct = default)
    {
        var legacyHead = await _store.ReadLegacyChainHeadAsync(ct).ConfigureAwait(false);
        return GrantRecordChain.VerifyOrderedRecords(await _store.ReadChainAsync(ct).ConfigureAwait(false), _signer, legacyHead);
    }
}
