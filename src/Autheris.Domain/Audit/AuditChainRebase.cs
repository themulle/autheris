using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Autheris.Domain.Audit;

/// <summary>The head of a chain verified by the single-domain conversion: label, last sequence and last hash.</summary>
public sealed record LegacyChainHead(string Label, long LastSeq, string LastHash);

/// <summary>
/// The audit chain rebase after the single-domain conversion. The conversion verifies the legacy audit chain and every legacy grant-record
/// chain with their legacy layouts and persists their heads; the first start then writes one <see cref="AuditEventTypes.AuditChainRebased"/>
/// genesis entry whose <c>prev_hash</c> is a keyed digest over the sorted heads (<see cref="ComputeGenesisPrevHash"/>). Integrity checks verify
/// entries from that genesis on; earlier entries are legacy entries that were verified by the conversion.
/// </summary>
public static class AuditChainRebase
{
    /// <summary>Label of the legacy audit chain head.</summary>
    public const string AuditChainLabel = "audit";

    /// <summary>Prefix of a legacy grant-record chain head label; the rest of the label is the former chain partition.</summary>
    public const string GrantChainLabelPrefix = "grant:";

    /// <summary>
    /// Label of the pseudo head that links audit entries written after the conversion but before the genesis (normally none) into the
    /// genesis digest, so that they cannot be cut off unnoticed.
    /// </summary>
    public const string BridgeChainLabel = "audit-bridge";

    private const string DomainSeparator = "autheris-chain-rebase-v1";

    /// <summary>The heads in canonical order (ordinal by label).</summary>
    public static IReadOnlyList<LegacyChainHead> Sort(IEnumerable<LegacyChainHead> heads)
    {
        ArgumentNullException.ThrowIfNull(heads);
        return [.. heads.OrderBy(h => h.Label, StringComparer.Ordinal)];
    }

    /// <summary>
    /// The heads anchored by a genesis entry at <c>genesisSeq</c>: the persisted legacy heads plus, when entries exist between the legacy
    /// audit head and the genesis, a <see cref="BridgeChainLabel"/> head with the entry just before the genesis.
    /// </summary>
    public static IReadOnlyList<LegacyChainHead> GenesisHeads(IReadOnlyList<LegacyChainHead> legacyHeads, long precedingSeq, string precedingHash)
    {
        ArgumentNullException.ThrowIfNull(legacyHeads);
        var auditHeadSeq = legacyHeads.FirstOrDefault(h => string.Equals(h.Label, AuditChainLabel, StringComparison.Ordinal))?.LastSeq ?? 0;
        if (precedingSeq <= auditHeadSeq)
        {
            return Sort(legacyHeads);
        }

        return Sort([.. legacyHeads, new LegacyChainHead(BridgeChainLabel, precedingSeq, precedingHash)]);
    }

    /// <summary>
    /// The <c>prev_hash</c> of the genesis entry: HMAC-SHA-256 with a non-empty key (SHA-256 otherwise, like the audit chain itself) over the
    /// domain separator and the sorted heads (label, last sequence, last hash), upper-case hex.
    /// </summary>
    public static string ComputeGenesisPrevHash(byte[]? hmacKey, IEnumerable<LegacyChainHead> heads)
    {
        var builder = new StringBuilder(DomainSeparator);
        foreach (var head in Sort(heads))
        {
            builder.Append('|').Append(AuditCanonicalizer.CanonicalizeField(head.Label))
                .Append('|').Append(head.LastSeq.ToString(CultureInfo.InvariantCulture))
                .Append('|').Append(AuditCanonicalizer.CanonicalizeField(head.LastHash));
        }

        var bytes = Encoding.UTF8.GetBytes(builder.ToString());
        return hmacKey is { Length: > 0 }
            ? Convert.ToHexString(HMACSHA256.HashData(hmacKey, bytes))
            : Convert.ToHexString(SHA256.HashData(bytes));
    }

    /// <summary>The details of the genesis entry: the anchored heads in canonical order.</summary>
    public static string BuildDetailsJson(IEnumerable<LegacyChainHead> heads) =>
        JsonSerializer.Serialize(new
        {
            verifiedAtMigration = true,
            heads = Sort(heads).Select(h => new { chain = h.Label, lastSeq = h.LastSeq, lastHash = h.LastHash }).ToArray()
        });
}
