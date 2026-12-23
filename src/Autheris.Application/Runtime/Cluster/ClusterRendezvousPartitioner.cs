namespace Autheris.Application.Runtime.Cluster;

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Deterministic Highest Random Weight (rendezvous) partitioning across live cluster node IDs.
/// </summary>
public static class ClusterRendezvousPartitioner
{
    private const int StackAllocByteThreshold = 256;

    /// <summary>
    /// Returns <c>true</c> when <paramref name="localNodeId"/> is the highest-weight owner for <paramref name="key"/>
    /// among <paramref name="liveNodeIds"/>. Falls back to <c>true</c> when membership is single-node, missing,
    /// or does not yet include <paramref name="localNodeId"/> so startup races never drop work.
    /// </summary>
    public static bool OwnsKey(string key, string? localNodeId, IReadOnlyList<string> liveNodeIds) =>
        IsAmongOwners(key, localNodeId, liveNodeIds, owners: 1);

    /// <summary>
    /// Returns <c>true</c> when <paramref name="localNodeId"/> is one of the <paramref name="owners"/> highest-weight nodes for
    /// <paramref name="key"/>. With two owners a node that crashed but is still listed as live never leaves a key without a working owner;
    /// the work must then be idempotent, because both owners perform it. Falls back to <c>true</c> under the same conditions as <see cref="OwnsKey"/>.
    /// </summary>
    public static bool IsAmongOwners(string key, string? localNodeId, IReadOnlyList<string> liveNodeIds, int owners)
    {
        if (string.IsNullOrWhiteSpace(key) ||
            string.IsNullOrWhiteSpace(localNodeId) ||
            liveNodeIds is null ||
            liveNodeIds.Count <= owners)
        {
            return true;
        }

        var containsLocal = false;
        for (var i = 0; i < liveNodeIds.Count; i++)
        {
            if (string.Equals(liveNodeIds[i], localNodeId, StringComparison.Ordinal))
            {
                containsLocal = true;
                break;
            }
        }

        if (!containsLocal)
        {
            return true;
        }

        var localWeight = ComputeWeight(localNodeId, key);
        var ahead = 0;
        for (var i = 0; i < liveNodeIds.Count; i++)
        {
            var candidate = liveNodeIds[i];
            if (string.IsNullOrWhiteSpace(candidate) || string.Equals(candidate, localNodeId, StringComparison.Ordinal))
            {
                continue;
            }

            var weight = ComputeWeight(candidate, key);
            if (weight > localWeight || (weight == localWeight && string.CompareOrdinal(candidate, localNodeId) > 0))
            {
                ahead++;
            }
        }

        return ahead < owners;
    }

    private static ulong ComputeWeight(string nodeId, string key)
    {
        var maxBytes = Encoding.UTF8.GetMaxByteCount(nodeId.Length) + 1 + Encoding.UTF8.GetMaxByteCount(key.Length);
        byte[]? rented = null;
        var buffer = maxBytes <= StackAllocByteThreshold
            ? stackalloc byte[maxBytes]
            : (rented = ArrayPool<byte>.Shared.Rent(maxBytes));

        try
        {
            var written = Encoding.UTF8.GetBytes(nodeId, buffer);
            buffer[written++] = 0;
            written += Encoding.UTF8.GetBytes(key, buffer[written..]);

            Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(buffer[..written], hash);
            return BinaryPrimitives.ReadUInt64BigEndian(hash);
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }
}
