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
    public static bool OwnsKey(string key, string? localNodeId, IReadOnlyList<string> liveNodeIds)
    {
        if (string.IsNullOrWhiteSpace(key) ||
            string.IsNullOrWhiteSpace(localNodeId) ||
            liveNodeIds is null ||
            liveNodeIds.Count <= 1)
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

        string? winner = null;
        ulong bestWeight = 0;

        for (var i = 0; i < liveNodeIds.Count; i++)
        {
            var candidate = liveNodeIds[i];
            if (string.IsNullOrWhiteSpace(candidate))
            {
                continue;
            }

            var weight = ComputeWeight(candidate, key);
            if (winner is null ||
                weight > bestWeight ||
                (weight == bestWeight && string.CompareOrdinal(candidate, winner) > 0))
            {
                winner = candidate;
                bestWeight = weight;
            }
        }

        return winner is null || string.Equals(winner, localNodeId, StringComparison.Ordinal);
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
