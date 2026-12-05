namespace Autheris.Application.Common;

using System;
using System.Buffers;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

/// <summary>
/// Shared validation and constant-time comparison helpers for Git sync repository scope and plan-hash binding.
/// </summary>
internal static partial class GitSyncScopeValidation
{
    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex GitScopeTokenRegex();

    [GeneratedRegex(@"\A[0-9a-fA-F]{7,64}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex CommitShaRegex();

    /// <summary>Validates a 7..64 character hexadecimal Git commit SHA.</summary>
    internal static bool IsValidCommitSha(string? commit) =>
        !string.IsNullOrEmpty(commit) && CommitShaRegex().IsMatch(commit);

    /// <summary>Compares two arbitrary-length commit SHA strings in constant time (case-insensitive ASCII).</summary>
    internal static bool FixedTimeCommitEquals(string? left, string? right)
    {
        if (left is null || right is null)
        {
            return false;
        }

        var a = left.Trim().ToLowerInvariant();
        var b = right.Trim().ToLowerInvariant();
        var maxLen = Math.Max(a.Length, b.Length);
        if (maxLen == 0)
        {
            return a.Length == b.Length;
        }

        var bytesA = System.Text.Encoding.UTF8.GetBytes(a.PadRight(maxLen, '\0'));
        var bytesB = System.Text.Encoding.UTF8.GetBytes(b.PadRight(maxLen, '\0'));
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(bytesA, bytesB);
    }

    /// <summary>Validates an optional Git repository identifier (e.g. <c>org/repo</c>) without throwing on <see langword="null"/>.</summary>
    internal static bool TryNormalizeRepository(string? repository, out string? normalized)
    {
        if (repository is null)
        {
            normalized = null;
            return true;
        }

        if (!TryNormalizeScopeToken(repository, out var token))
        {
            normalized = null;
            return false;
        }

        normalized = token;
        return true;
    }

    /// <summary>Validates one explicit <c>retire</c> target token (repository, source, or qualified product name).</summary>
    internal static bool TryNormalizeScopeToken(string? raw, out string normalized)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed) ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            !GitScopeTokenRegex().IsMatch(trimmed))
        {
            normalized = string.Empty;
            return false;
        }

        normalized = trimmed;
        return true;
    }

    /// <summary>Compares a caller-supplied 64-char SHA-256 hex digest against <paramref name="expectedHexLower"/> in constant time.</summary>
    internal static bool FixedTimeHexEquals(string? candidateHex, string expectedHexLower)
    {
        if (string.IsNullOrWhiteSpace(candidateHex))
        {
            return false;
        }

        var trimmed = candidateHex.Trim();
        if (trimmed.Length != expectedHexLower.Length)
        {
            return false;
        }

        Span<byte> candidateBytes = stackalloc byte[32];
        Span<byte> expectedBytes = stackalloc byte[32];
        try
        {
            if (Convert.FromHexString(trimmed, candidateBytes, out _, out var writtenA) != OperationStatus.Done ||
                Convert.FromHexString(expectedHexLower, expectedBytes, out _, out var writtenB) != OperationStatus.Done ||
                writtenA != 32 ||
                writtenB != 32)
            {
                return false;
            }

            return CryptographicOperations.FixedTimeEquals(candidateBytes, expectedBytes);
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
