namespace Autheris.Application.DataSources.Changes;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.Streaming.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;

public sealed partial class GovernedChangeDetectionService
{
    /// <summary>
    /// Format marker of the signed cursor, covered by the signature. A cursor without it was issued by an earlier format and
    /// answers expired, so the client performs a full re-read.
    /// </summary>
    private const string CursorPrefix = "c2.";

    public string IssueCursor(
        TableIdentifier table,
        ClaimsPrincipal user,
        long syncVersion,
        DateTimeOffset? issuedAtUtc = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        var subjectId = ResolveSubjectId(user);

        var payload = new ChangesSinceCursorPayload(
            SubjectId: subjectId,
            TableIdentifier: table.ToString(),
            SyncVersion: syncVersion,
            IssuedAtUtc: issuedAtUtc ?? DateTimeOffset.UtcNow);

        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        var payloadB64 = Base64UrlEncode(jsonBytes);
        var sigB64 = ComputeHmacBase64Url(CursorPrefix + payloadB64);

        return GatewayMintedValues.Mark($"{CursorPrefix}{payloadB64}.{sigB64}");
    }

    public ChangesSinceCursorPayload ValidateCursor(
        string cursor,
        TableIdentifier expectedTable,
        ClaimsPrincipal user,
        long? minValidVersion = null)
    {
        ArgumentNullException.ThrowIfNull(user);

        if (string.IsNullOrWhiteSpace(cursor))
        {
            throw new GatewaySecurityException("Cursor must not be empty.", ChangeDetectionErrorCodes.CursorInvalid);
        }

        if (!cursor.StartsWith(CursorPrefix, StringComparison.Ordinal))
        {
            throw new GatewaySecurityException(
                "Cursor was issued in an earlier format and is no longer valid; perform a full re-read.",
                ChangeDetectionErrorCodes.CursorExpired);
        }

        cursor = cursor[CursorPrefix.Length..];
        int dotIndex = cursor.IndexOf('.', StringComparison.Ordinal);
        if (dotIndex <= 0 || dotIndex == cursor.Length - 1 || cursor.IndexOf('.', dotIndex + 1, StringComparison.Ordinal) >= 0)
        {
            throw new GatewaySecurityException("Cursor format is invalid.", ChangeDetectionErrorCodes.CursorInvalid);
        }

        var payloadB64 = cursor[..dotIndex];
        var providedSigB64 = cursor[(dotIndex + 1)..];
        var expectedSigB64 = ComputeHmacBase64Url(CursorPrefix + payloadB64);

        if (!TokensEqualConstantTime(providedSigB64, expectedSigB64))
        {
            throw new GatewaySecurityException("Cursor signature verification failed.", ChangeDetectionErrorCodes.CursorInvalid);
        }

        ChangesSinceCursorPayload? payload;
        try
        {
            var jsonBytes = Base64UrlDecode(payloadB64);
            payload = JsonSerializer.Deserialize<ChangesSinceCursorPayload>(jsonBytes);
        }
        catch (Exception ex)
        {
            throw new GatewaySecurityException("Cursor payload could not be decoded.", ChangeDetectionErrorCodes.CursorInvalid, ex);
        }

        if (payload == null)
        {
            throw new GatewaySecurityException("Cursor payload is null.", ChangeDetectionErrorCodes.CursorInvalid);
        }

        var callerSubject = ResolveSubjectId(user);
        if (!string.Equals(payload.SubjectId, callerSubject, StringComparison.Ordinal))
        {
            throw new GatewaySecurityException(
                "Cursor was issued to a different principal and cannot be replayed.",
                ChangeDetectionErrorCodes.CursorCallerMismatch);
        }

        if (!string.Equals(payload.TableIdentifier, expectedTable.ToString(), StringComparison.OrdinalIgnoreCase))
        {
            throw new GatewaySecurityException(
                $"Cursor was issued for table '{payload.TableIdentifier}', not '{expectedTable}'.",
                ChangeDetectionErrorCodes.CursorInvalid);
        }

        if (_options.MaxCursorAge > TimeSpan.Zero &&
            (DateTimeOffset.UtcNow - payload.IssuedAtUtc) > _options.MaxCursorAge)
        {
            throw new GatewaySecurityException(
                "Cursor has exceeded the maximum allowed retention age; perform a full re-read.",
                ChangeDetectionErrorCodes.CursorExpired);
        }

        if (minValidVersion.HasValue && payload.SyncVersion < minValidVersion.Value)
        {
            throw new GatewaySecurityException(
                $"Cursor sync version {payload.SyncVersion} is older than the minimum valid version {minValidVersion.Value}; perform a full re-read.",
                ChangeDetectionErrorCodes.CursorExpired);
        }

        return payload;
    }

    /// <summary>VF-11: a table is scoped when rows differ per caller: any row-level filter (row policy or virtual filter).</summary>
    private static bool IsScopedTable(TableMetadata metadata, TableAccessDecision decision) =>
        !string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql) ||
        !string.IsNullOrWhiteSpace(decision.MandatoryRowPredicateSql) ||
        decision.RowPolicy != null;

    /// <summary>
    /// VF-11: <c>knownKeys</c> only narrow the removed list (when sent, a removal is reported only for a listed key); they never authorize. A scoped
    /// table discloses a removal only with a pre-image that the caller could see (<c>AllDeletedKeys</c> is ignored there); an unscoped table keeps the
    /// <see cref="DeletedKeyPolicy"/> behaviour.
    /// </summary>
    private static bool ShouldDiscloseRemovedKey(
        CompositeKey pk,
        IReadOnlyDictionary<string, object?>? preImage,
        HashSet<CompositeKey> knownKeySet,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        if (knownKeySet.Count > 0 && !knownKeySet.Contains(pk))
        {
            return false;
        }

        if (IsScopedTable(metadata, decision))
        {
            return preImage != null && PassesCallerGovernance(preImage, metadata, decision);
        }

        return metadata.DeletedKeyPolicy == DeletedKeyPolicy.AllDeletedKeys
               || knownKeySet.Contains(pk)
               || (preImage != null && PassesCallerGovernance(preImage, metadata, decision));
    }

    /// <summary>
    /// VF-13: cuts an overflowing, version-ordered change list at the last complete version that fits the cap. A single version larger than the cap
    /// cannot be delivered without splitting it and is refused (never an unbounded read, never a skipped version).
    /// </summary>
    private static (IReadOnlyList<SourceChangeRecord> Changes, long Version) CutAtLastCompleteVersion(
        IReadOnlyList<SourceChangeRecord> fetched,
        int cap,
        TableIdentifier table)
    {
        var accepted = new List<SourceChangeRecord>();
        long lastVersion = 0;
        foreach (var group in fetched.GroupBy(c => c.ChangeVersion).OrderBy(g => g.Key))
        {
            var records = group.ToList();
            if (accepted.Count + records.Count > cap)
            {
                break;
            }

            accepted.AddRange(records);
            lastVersion = group.Key;
        }

        if (accepted.Count == 0)
        {
            throw new GatewaySecurityException(
                $"Table '{table}' reports a single change version larger than the maximum per call (change_batch_too_large).",
                ChangeDetectionErrorCodes.ChangeTrackingNotSupported);
        }

        return (accepted, lastVersion);
    }

    internal string ComputeChangeToken(TableIdentifier table, long version)
    {
        var raw = $"{table}|{version}";
        var sig = ComputeHmacBase64Url(raw);
        return "\"" + GatewayMintedValues.Mark($"v{version}-{sig}") + "\"";
    }

    private string ComputeHmacBase64Url(string input)
    {
        var bytes = Encoding.UTF8.GetBytes(input);
        var hash = HMACSHA256.HashData(_signingKeyBytes, bytes);
        return Base64UrlEncode(hash);
    }

    private static string NormalizeETag(string etag)
    {
        var trimmed = etag.Trim();
        if (trimmed.StartsWith("W/", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[2..].Trim();
        }

        if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
        {
            trimmed = trimmed[1..^1];
        }

        return trimmed;
    }

    private static bool TokensEqualConstantTime(string left, string right)
    {
        var leftBytes = Encoding.UTF8.GetBytes(left);
        var rightBytes = Encoding.UTF8.GetBytes(right);
        return CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2:
                padded += "==";
                break;
            case 3:
                padded += "=";
                break;
        }

        return Convert.FromBase64String(padded);
    }

    private static string ResolveSubjectId(ClaimsPrincipal user)
    {
        var sid = user.GetUserSid()?.Value;
        if (!string.IsNullOrWhiteSpace(sid))
        {
            return sid;
        }

        var name = user.Identity?.Name;
        if (!string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        throw new GatewayUnauthorizedException("Authenticated principal with a subject identifier is required for cursor operations.");
    }

    private async Task<TableMetadata> RequireTableMetadataAsync(TableIdentifier table, CancellationToken ct)
    {
        return await _metadataRepository.GetTableMetadataAsync(table, ct).ConfigureAwait(false)
            ?? throw new TableNotFoundException(table);
    }

    private static void EnsurePrimaryKeyColumnsClear(TableMetadata metadata, TableAccessDecision decision)
    {
        if (metadata.PrimaryKeyColumns.Count == 0)
        {
            throw new GatewaySecurityException(
                $"Table '{metadata.Identifier}' has no declared primary key columns and cannot use changesSince.",
                ChangeDetectionErrorCodes.PrimaryKeyNotClear);
        }

        foreach (var pkCol in metadata.PrimaryKeyColumns)
        {
            var col = metadata.GetColumn(pkCol);
            if (col == null || decision.GetEffectiveColumnAccess(col.ColumnName, metadata) != ColumnAccessLevel.Clear)
            {
                throw new GatewaySecurityException(
                    $"Primary key column '{pkCol}' on table '{metadata.Identifier}' must have Clear access for changesSince.",
                    ChangeDetectionErrorCodes.PrimaryKeyNotClear);
            }
        }
    }

    private static HashSet<CompositeKey> BuildKnownKeySet(
        IReadOnlyList<IReadOnlyDictionary<string, object?>>? knownKeys,
        IReadOnlyList<string> pkColumns)
    {
        var set = new HashSet<CompositeKey>();
        if (knownKeys is null || knownKeys.Count == 0)
        {
            return set;
        }

        foreach (var keyDict in knownKeys)
        {
            if (CrossSourceRelationResolver.TryExtractKey(keyDict, pkColumns, out var pk))
            {
                set.Add(pk);
            }
        }

        return set;
    }

    private static bool PassesCallerGovernance(
        IReadOnlyDictionary<string, object?> row,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        // 129 (A-8): typed policy first (bound caller attributes), text only for a decision without one.
        return InMemoryRowFilterEvaluator.RowPassesDecision(row, decision, metadata);
    }

    private static IReadOnlyList<string> ResolveProjectedColumns(
        IReadOnlyList<string>? selectColumns,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        if (selectColumns is { Count: > 0 })
        {
            var cols = new List<string>(selectColumns.Count);
            foreach (var reqCol in selectColumns)
            {
                var col = metadata.GetColumn(reqCol)
                    ?? throw new GatewayInvalidQueryException($"Column '{reqCol}' does not exist on table '{metadata.Identifier}'.");
                if (decision.GetEffectiveColumnAccess(col.ColumnName, metadata) == ColumnAccessLevel.Deny)
                {
                    throw new ColumnNotReleasedException(col.ColumnName);
                }

                cols.Add(col.ColumnName);
            }

            return cols;
        }

        return metadata.Columns
            .Where(c => decision.GetEffectiveColumnAccess(c.ColumnName, metadata) != ColumnAccessLevel.Deny)
            .Select(c => c.ColumnName)
            .ToList();
    }

    private IReadOnlyDictionary<string, object?> ProjectAndMaskRow(
        IReadOnlyDictionary<string, object?> rawRow,
        IReadOnlyList<string> columnsToProject,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        var projected = new Dictionary<string, object?>(columnsToProject.Count, StringComparer.OrdinalIgnoreCase);

        foreach (var colName in columnsToProject)
        {
            var access = decision.GetEffectiveColumnAccess(colName, metadata);
            if (access == ColumnAccessLevel.Deny)
            {
                continue;
            }

            if (!rawRow.TryGetValue(colName, out var val) || val is null or DBNull)
            {
                projected[colName] = null;
                continue;
            }

            if (access == ColumnAccessLevel.Mask)
            {
                projected[colName] = Autheris.Application.Policy.Enforcement.InMemoryColumnMask.Apply(
                    decision, metadata, colName, val, _maskingProvider, _maskingProvider.DefaultHmacKeyId, DefaultRedactRule);
            }
            else
            {
                projected[colName] = val;
            }
        }

        return projected;
    }

    private static IReadOnlyDictionary<string, object?> BuildPrimaryKeyDictionary(
        CompositeKey pk,
        IReadOnlyList<string> pkColumns)
    {
        var dict = new Dictionary<string, object?>(pkColumns.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < pkColumns.Count; i++)
        {
            dict[pkColumns[i]] = pk.Values[i];
        }

        return dict;
    }
}
