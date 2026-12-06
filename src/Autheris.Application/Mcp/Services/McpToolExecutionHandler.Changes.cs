namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.DataSources.Changes;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;

/// <summary>
/// The <c>get_changes</c> tool: pull-based change detection over the governed change detection service (the REST <c>changes</c> route's
/// service), bounded by the MCP row cap. Row filters, masking and the primary-key clearance stay with the service.
/// </summary>
public sealed partial class McpToolExecutionHandler
{
    private async Task<string> ExecuteGetChangesAsync(
        JsonElement root,
        ClaimsPrincipal userPrincipal,
        TenantId tenantId,
        string? clientIp,
        CancellationToken ct)
    {
        if (_changeDetection is null)
        {
            return McpToolError.Serialize(McpErrorCodes.ToolNotAvailable, string.Empty);
        }

        var dataset = root.TryGetProperty("dataset", out var dsProp) && dsProp.ValueKind == JsonValueKind.String ? dsProp.GetString() : null;
        if (string.IsNullOrWhiteSpace(dataset) || !McpDatasetCatalog.TryParseDatasetId(dataset, out var table))
        {
            return McpToolError.Serialize(McpErrorCodes.InvalidParams, "Missing or invalid required argument 'dataset'.");
        }

        string? cursor = null;
        if (root.TryGetProperty("cursor", out var cursorProp) && cursorProp.ValueKind != JsonValueKind.Null)
        {
            if (cursorProp.ValueKind != JsonValueKind.String)
            {
                return McpToolError.Serialize(McpErrorCodes.InvalidParams, "Argument 'cursor' must be a string.");
            }

            cursor = cursorProp.GetString();
        }

        if (!TryReadStringArray(root, "select", out var select) ||
            !TryReadKnownKeys(root, out var knownKeys) ||
            !TryReadChangeLimit(root, out var limit))
        {
            return McpToolError.Serialize(McpErrorCodes.InvalidParams, "Arguments 'select', 'knownKeys' or 'limit' are invalid.");
        }

        var cap = McpRowCap.Effective(limit, ChangeRowCap());
        var request = new ChangesSinceRequest(
            Table: table,
            Cursor: cursor,
            User: userPrincipal,
            TenantId: tenantId,
            KnownKeys: knownKeys,
            SelectColumns: select,
            ClientIp: clientIp,
            MaxChanges: cap);

        ChangesSinceResponse response;
        try
        {
            response = await _changeDetection.GetChangesSinceAsync(request, ct).ConfigureAwait(false);
        }
        catch (GatewayInvalidQueryException)
        {
            return McpToolError.Serialize(McpErrorCodes.InvalidQuery, string.Empty);
        }
        catch (UnauthorizedAccessException)
        {
            return McpToolError.Serialize(McpErrorCodes.DatasetNotFound, string.Empty);
        }
        catch (GatewaySecurityException ex) when (ex is not HitLStepUpRequiredException and not TransportNotAllowedException
                                                       and not GatewayRateLimitException and not ResourceGroupExhaustedException)
        {
            return McpToolError.Serialize(ChangeErrorCode(ex.ErrorCode), string.Empty);
        }

        // The service materializes at most the cap of changes, each key at most once, so upserted + removed never exceeds it.
        McpResultMasking.Report(response.Upserted.Count > 0);
        return JsonSerializer.Serialize(new
        {
            dataset = response.Dataset,
            nextCursor = response.NextCursor,
            syncVersion = response.SyncVersion,
            upsertedCount = response.Upserted.Count,
            removedCount = response.Removed.Count,
            upserted = response.Upserted,
            removed = response.Removed,
            hasMore = response.HasMore,
            changeCap = response.HasMore ? cap : (int?)null,
        }, JsonOpts);
    }

    /// <summary>
    /// The change codes an agent can act on keep their code; a cursor bound to another caller answers like a tampered one; every other
    /// refusal (unknown, invisible, inactive, policy) is the one dataset answer.
    /// </summary>
    internal static string ChangeErrorCode(string? serviceCode) => serviceCode switch
    {
        ChangeDetectionErrorCodes.CursorExpired => McpErrorCodes.CursorExpired,
        ChangeDetectionErrorCodes.CursorInvalid or ChangeDetectionErrorCodes.CursorCallerMismatch => McpErrorCodes.CursorInvalid,
        ChangeDetectionErrorCodes.ChangeTrackingNotSupported => McpErrorCodes.ChangeTrackingNotSupported,
        ChangeDetectionErrorCodes.PrimaryKeyNotClear => McpErrorCodes.PrimaryKeyNotClear,
        _ => McpErrorCodes.DatasetNotFound,
    };

    /// <summary><c>Mcp:MaxResultRows</c> clamped by the active scope's <c>MaxResultRows</c> (same cap as the post-execution row trim).</summary>
    private int ChangeRowCap()
    {
        var cap = McpRowCap.ResolveCap(_gatewayOptions?.Mcp?.MaxResultRows ?? McpRowCap.DefaultCap);
        return ScopeQueryExecutionGuard.TryGetCurrent(out var lease) ? lease.ClampRows(cap) : cap;
    }

    private static bool TryReadChangeLimit(JsonElement root, out int? limit)
    {
        limit = null;
        if (!root.TryGetProperty("limit", out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out var value) && value >= 1)
        {
            limit = value;
            return true;
        }

        return false;
    }

    private static bool TryReadStringArray(JsonElement root, string name, out IReadOnlyList<string>? values)
    {
        values = null;
        if (!root.TryGetProperty(name, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (prop.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var list = new List<string>(prop.GetArrayLength());
        foreach (var item in prop.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString()))
            {
                return false;
            }

            list.Add(item.GetString()!);
        }

        values = list.Count > 0 ? list : null;
        return true;
    }

    /// <summary>Known keys as the HTTP route binds them (one object of primary-key values per key, values kept as JSON).</summary>
    private static bool TryReadKnownKeys(JsonElement root, out IReadOnlyList<IReadOnlyDictionary<string, object?>>? knownKeys)
    {
        knownKeys = null;
        if (!root.TryGetProperty("knownKeys", out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (prop.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var list = new List<IReadOnlyDictionary<string, object?>>(prop.GetArrayLength());
        foreach (var item in prop.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var key = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var column in item.EnumerateObject())
            {
                key[column.Name] = column.Value.Clone();
            }

            list.Add(key);
        }

        knownKeys = list.Count > 0 ? list : null;
        return true;
    }
}
