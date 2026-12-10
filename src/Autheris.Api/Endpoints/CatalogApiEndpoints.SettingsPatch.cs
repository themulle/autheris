namespace Autheris.Api.Endpoints;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Approvals;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

/// <summary>PATCH catalog-settings: one partial update that replaces the separate tag, discovery and privacy writes.</summary>
public static partial class CatalogApiEndpoints
{
    /// <summary>Largest accepted PATCH body.</summary>
    internal const int PatchBodyLimitBytes = 64 * 1024;

    /// <summary>Deepest accepted JSON nesting of a PATCH body.</summary>
    internal const int MaxPatchJsonDepth = 8;

    // Nested key and filter objects: unknown or duplicate members are refused, never ignored.
    private static readonly JsonSerializerOptions NestedPatchJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        MaxDepth = MaxPatchJsonDepth
    };

    /// <summary>
    /// Builds one <see cref="DatasetCatalogEdit"/> from the body and hands it to the service once. The handler adds no authorization of its own:
    /// the service decides per member, and every body problem (unknown member, wrong type, empty body, bad <c>dryRun</c>) is passed on as a
    /// malformed edit so that it is answered only after authorization.
    /// </summary>
    internal static async Task<IResult> PatchDatasetCatalogSettingsHandler(
        string datasetId,
        HttpContext httpContext,
        [FromServices] IDatasetCatalogAdminService service,
        CancellationToken ct)
    {
        if (!TryParseDatasetRoute(datasetId, httpContext, out var dataset, out var invalid))
        {
            return invalid!;
        }

        var dryRunValid = TryReadStrictDryRun(httpContext.Request, out var dryRun);
        var dto = await TryReadPatchBodyAsync(httpContext.Request, ct).ConfigureAwait(false);
        var edit = BuildEdit(dto, dryRunValid);

        // The precondition is required. An unparsable one is only flagged here and a missing one never matches: the service answers both after
        // authorization (412, or 428 when none was sent), so neither reveals whether the dataset exists.
        var ifMatchValid = IfMatchPrecondition.TryRead(httpContext, required: true, out var expected, out _);
        edit = ifMatchValid
            ? edit with { IfMatch = expected }
            : IfMatchPrecondition.HasPrecondition(httpContext)
                ? edit with { IfMatchMalformed = true }
                : edit with { IfMatch = IfMatchPrecondition.NeverMatches };
        try
        {
            edit = edit with { CallerContext = httpContext.GetSecurityContext() };
        }
        catch (UnauthorizedAccessException)
        {
            // The service derives the context from the principal when none is supplied.
        }

        if (dryRun && dryRunValid)
        {
            // A simulation is a read: the route-level mutation record is not written for it.
            // Switch to the shared dry-run audit marker once it exists.
            ApprovalDecisionRequest.SetAuditType(httpContext, AuditEventTypes.CatalogRead);
        }

        return MapCatalogResult(await service.ApplyAsync(httpContext.User, dataset, edit, "admin", ct, dryRun && dryRunValid).ConfigureAwait(false), httpContext);
    }

    private static DatasetCatalogEdit BuildEdit(PatchDatasetCatalogSettingsDto? dto, bool dryRunValid)
    {
        if (dto is null || !dryRunValid)
        {
            return new DatasetCatalogEdit(null, null, null) { Malformed = true };
        }

        // A key payload with a bad direction keeps an empty placeholder, so the capability for the member is still decided before the 400.
        DatasetKeyEdit? keys = null;
        var malformed = false;
        Autheris.Application.Governance.Interfaces.DatasetProtectionEdit? protection = null;
        if (dto.Protection is not null)
        {
            if (string.IsNullOrWhiteSpace(dto.Protection.ProtectionClass))
            {
                protection = new Autheris.Application.Governance.Interfaces.DatasetProtectionEdit(null, dto.Protection.MaskCategory);
            }
            else if (Autheris.Domain.Security.ProtectionClassExtensions.TryParse(dto.Protection.ProtectionClass, out var parsedClass))
            {
                protection = new Autheris.Application.Governance.Interfaces.DatasetProtectionEdit(parsedClass, dto.Protection.MaskCategory);
            }
            else
            {
                // An unknown class keeps a placeholder so the capability for the member is still decided before the 400.
                protection = new Autheris.Application.Governance.Interfaces.DatasetProtectionEdit(null, null);
                malformed = true;
            }
        }

        if (dto.Keys is not null && !dto.Keys.TryToEdit(out keys))
        {
            keys = new DatasetKeyEdit([], []);
            malformed = true;
        }

        return new DatasetCatalogEdit(
            dto.Tags,
            dto.AddTags,
            dto.RemoveTags,
            dto.MinGroupSize,
            dto.NonPersonal,
            dto.Hidden,
            dto.HiddenColumns,
            dto.SamplesDisabled,
            dto.State,
            dto.StateReason,
            keys,
            dto.RequiredFilters?.ToDomain(),
            protection)
        {
            Malformed = malformed
        };
    }

    /// <summary>Absent is false; exactly one lower-case <c>true</c> or <c>false</c> value is accepted, anything else is invalid.</summary>
    internal static bool TryReadStrictDryRun(HttpRequest request, out bool dryRun)
    {
        dryRun = false;
        if (!request.Query.TryGetValue("dryRun", out var values))
        {
            return true;
        }

        if (values.Count != 1)
        {
            return false;
        }

        var raw = values[0];
        if (string.Equals(raw, "true", StringComparison.Ordinal))
        {
            dryRun = true;
            return true;
        }

        return string.Equals(raw, "false", StringComparison.Ordinal);
    }

    /// <summary>Parses the body strictly; null when it is empty, too large, too deeply nested, not an object, has an unknown or duplicate member, a wrong member type, or no effective member.</summary>
    private static async Task<PatchDatasetCatalogSettingsDto?> TryReadPatchBodyAsync(HttpRequest request, CancellationToken ct)
    {
        byte[] bytes;
        try
        {
            using var buffer = new MemoryStream();
            var chunk = ArrayPool<byte>.Shared.Rent(4096);
            try
            {
                int read;
                while ((read = await request.Body.ReadAsync(chunk.AsMemory(), ct).ConfigureAwait(false)) > 0)
                {
                    if (buffer.Length + read > PatchBodyLimitBytes)
                    {
                        return null;
                    }

                    buffer.Write(chunk, 0, read);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(chunk);
            }

            bytes = buffer.ToArray();
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or BadHttpRequestException)
        {
            return null;
        }

        if (bytes.Length == 0)
        {
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = MaxPatchJsonDepth });
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            IReadOnlyList<string>? tags = null, addTags = null, removeTags = null, hiddenColumns = null;
            string? minGroupSize = null, state = null, stateReason = null;
            SetDatasetKeysDto? keys = null;
            SetDatasetRequiredFiltersDto? requiredFilters = null;
            PatchDatasetProtectionDto? protection = null;
            bool? nonPersonal = null, hidden = null, samplesDisabled = null;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var member in doc.RootElement.EnumerateObject())
            {
                if (!seen.Add(member.Name))
                {
                    return null;
                }

                var value = member.Value;
                var ok = member.Name.ToLowerInvariant() switch
                {
                    "tags" => TryList(value, out tags),
                    "addtags" => TryList(value, out addTags),
                    "removetags" => TryList(value, out removeTags),
                    "hiddencolumns" => TryList(value, out hiddenColumns),
                    "mingroupsize" => TryString(value, out minGroupSize),
                    "nonpersonal" => TryBool(value, out nonPersonal),
                    "hidden" => TryBool(value, out hidden),
                    "samplesdisabled" => TryBool(value, out samplesDisabled),
                    "state" => TryString(value, out state),
                    "statereason" => TryString(value, out stateReason),
                    "keys" => TryNested(value, out keys),
                    "requiredfilters" => TryNested(value, out requiredFilters),
                    "protection" => TryNested(value, out protection),
                    _ => false,
                };
                if (!ok)
                {
                    return null;
                }
            }

            var any = tags is not null || addTags is not null || removeTags is not null || hiddenColumns is not null
                || minGroupSize is not null || nonPersonal.HasValue || hidden.HasValue || samplesDisabled.HasValue
                || state is not null || keys is not null || requiredFilters is not null || protection is not null;
            if (!any || (stateReason is not null && state is null) || (tags is not null && (addTags is not null || removeTags is not null)))
            {
                return null;
            }

            return new PatchDatasetCatalogSettingsDto(tags, addTags, removeTags, minGroupSize, nonPersonal, hidden, hiddenColumns, samplesDisabled, state, stateReason, keys, requiredFilters, protection);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool TryNested<T>(JsonElement value, out T? result)
        where T : class
    {
        result = null;
        if (value.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (value.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        try
        {
            result = value.Deserialize<T>(NestedPatchJsonOptions);
            return result is not null;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryBool(JsonElement value, out bool? result)
    {
        result = null;
        switch (value.ValueKind)
        {
            case JsonValueKind.Null:
                return true;
            case JsonValueKind.True:
                result = true;
                return true;
            case JsonValueKind.False:
                result = false;
                return true;
            default:
                return false;
        }
    }

    private static bool TryString(JsonElement value, out string? result)
    {
        result = null;
        if (value.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (value.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        result = value.GetString();
        return true;
    }

    private static bool TryList(JsonElement value, out IReadOnlyList<string>? result)
    {
        result = null;
        if (value.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (value.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var list = new List<string>(value.GetArrayLength());
        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not { } text)
            {
                return false;
            }

            list.Add(text);
        }

        result = list;
        return true;
    }
}
