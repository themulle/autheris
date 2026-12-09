namespace Autheris.Application.Mcp.Services;

using System;
using System.Text.Json;
using System.Text.Json.Nodes;
using Autheris.Application.Catalog;
using Autheris.Domain.Common;

/// <summary>
/// Puts the dataset names of an MCP tool call into their catalog form before the guardrail and the executor read them, so both decide on
/// the same object: <c>products.&lt;schema&gt;.&lt;name&gt;</c>, <c>semantic.&lt;model&gt;</c> and a bare model name become the object of the
/// session tenant (<see cref="CatalogObjectNames"/>); a bare model name only in <c>dataset</c> and <c>sqlName</c>. Only the dataset arguments are touched, every other value stays byte-identical, and an
/// argument that names no tenant-scoped object is left as it is.
/// </summary>
internal static class McpDatasetNameArguments
{
    private static readonly string[] SingleNameArguments = ["dataset", "table", "sqlName"];
    private const string ListArgument = "datasets";

    /// <summary>The arguments with expanded dataset names; the input itself when nothing changes or it is no JSON object.</summary>
    public static string? Expand(string? argumentsJson, string? sessionTenant)
    {
        if (string.IsNullOrWhiteSpace(argumentsJson) || !TenantId.TryParse(sessionTenant, out var tenant) || !MayNameDataset(argumentsJson))
        {
            return argumentsJson;
        }

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(argumentsJson) as JsonObject;
        }
        catch (JsonException)
        {
            return argumentsJson;
        }

        if (root is null)
        {
            return argumentsJson;
        }

        var changed = false;
        foreach (var name in SingleNameArguments)
        {
            if (root[name] is JsonValue value && TryExpand(value, tenant, allowBareModelName: name != "table", out var expanded))
            {
                root[name] = expanded;
                changed = true;
            }
        }

        if (root[ListArgument] is JsonArray list)
        {
            for (var i = 0; i < list.Count; i++)
            {
                if (list[i] is JsonValue item && TryExpand(item, tenant, allowBareModelName: false, out var expanded))
                {
                    list[i] = expanded;
                    changed = true;
                }
            }
        }

        return changed ? root.ToJsonString() : argumentsJson;
    }

    private static bool MayNameDataset(string argumentsJson) =>
        argumentsJson.Contains("\"dataset", StringComparison.Ordinal) ||
        argumentsJson.Contains("\"table\"", StringComparison.Ordinal) ||
        argumentsJson.Contains("\"sqlName\"", StringComparison.Ordinal);

    private static bool TryExpand(JsonValue value, TenantId tenant, bool allowBareModelName, out string expanded)
    {
        expanded = string.Empty;
        if (!value.TryGetValue<string>(out var text) ||
            !CatalogObjectNames.TryParseStrict(text, tenant, allowBareModelName, out var id))
        {
            return false;
        }

        // Only a name that resolved to a tenant-scoped object is rewritten; every other dataset id keeps the client's spelling.
        if (!CatalogObjectNames.TryShortParts(id, out _, out _))
        {
            return false;
        }

        expanded = id.ToString();
        return !string.Equals(expanded, text, StringComparison.Ordinal);
    }
}
