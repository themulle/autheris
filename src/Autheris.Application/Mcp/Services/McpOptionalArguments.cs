namespace Autheris.Application.Mcp.Services;

using System;
using System.Buffers;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Text.Json;

/// <summary>
/// Issue #1987: some MCP clients (e.g. the OpenAI Responses API with non-strict tools) send every optional argument of a tool and fill the
/// ones they do not need with an empty value. For the built-in tools listed in <see cref="NormalizedTools"/>, a top-level argument that the
/// input schema declares, that is not <c>required</c>, and whose value is <c>""</c>, <c>[]</c> or <c>null</c> is treated as not given: it is
/// removed before any gate, guardrail or tool reads the arguments, so every consumer decides on the same arguments.
/// </summary>
/// <remarks>
/// <para>Required arguments are never touched (an empty required argument stays invalid). Undeclared arguments are never touched (the
/// closed-world validator still rejects them). Arguments with duplicate names (exact or case variants) are left unchanged so the
/// validator still rejects the ambiguity. Only the exact empty string counts as empty; whitespace and <c>{}</c> are values.</para>
/// <para>Which tools are normalized is a reviewed, closed list: for each of them an absent optional argument gives the same result as an
/// empty one, or an empty one is an error today. The excluded tools are listed in <see cref="ExcludedTools"/>: the admin tools, where an
/// empty list or text clears a setting (e.g. <c>hiddenColumns: []</c>), and the curated tools and dynamic tools (GraphQL discovery,
/// <c>Mcp:AllowedOperations</c>, API and semantic tools), whose optional arguments are forwarded as equality filters, so an empty value
/// selects the rows with an empty value while an absent one does not filter at all.</para>
/// </remarks>
public static class McpOptionalArguments
{
    /// <summary>
    /// Built-in tools whose empty optional arguments mean "not given" (reviewed per argument for #1987). The registry refuses a dynamic tool
    /// that collides with a built-in name, so a name in this list is always the built-in tool.
    /// </summary>
    public static readonly FrozenSet<string> NormalizedTools = new[]
    {
        McpDatasetTools.QueryGraphQl, McpDatasetTools.DescribeDataset, McpDatasetTools.SampleRows, McpDatasetTools.RequestAccess,
        McpDatasetTools.DescribeMyAccess, McpDatasetTools.AnalyzeQuery, McpDatasetTools.QuerySql, McpDatasetTools.QueryDataset,
        McpDatasetTools.SearchCatalog, McpDatasetTools.ListDatasources, McpDatasetTools.ListContainers, McpDatasetTools.GetDataLineage,
        McpDatasetTools.DescribeApi, McpDatasetTools.InvokeApi, McpDatasetTools.CallProcedure, McpDatasetTools.SubmitQueryJob,
        McpDatasetTools.GetQueryJob, McpDatasetTools.CancelQueryJob, McpDatasetTools.GetChanges,
        McpDocTools.SearchDocs, McpDocTools.LookupErrorCode, McpDocTools.GetProcedure, McpDocTools.ListDocTopics,
        McpDocTools.ListApplications, McpDocTools.DepositDocumentation, McpDocTools.ReadDocument,
        McpSemanticTools.ListMetrics, McpSemanticTools.DescribeMetric, McpSemanticTools.QueryMetrics
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Built-in tools whose arguments are passed on unchanged, because an empty value has its own meaning there.</summary>
    public static readonly FrozenSet<string> ExcludedTools = new[]
    {
        // Admin tools: an empty list or text is a state edit (clears tags, hidden columns, required filters, keys, ...).
        Autheris.Application.Mcp.Tools.McpAdminTools.PlanAccess, Autheris.Application.Mcp.Tools.McpAdminTools.ApplyAccess,
        Autheris.Application.Mcp.Tools.McpAdminTools.RegisterDatasource, Autheris.Application.Mcp.Tools.McpAdminTools.ResolvePrincipal,
        Autheris.Application.Mcp.Tools.McpAdminTools.SetDatasetCatalog,

        // Curated tools: optional arguments are equality filters ("" selects rows with an empty value; absent selects all rows).
        "get_golden_queries", "simulate_query", "query_customers", "query_invoices"
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The arguments with every empty optional argument of <paramref name="tool"/> removed. Returns <paramref name="argumentsJson"/> itself
    /// (same reference) when nothing is removed, the tool is not normalized, or the input is not a well-formed, unambiguous JSON object.
    /// </summary>
    public static string? Normalize(Autheris.Domain.Model.McpToolDefinition tool, string? argumentsJson)
    {
        ArgumentNullException.ThrowIfNull(tool);
        if (string.IsNullOrWhiteSpace(argumentsJson)
            || !NormalizedTools.Contains(tool.Name)
            || argumentsJson.Length > PersistedToolValidator.MaxArgumentsBytes)
        {
            return argumentsJson;
        }

        try
        {
            if (!TryReadOptional(tool.InputJsonSchema, out var optional))
            {
                return argumentsJson;
            }

            using var doc = JsonDocument.Parse(argumentsJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return argumentsJson;
            }

            var exact = new HashSet<string>(StringComparer.Ordinal);
            var folded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var removed = 0;
            foreach (var property in root.EnumerateObject())
            {
                if (!exact.Add(property.Name) || !folded.Add(property.Name))
                {
                    // Ambiguous names: left for the validator to reject; removing one of them would hide the duplicate.
                    return argumentsJson;
                }

                if (optional.Contains(property.Name) && IsEmpty(property.Value))
                {
                    removed++;
                }
            }

            if (removed == 0)
            {
                return argumentsJson;
            }

            var buffer = new ArrayBufferWriter<byte>(argumentsJson.Length);
            using (var writer = new Utf8JsonWriter(buffer))
            {
                writer.WriteStartObject();
                foreach (var property in root.EnumerateObject())
                {
                    if (!(optional.Contains(property.Name) && IsEmpty(property.Value)))
                    {
                        property.WriteTo(writer);
                    }
                }

                writer.WriteEndObject();
            }

            return System.Text.Encoding.UTF8.GetString(buffer.WrittenSpan);
        }
        catch (JsonException)
        {
            // Malformed input is rejected later by the same parser and validator as before.
            return argumentsJson;
        }
    }

    /// <summary>The request with <paramref name="argumentsJson"/>; the same instance when the arguments are the same reference.</summary>
    public static Autheris.Domain.Model.McpToolCallRequest WithArguments(Autheris.Domain.Model.McpToolCallRequest request, string? argumentsJson)
    {
        ArgumentNullException.ThrowIfNull(request);
        return ReferenceEquals(argumentsJson, request.ArgumentsJson) ? request : request with { ArgumentsJson = argumentsJson! };
    }

    /// <summary><c>""</c>, <c>[]</c> or <c>null</c>.</summary>
    internal static bool IsEmpty(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Null => true,
        JsonValueKind.String => value.ValueEquals(string.Empty),
        JsonValueKind.Array => value.GetArrayLength() == 0,
        _ => false
    };

    /// <summary>Top-level properties the schema declares and does not require (ordinal names, as the validator compares them).</summary>
    private static bool TryReadOptional(string? schemaJson, out HashSet<string> optional)
    {
        optional = new HashSet<string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(schemaJson))
        {
            return false;
        }

        using var schemaDoc = JsonDocument.Parse(schemaJson);
        var schema = schemaDoc.RootElement;
        if (schema.ValueKind != JsonValueKind.Object
            || !schema.TryGetProperty("properties", out var properties)
            || properties.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var required = new HashSet<string>(StringComparer.Ordinal);
        if (schema.TryGetProperty("required", out var requiredList))
        {
            if (requiredList.ValueKind != JsonValueKind.Array)
            {
                return false;
            }

            foreach (var name in requiredList.EnumerateArray())
            {
                if (name.ValueKind != JsonValueKind.String)
                {
                    return false;
                }

                required.Add(name.GetString()!);
            }
        }

        foreach (var property in properties.EnumerateObject())
        {
            if (!required.Contains(property.Name))
            {
                optional.Add(property.Name);
            }
        }

        return optional.Count > 0;
    }
}
