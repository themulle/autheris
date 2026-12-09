namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public static class ODataResponseFormatter
{
    public static object FormatServiceDocument(string serviceRootUrl, IReadOnlyList<TableMetadata> tables) =>
        FormatServiceDocument(serviceRootUrl, tables, metricSets: null);

    public static object FormatServiceDocument(string serviceRootUrl, IReadOnlyList<TableMetadata> tables, IReadOnlyList<ODataMetricEntitySet>? metricSets)
    {
        var cleanRoot = serviceRootUrl.TrimEnd('/');
        var entitySets = new List<object>(tables.Count);
        var names = ODataEntityNames.For(tables);
        var emitted = new HashSet<TableIdentifier>();

        foreach (var table in tables)
        {
            var id = table.Identifier;
            if (names.NameOf(id) is not { } name || !emitted.Add(id))
            {
                continue;
            }

            var relativeUrl = $"{id.Domain}/{id.Schema}/{id.TableName}";

            entitySets.Add(new Dictionary<string, object?>
            {
                ["name"] = name,
                ["kind"] = "EntitySet",
                ["url"] = relativeUrl
            });
        }

        ODataMetricCsdl.AppendServiceDocumentEntries(entitySets, metricSets);
        return new Dictionary<string, object?>
        {
            ["@odata.context"] = $"{cleanRoot}/$metadata",
            ["value"] = entitySets
        };
    }

    public static object FormatEntitySetResponse(
        string serviceRootUrl,
        TableIdentifier table,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        long? totalCount = null,
        string? nextLink = null,
        string? entitySetName = null)
    {
        var cleanRoot = serviceRootUrl.TrimEnd('/');
        var context = $"{cleanRoot}/$metadata#{entitySetName ?? ODataEntityNames.BaseName(table)}";

        var result = new Dictionary<string, object?>
        {
            ["@odata.context"] = context
        };

        if (totalCount.HasValue)
        {
            result["@odata.count"] = totalCount.Value;
        }

        result["value"] = rows;

        if (!string.IsNullOrWhiteSpace(nextLink))
        {
            result["@odata.nextLink"] = nextLink;
        }

        return result;
    }

    public static object FormatErrorResponse(string code, string message, string? ticketId = null)
    {
        if (!string.IsNullOrWhiteSpace(ticketId))
        {
            return new ODataStepUpErrorEnvelope(new ODataStepUpErrorBody(code, message, ticketId));
        }

        return new
        {
            error = new
            {
                code,
                message
            }
        };
    }

    private sealed record ODataStepUpErrorEnvelope(
        [property: JsonPropertyName("error")] ODataStepUpErrorBody Error);

    private sealed record ODataStepUpErrorBody(
        [property: JsonPropertyName("code")] string Code,
        [property: JsonPropertyName("message")] string Message,
        [property: JsonPropertyName("ticketId")] string TicketId);
}
