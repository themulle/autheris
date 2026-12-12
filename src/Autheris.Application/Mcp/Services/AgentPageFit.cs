namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Autheris.Application.Sql.Paging;

/// <summary>
/// Fits a paged WebSQL body for an agent token to the inspection budget of the output guard. Without it, every string value after the budget is
/// replaced by the oversize marker, the trailing <c>next</c> token included, and the follow-up request fails as an invalid paging token. The body is
/// cut to the longest prefix of whole rows whose string values, together with every string before and after <c>rows</c> and room for one page
/// token, fit the budget; <c>next</c> becomes the gateway-minted token for the rows kept (removed when none can be minted). The cut body is then
/// inspected in full like any other body.
/// </summary>
public static class AgentPageFit
{
    private static readonly JsonSerializerOptions Relaxed = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>
    /// Cuts <paramref name="json"/> when its string values exceed <paramref name="budget"/> characters. False (and no cut) when the body fits, is
    /// not a WebSQL result object with a non-empty <c>rows</c> array, or not even one row fits.
    /// </summary>
    public static bool TryCut(string json, int budget, Func<int, string?>? resumeAfter, out string cut, out int keptRows)
    {
        cut = json;
        keptRows = 0;
        if (string.IsNullOrEmpty(json) || !TryMeasure(json, out var measure) || measure.RowEnds.Count == 0)
        {
            return false;
        }

        long rowChars = measure.RowEnds[^1];
        if (measure.Prefix + rowChars + measure.Suffix + measure.Next <= budget)
        {
            return false;
        }

        long room = budget - measure.Prefix - measure.Suffix - WebSqlPageTokenCodec.MaxTokenLength;
        int kept = 0;
        while (kept < measure.RowEnds.Count && measure.RowEnds[kept] <= room)
        {
            kept++;
        }

        if (kept < 1 || kept >= measure.RowEnds.Count || JsonNode.Parse(json) is not JsonObject root || root["rows"] is not JsonArray rows)
        {
            return false;
        }

        for (int i = rows.Count - 1; i >= kept; i--)
        {
            rows.RemoveAt(i);
        }

        root["rowCount"] = kept;
        root["truncated"] = true;
        var token = resumeAfter?.Invoke(kept);
        if (token is not { Length: > 0 and <= WebSqlPageTokenCodec.MaxTokenLength })
        {
            root.Remove("next");
        }
        else if (root.ContainsKey("next"))
        {
            root["next"] = token;
        }
        else
        {
            int pageIndex = root.IndexOf("page");
            if (pageIndex >= 0)
            {
                root.Insert(pageIndex + 1, "next", token);
            }
            else
            {
                root["next"] = token;
            }
        }

        cut = root.ToJsonString(Relaxed);
        keptRows = kept;
        return true;
    }

    private sealed class Measure
    {
        /// <summary>String characters before <c>rows</c>.</summary>
        public long Prefix { get; set; }

        /// <summary>String characters after <c>rows</c>, without the top-level <c>next</c>.</summary>
        public long Suffix { get; set; }

        /// <summary>Characters of the top-level <c>next</c>.</summary>
        public long Next { get; set; }

        /// <summary>The cumulative string characters of <c>rows</c> at the end of each row.</summary>
        public List<long> RowEnds { get; } = [];
    }

    /// <summary>One reader pass that counts string value characters the way the inspector counts them (unescaped UTF-16 length).</summary>
    private static bool TryMeasure(string json, out Measure measure)
    {
        measure = new Measure();
        var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(json), new JsonReaderOptions { MaxDepth = 64 });
        int depth = 0;
        int state = 0; // 0 before rows, 1 inside rows, 2 after rows
        bool rootIsObject = false;
        string? property = null;
        long current = 0;
        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                    case JsonTokenType.StartArray:
                        if (depth == 0)
                        {
                            rootIsObject = reader.TokenType == JsonTokenType.StartObject;
                        }
                        else if (depth == 1 && state == 0 && reader.TokenType == JsonTokenType.StartArray && property == "rows")
                        {
                            state = 1;
                        }

                        depth++;
                        break;
                    case JsonTokenType.EndObject:
                    case JsonTokenType.EndArray:
                        depth--;
                        if (state == 1 && depth == 1)
                        {
                            state = 2;
                        }
                        else if (state == 1 && depth == 2)
                        {
                            measure.RowEnds.Add(current);
                        }

                        break;
                    case JsonTokenType.PropertyName:
                        if (depth == 1)
                        {
                            property = reader.GetString();
                        }

                        break;
                    case JsonTokenType.String:
                        long length = reader.ValueIsEscaped ? reader.GetString()!.Length : Encoding.UTF8.GetCharCount(reader.ValueSpan);
                        Count(measure, state, depth, property, length, ref current);
                        break;
                    default:
                        Count(measure, state, depth, property, 0, ref current);
                        break;
                }
            }
        }
        catch (JsonException)
        {
            return false;
        }

        return rootIsObject && state == 2;
    }

    private static void Count(Measure measure, int state, int depth, string? property, long length, ref long current)
    {
        switch (state)
        {
            case 0:
                measure.Prefix += length;
                break;
            case 1:
                current += length;
                if (depth == 2)
                {
                    // a scalar row
                    measure.RowEnds.Add(current);
                }

                break;
            default:
                if (depth == 1 && property == "next")
                {
                    measure.Next += length;
                }
                else
                {
                    measure.Suffix += length;
                }

                break;
        }
    }
}
