namespace Autheris.Application.Sql.Tree;

using System;
using System.Globalization;
using System.Text.Json.Nodes;

/// <summary>Converts scalar values between JSON nodes and the CLR values of tree rows.</summary>
internal static class TreeJsonScalars
{
    public static object? JsonNodeToObject(JsonNode? node)
    {
        if (node == null) return null;
        if (node is JsonValue val)
        {
            if (val.TryGetValue<long>(out var l)) return l;

            // An integer beyond Int64 keeps every digit.
            if (val.TryGetValue<decimal>(out var big) && val.ToJsonString().AsSpan().IndexOfAny('.', 'e', 'E') < 0) return big;
            if (val.TryGetValue<double>(out var d)) return d;
            if (val.TryGetValue<bool>(out var b)) return b;
            if (val.TryGetValue<string>(out var s)) return s;
            return val.ToString();
        }
        return node;
    }

    public static JsonNode? ToJsonNode(object? value) => value switch
    {
        null or DBNull => null,
        string s => JsonValue.Create(s),
        bool b => JsonValue.Create(b),
        int i => JsonValue.Create(i),
        long l => JsonValue.Create(l),
        double d => JsonValue.Create(d),
        float f => JsonValue.Create(f),
        decimal m => JsonValue.Create(m),
        DateTime dt => JsonValue.Create(dt.ToString("O", CultureInfo.InvariantCulture)),
        DateTimeOffset dto => JsonValue.Create(dto.ToString("O", CultureInfo.InvariantCulture)),
        _ => JsonValue.Create(Convert.ToString(value, CultureInfo.InvariantCulture))
    };
}
