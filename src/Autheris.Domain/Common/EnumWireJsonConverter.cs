using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Autheris.Domain.Common;

/// <summary>
/// Pins an enum type to the UPPER_SNAKE wire spelling of <see cref="EnumWireFormat"/> in every serializer, also one without the HTTP
/// enum converter (for example the MCP result options). Reading accepts defined member names only (no integers).
/// </summary>
public sealed class EnumWireJsonConverter<TEnum> : JsonConverter<TEnum> where TEnum : struct, Enum
{
    public override TEnum Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String && EnumWireFormat.TryParse<TEnum>(reader.GetString(), out var value))
        {
            return value;
        }

        throw new JsonException($"Expected one of the {typeof(TEnum).Name} names.");
    }

    public override void Write(Utf8JsonWriter writer, TEnum value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStringValue(value.ToWire());
    }
}
