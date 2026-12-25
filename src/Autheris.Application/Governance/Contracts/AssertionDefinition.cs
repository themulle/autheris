namespace Autheris.Application.Governance.Contracts;

using System;
using System.Buffers;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Model;

/// <summary>
/// The definition of an assertion (severity, type, column and rule) as text. A proposal carries the whole text, so a reviewer sees both definitions and an approval
/// can write the new one. A plan carries the severity and a digest: a changed rule changes the plan and its hash, and the text of a stored rule is not shown.
/// </summary>
public static class AssertionDefinition
{
    private static readonly JsonWriterOptions Options = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>The digest of everything that decides the check, without its severity.</summary>
    public static string Digest(StoredAssertion assertion)
    {
        ArgumentNullException.ThrowIfNull(assertion);
        return MetadataStateHash.Compute(assertion.Type.ToString(), assertion.Column, assertion.RuleJson);
    }

    public static string Summarize(StoredAssertion assertion) => $"{Severity(assertion)} sha256:{Digest(assertion)}";

    public static string Serialize(StoredAssertion assertion)
    {
        ArgumentNullException.ThrowIfNull(assertion);
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, Options))
        {
            writer.WriteStartObject();
            writer.WriteString("severity", Severity(assertion));
            writer.WriteString("type", assertion.Type.ToString());
            writer.WriteString("column", assertion.Column);
            writer.WritePropertyName("rule");
            if (IsObject(assertion.RuleJson))
            {
                writer.WriteRawValue(assertion.RuleJson!);
            }
            else
            {
                writer.WriteStringValue(assertion.RuleJson);
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    /// <summary>The assertion a serialized definition stands for, without a result; null for any other text.</summary>
    public static StoredAssertion? Parse(string assertionId, string? text)
    {
        if (!IsObject(text))
        {
            return null;
        }

        using var document = JsonDocument.Parse(text!);
        var root = document.RootElement;
        if (!Enum.TryParse<AssertionSeverity>(Text(root, "severity"), ignoreCase: true, out var severity) || !Enum.IsDefined(severity)
            || !Enum.TryParse<AssertionType>(Text(root, "type"), out var type) || !Enum.IsDefined(type))
        {
            return null;
        }

        var rule = root.TryGetProperty("rule", out var value) && value.ValueKind == JsonValueKind.Object ? value.GetRawText() : Text(root, "rule");
        return new StoredAssertion(assertionId, type, Text(root, "column"), rule, severity);
    }

    private static string Severity(StoredAssertion assertion) => assertion.Severity.ToString().ToUpperInvariant();

    private static string? Text(JsonElement root, string name) => root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool IsObject(string? json)
    {
        if (string.IsNullOrEmpty(json))
        {
            return false;
        }

        try
        {
            using var document = JsonDocument.Parse(json);
            return document.RootElement.ValueKind == JsonValueKind.Object;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
