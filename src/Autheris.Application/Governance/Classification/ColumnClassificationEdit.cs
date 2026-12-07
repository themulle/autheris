namespace Autheris.Application.Governance.Classification;

using System.Text.Json;
using Autheris.Domain.Security;

/// <summary>
/// One requested change of a column: classification codes (replace with <see cref="SetCodes"/>, or <see cref="AddCodes"/> and
/// <see cref="RemoveCodes"/>) and/or the column protection. It carries no provenance member: the source is decided by the caller kind.
/// </summary>
public sealed record ColumnClassificationEdit(
    IReadOnlyList<string>? SetCodes,
    IReadOnlyList<string>? AddCodes,
    IReadOnlyList<string>? RemoveCodes,
    ProtectionEdit? Protection)
{
    /// <summary>
    /// Set when the request body did not have the expected shape. The service reports it as invalid only after it has authorized the
    /// caller for the column, so the message cannot be used to probe columns the caller may not see.
    /// </summary>
    public string? ShapeError { get; init; }

    public static ColumnClassificationEdit Malformed(string message) => new(null, null, null, null) { ShapeError = message };

    /// <summary>Reads the PATCH body; any unknown member (for example a <c>source</c>) makes the edit malformed.</summary>
    public static ColumnClassificationEdit FromJson(JsonElement body)
    {
        if (body.ValueKind != JsonValueKind.Object)
        {
            return Malformed("The request body must be a JSON object.");
        }

        IReadOnlyList<string>? set = null;
        IReadOnlyList<string>? add = null;
        IReadOnlyList<string>? remove = null;
        ProtectionEdit? protection = null;

        foreach (var member in body.EnumerateObject())
        {
            switch (member.Name)
            {
                case "codes":
                    if (member.Value.ValueKind != JsonValueKind.Object)
                    {
                        return Malformed("'codes' must be an object.");
                    }

                    foreach (var part in member.Value.EnumerateObject())
                    {
                        if (!TryReadCodes(part.Value, out var list))
                        {
                            return Malformed($"'codes.{part.Name}' must be an array of strings.");
                        }

                        switch (part.Name)
                        {
                            case "set": set = list; break;
                            case "add": add = list; break;
                            case "remove": remove = list; break;
                            default: return Malformed("'codes' accepts only 'set', 'add' and 'remove'.");
                        }
                    }

                    break;
                case "protection":
                    if (!TryReadProtection(member.Value, out protection, out var protectionError))
                    {
                        return Malformed(protectionError!);
                    }

                    break;
                default:
                    return Malformed("The request body accepts only 'codes' and 'protection'.");
            }
        }

        return new ColumnClassificationEdit(set, add, remove, protection);
    }

    private static bool TryReadCodes(JsonElement value, out IReadOnlyList<string> codes)
    {
        var list = new List<string>();
        codes = list;
        if (value.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not { } text)
            {
                return false;
            }

            list.Add(text);
        }

        return true;
    }

    private static bool TryReadProtection(JsonElement value, out ProtectionEdit? edit, out string? error)
    {
        edit = null;
        error = null;
        if (value.ValueKind != JsonValueKind.Object)
        {
            error = "'protection' must be an object.";
            return false;
        }

        var clear = false;
        ProtectionClass? cls = null;
        string? mask = null;
        var hasValue = false;
        foreach (var member in value.EnumerateObject())
        {
            switch (member.Name)
            {
                case "clear" when member.Value.ValueKind is JsonValueKind.True or JsonValueKind.False:
                    clear = member.Value.GetBoolean();
                    break;
                case "class" when member.Value.ValueKind is JsonValueKind.String or JsonValueKind.Null:
                    if (member.Value.ValueKind == JsonValueKind.String)
                    {
                        if (!ProtectionClassExtensions.TryParse(member.Value.GetString(), out var parsed))
                        {
                            error = "'protection.class' is not a known protection class.";
                            return false;
                        }

                        cls = parsed;
                        hasValue = true;
                    }

                    break;
                case "maskCategory" when member.Value.ValueKind is JsonValueKind.String or JsonValueKind.Null:
                    mask = member.Value.GetString();
                    hasValue |= !string.IsNullOrWhiteSpace(mask);
                    break;
                default:
                    error = "'protection' accepts only 'class', 'maskCategory' and 'clear'.";
                    return false;
            }
        }

        if (clear)
        {
            if (hasValue)
            {
                error = "'protection.clear' cannot be combined with a class or mask category.";
                return false;
            }

            edit = new ProtectionEdit(null, null);
            return true;
        }

        if (!hasValue)
        {
            error = "'protection' needs a class, a mask category or 'clear': true.";
            return false;
        }

        edit = new ProtectionEdit(cls, string.IsNullOrWhiteSpace(mask) ? null : mask);
        return true;
    }
}
