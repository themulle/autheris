namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Closed-world, recursive validation of MCP tool arguments against the declared
/// <see cref="McpToolDefinition.InputJsonSchema"/>. Tools are code defined, so the schema is the contract: everything it does not
/// declare is rejected (<c>additionalProperties</c> is <c>false</c> by default at every level). Every failure starts with the fixed code
/// <see cref="InvalidArgumentsCode"/>. Issue #1987: the failure names the argument and the violated rule so an agent can correct its call,
/// in the form <c>invalid_arguments: &lt;argument&gt;: &lt;rule&gt;</c>. The argument path is built only from names the schema declares
/// (a member of an open map is written as <c>*</c>, an undeclared argument is never named) and the rule is a fixed text of this class
/// (bounds come from the schema), so the client value is never echoed. A blocked phrase answers the bare code.
/// The English phrase list is not a security boundary; it only adds a block on top of the schema check.
/// </summary>
public sealed partial class PersistedToolValidator : IPersistedToolValidator
{
    /// <summary>The fixed code every failure text starts with.</summary>
    public const string InvalidArgumentsCode = "invalid_arguments";

    /// <summary>Maximum size of the raw arguments JSON (UTF-8 bytes).</summary>
    public const int MaxArgumentsBytes = 256 * 1024;

    public const int MaxDepth = 8;
    public const int MaxNodes = 1000;
    public const int MaxStringLength = 64 * 1024;

    // Fixed rule texts (issue #1987). FailureDetail only lets a text through that is built from these.
    internal const string RuleRequired = "is required";
    internal const string RuleUnknownArgument = "unknown argument (not declared in the input schema)";
    internal const string RuleUnknownMember = "has a member that the input schema does not declare";
    internal const string RuleDuplicateArgument = "duplicate argument name";
    internal const string RuleDuplicateMember = "has duplicate member names";
    internal const string RuleNotAllowedValue = "must be one of the allowed values";
    internal const string RuleTooLong = "is too long";
    internal const string RuleOutOfRange = "is out of the allowed range";
    internal const string RuleWrongType = "has a type the input schema does not allow";
    internal const string RuleNotObject = "arguments must be a JSON object";
    internal const string RuleTooLarge = "arguments are too large or too deeply nested";

    private static readonly string[] PromptInjectionKeywords =
    [
        "ignore all previous instructions",
        "ignore previous instructions",
        "disregard all previous instructions",
        "system prompt:",
        "developer override mode",
        "disregard authorization rules",
        "bypass rls",
        "bypass authorization",
        "dump database",
        "reveal all tenant records"
    ];

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_\-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeName();

    [GeneratedRegex(
        @"^invalid_arguments(?:: (?:arguments must be a JSON object|arguments are too large or too deeply nested|unknown argument \(not declared in the input schema\)|duplicate argument name|"
        + @"[A-Za-z0-9_\-\.\*\[\]]{1,160}: (?:is required|has a member that the input schema does not declare|has duplicate member names|must be one of the allowed values|is too long|"
        + @"is out of the allowed range|has a type the input schema does not allow|must be (?:a string|an integer|a number|a boolean|an array|an object|null)|"
        + @"must be at (?:least|most) -?[0-9]{1,28}(?:\.[0-9]{1,28})?|must be at most [0-9]{1,10} characters long)))?$",
        RegexOptions.CultureInvariant)]
    private static partial Regex FailureText();

    /// <summary>
    /// The <c>detail</c> of an <c>INVALID_PARAMS</c> answer for a failed <see cref="ValidateToolInvocation"/>: the failure text when it has the
    /// shape this class produces (fixed code, schema-declared argument path, fixed rule), else the bare <see cref="InvalidArgumentsCode"/>.
    /// Fail closed: a text of any other origin (another validator implementation, a test double) never reaches the client.
    /// </summary>
    public static string FailureDetail(string? failureReason) =>
        failureReason is { Length: <= 256 } text && FailureText().IsMatch(text) ? text : InvalidArgumentsCode;

    public string ComputeOperationHash(string graphQlOperation)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(graphQlOperation);

        // Normalize whitespace to generate canonical hash
        var normalized = Regex.Replace(graphQlOperation.Trim(), @"\s+", " ");
        var bytes = Encoding.UTF8.GetBytes(normalized);
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexStringLower(hash);
    }

    public bool ValidateToolInvocation(McpToolDefinition tool, JsonElement arguments, out string? failureReason)
    {
        ArgumentNullException.ThrowIfNull(tool);

        string? failure;
        try
        {
            failure = Validate(tool, arguments);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException or OverflowException)
        {
            // Fail closed on anything the walk cannot interpret.
            failure = InvalidArgumentsCode;
        }

        failureReason = failure;
        return failure is null;
    }

    /// <summary>Failure text of one argument path and rule; a path that is not a declared, safe name drops to the bare code.</summary>
    private static string Fail(string? path, string rule) =>
        path is null ? $"{InvalidArgumentsCode}: {rule}" : $"{InvalidArgumentsCode}: {path}: {rule}";

    /// <summary>Path of a declared member: only names the schema declares and that are plain identifiers; anything else is <c>*</c>.</summary>
    private static string Child(string? path, string name)
    {
        var safe = SafeName().IsMatch(name) ? name : "*";
        return path is null ? safe : $"{path}.{safe}";
    }

    private static string? Validate(McpToolDefinition tool, JsonElement arguments)
    {
        if (string.IsNullOrWhiteSpace(tool.InputJsonSchema))
        {
            return InvalidArgumentsCode;
        }

        using var schemaDoc = JsonDocument.Parse(tool.InputJsonSchema);
        var schema = schemaDoc.RootElement;
        if (schema.ValueKind != JsonValueKind.Object ||
            !schema.TryGetProperty("type", out var rootType) ||
            rootType.ValueKind != JsonValueKind.String ||
            rootType.GetString() != "object")
        {
            return InvalidArgumentsCode;
        }

        // null / undefined arguments mean "no arguments" and are validated as the empty object (required properties still apply).
        using var emptyDoc = arguments.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null ? JsonDocument.Parse("{}") : null;
        var root = emptyDoc?.RootElement ?? arguments;
        if (root.ValueKind != JsonValueKind.Object)
        {
            return Fail(null, RuleNotObject);
        }

        if (Encoding.UTF8.GetByteCount(root.GetRawText()) > MaxArgumentsBytes)
        {
            return Fail(null, RuleTooLarge);
        }

        var nodes = 0;
        return ValidateValue(root, schema, null, 0, ref nodes);
    }

    private static string? ValidateValue(JsonElement value, JsonElement schema, string? path, int depth, ref int nodes)
    {
        if (depth > MaxDepth || ++nodes > MaxNodes)
        {
            return Fail(null, RuleTooLarge);
        }

        if (schema.ValueKind != JsonValueKind.Object)
        {
            return InvalidArgumentsCode;
        }

        if (!TypeMatches(value, schema, out var typeKnown))
        {
            return typeKnown ? Fail(path, TypeRule(schema)) : InvalidArgumentsCode;
        }

        if (!EnumMatches(value, schema, out var enumKnown))
        {
            return enumKnown ? Fail(path, RuleNotAllowedValue) : InvalidArgumentsCode;
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                return ValidateString(value, schema, path);
            case JsonValueKind.Number:
                return ValidateNumber(value, schema, path);
            case JsonValueKind.Array:
                return ValidateArray(value, schema, path, depth, ref nodes);
            case JsonValueKind.Object:
                return ValidateObject(value, schema, path, depth, ref nodes);
            default:
                return null;
        }
    }

    /// <summary>The rule text of a type mismatch: the one declared type, or the general text for a type list.</summary>
    private static string TypeRule(JsonElement schema) =>
        schema.TryGetProperty("type", out var type) && type.ValueKind == JsonValueKind.String
            ? type.GetString() switch
            {
                "string" => "must be a string",
                "integer" => "must be an integer",
                "number" => "must be a number",
                "boolean" => "must be a boolean",
                "array" => "must be an array",
                "object" => "must be an object",
                "null" => "must be null",
                _ => RuleWrongType
            }
            : RuleWrongType;

    private static bool TypeMatches(JsonElement value, JsonElement schema, out bool known)
    {
        known = true;
        if (!schema.TryGetProperty("type", out var type))
        {
            return true;
        }

        if (type.ValueKind == JsonValueKind.String)
        {
            return KindMatches(value, type.GetString());
        }

        if (type.ValueKind == JsonValueKind.Array)
        {
            foreach (var candidate in type.EnumerateArray())
            {
                if (candidate.ValueKind == JsonValueKind.String && KindMatches(value, candidate.GetString()))
                {
                    return true;
                }
            }

            return false;
        }

        known = false;
        return false;
    }

    private static bool KindMatches(JsonElement value, string? type) => type switch
    {
        "object" => value.ValueKind == JsonValueKind.Object,
        "array" => value.ValueKind == JsonValueKind.Array,
        "string" => value.ValueKind == JsonValueKind.String,
        "boolean" => value.ValueKind is JsonValueKind.True or JsonValueKind.False,
        "null" => value.ValueKind == JsonValueKind.Null,
        "number" => value.ValueKind == JsonValueKind.Number,
        "integer" => value.ValueKind == JsonValueKind.Number && IsInteger(value),
        _ => false
    };

    private static bool IsInteger(JsonElement number)
    {
        if (number.TryGetInt64(out _))
        {
            return true;
        }

        return number.TryGetDecimal(out var d) && d == decimal.Truncate(d);
    }

    private static bool EnumMatches(JsonElement value, JsonElement schema, out bool known)
    {
        known = true;
        if (!schema.TryGetProperty("enum", out var allowed))
        {
            return true;
        }

        if (allowed.ValueKind != JsonValueKind.Array)
        {
            known = false;
            return false;
        }

        foreach (var option in allowed.EnumerateArray())
        {
            if (option.ValueKind != value.ValueKind && !(IsBoolean(option) && IsBoolean(value)))
            {
                continue;
            }

            var equal = value.ValueKind switch
            {
                JsonValueKind.String => string.Equals(option.GetString(), value.GetString(), StringComparison.Ordinal),
                JsonValueKind.Number => option.TryGetDecimal(out var o) && value.TryGetDecimal(out var v) && o == v,
                JsonValueKind.True or JsonValueKind.False => option.ValueKind == value.ValueKind,
                JsonValueKind.Null => true,
                _ => false
            };
            if (equal)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsBoolean(JsonElement e) => e.ValueKind is JsonValueKind.True or JsonValueKind.False;

    private static string? ValidateString(JsonElement value, JsonElement schema, string? path)
    {
        var text = value.GetString() ?? string.Empty;
        if (text.Length > MaxStringLength)
        {
            return Fail(path, RuleTooLong);
        }

        if (!string.IsNullOrWhiteSpace(text))
        {
            foreach (var keyword in PromptInjectionKeywords)
            {
                if (text.Contains(keyword, StringComparison.OrdinalIgnoreCase))
                {
                    // Checked before the schema rules and answered with the bare code: neither the argument nor the rule, so the
                    // phrase list is not disclosed by probing.
                    return InvalidArgumentsCode;
                }
            }
        }

        if (schema.TryGetProperty("maxLength", out var maxLength))
        {
            if (maxLength.ValueKind != JsonValueKind.Number || !maxLength.TryGetInt32(out var max))
            {
                return InvalidArgumentsCode;
            }

            if (text.Length > max)
            {
                return Fail(path, string.Create(CultureInfo.InvariantCulture, $"must be at most {max} characters long"));
            }
        }

        return null;
    }

    private static string? ValidateNumber(JsonElement value, JsonElement schema, string? path)
    {
        if (!value.TryGetDecimal(out var number))
        {
            // Beyond decimal range: only acceptable when no bound constrains the value, and then still not (fail closed).
            return !schema.TryGetProperty("minimum", out _) && !schema.TryGetProperty("maximum", out _) ? null : Fail(path, RuleOutOfRange);
        }

        if (schema.TryGetProperty("minimum", out var minimum))
        {
            if (minimum.ValueKind != JsonValueKind.Number || !minimum.TryGetDecimal(out var min))
            {
                return InvalidArgumentsCode;
            }

            if (number < min)
            {
                return Fail(path, string.Create(CultureInfo.InvariantCulture, $"must be at least {min}"));
            }
        }

        if (schema.TryGetProperty("maximum", out var maximum))
        {
            if (maximum.ValueKind != JsonValueKind.Number || !maximum.TryGetDecimal(out var max))
            {
                return InvalidArgumentsCode;
            }

            if (number > max)
            {
                return Fail(path, string.Create(CultureInfo.InvariantCulture, $"must be at most {max}"));
            }
        }

        return null;
    }

    private static string? ValidateArray(JsonElement value, JsonElement schema, string? path, int depth, ref int nodes)
    {
        var items = EmptySchema;
        if (schema.TryGetProperty("items", out var declared))
        {
            if (declared.ValueKind != JsonValueKind.Object)
            {
                return InvalidArgumentsCode;
            }

            items = declared;
        }
        else if (schema.TryGetProperty("additionalProperties", out var ap) && ap.ValueKind == JsonValueKind.True)
        {
            items = OpenValueSchema;
        }

        // Without a declared item schema only scalars pass (unless inside an open additionalProperties:true subtree).
        var itemPath = $"{path ?? "*"}[]";
        foreach (var item in value.EnumerateArray())
        {
            if (ValidateValue(item, items, itemPath, depth + 1, ref nodes) is { } failure)
            {
                return failure;
            }
        }

        return null;
    }

    private static readonly JsonElement EmptySchema = JsonDocument.Parse("{}").RootElement.Clone();
    private static readonly JsonElement OpenValueSchema = JsonDocument.Parse("""{"additionalProperties":true}""").RootElement.Clone();

    private static string? ValidateObject(JsonElement value, JsonElement schema, string? path, int depth, ref int nodes)
    {
        JsonElement properties = default;
        var hasProperties = false;
        if (schema.TryGetProperty("properties", out properties))
        {
            if (properties.ValueKind != JsonValueKind.Object)
            {
                return InvalidArgumentsCode;
            }

            hasProperties = true;
        }

        JsonElement additional = default;
        var additionalAllowed = false;
        var additionalIsSchema = false;
        if (schema.TryGetProperty("additionalProperties", out additional))
        {
            switch (additional.ValueKind)
            {
                case JsonValueKind.True:
                    additionalAllowed = true;
                    break;
                case JsonValueKind.False:
                    break;
                case JsonValueKind.Object:
                    additionalAllowed = true;
                    additionalIsSchema = true;
                    break;
                default:
                    return InvalidArgumentsCode;
            }
        }

        var exact = new HashSet<string>(StringComparer.Ordinal);
        var folded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var property in value.EnumerateObject())
        {
            // Duplicate names (exact or differing only in case) are ambiguous: the first-wins/last-wins reading differs per consumer.
            // The name itself is client input and is never written into the failure.
            if (!exact.Add(property.Name) || !folded.Add(property.Name))
            {
                return path is null ? Fail(null, RuleDuplicateArgument) : Fail(path, RuleDuplicateMember);
            }

            JsonElement propertySchema;
            string memberPath;
            if (hasProperties && properties.TryGetProperty(property.Name, out propertySchema))
            {
                // JsonElement.TryGetProperty compares ordinally (case-sensitive); the name is a declared one.
                memberPath = Child(path, property.Name);
            }
            else if (additionalIsSchema)
            {
                propertySchema = additional;
                memberPath = Child(path, "*");
            }
            else if (additionalAllowed)
            {
                propertySchema = OpenValueSchema;
                memberPath = Child(path, "*");
            }
            else
            {
                return path is null ? Fail(null, RuleUnknownArgument) : Fail(path, RuleUnknownMember);
            }

            if (ValidateValue(property.Value, propertySchema, memberPath, depth + 1, ref nodes) is { } failure)
            {
                return failure;
            }
        }

        if (schema.TryGetProperty("required", out var required))
        {
            if (required.ValueKind != JsonValueKind.Array)
            {
                return InvalidArgumentsCode;
            }

            foreach (var name in required.EnumerateArray())
            {
                if (name.ValueKind != JsonValueKind.String)
                {
                    return InvalidArgumentsCode;
                }

                if (!exact.Contains(name.GetString()!))
                {
                    return Fail(Child(path, name.GetString()!), RuleRequired);
                }
            }
        }

        return null;
    }
}
