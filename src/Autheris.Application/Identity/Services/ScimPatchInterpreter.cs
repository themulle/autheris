namespace Autheris.Application.Identity.Services;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Identity.Validators;
using Autheris.Domain.Identity;

/// <summary>Mutable result of the PATCH operations of one user request.</summary>
internal sealed class ScimUserPatchState(ScimUser existing)
{
    /// <summary>Names (never values) of valid attributes that are not stored and were skipped.</summary>
    public List<string> IgnoredAttributes { get; } = [];

    public bool Active { get; set; } = existing.Active;
    public string UserName { get; set; } = existing.UserName;
    public string? ExternalId { get; set; } = existing.ExternalId;
    public string? DisplayName { get; set; } = existing.DisplayName;
    public string? Email { get; set; } = existing.Email;
    public string? ObjectSid { get; set; } = existing.ObjectSid;
    public string? ImmutableId { get; set; } = existing.OnPremisesImmutableId;
    public string? Upn { get; set; } = existing.UserPrincipalName;
    public string? EntraObjectId { get; set; } = existing.EntraObjectId;
}

/// <summary>Mutable result of the PATCH operations of one group request; members are tracked as target sets.</summary>
internal sealed class ScimGroupPatchState(ScimGroup existing, IEnumerable<string> users, IEnumerable<string> children)
{
    public HashSet<string> Users { get; } = new(users, StringComparer.Ordinal);
    public HashSet<string> Children { get; } = new(children, StringComparer.Ordinal);
    public string DisplayName { get; set; } = existing.DisplayName;
    public string? ExternalId { get; set; } = existing.ExternalId;
    public string? ObjectSid { get; set; } = existing.ObjectSid;
    public bool MetadataChanged { get; set; }

    /// <summary>Names (never values) of valid attributes that are not stored and were skipped.</summary>
    public List<string> IgnoredAttributes { get; } = [];
}

/// <summary>
/// Applies RFC 7644 PATCH operations to a user or group. Every operation is either applied or answered with a
/// <see cref="ScimPatchException"/>; nothing is ignored silently. Identity providers send these shapes: path with value
/// (Entra ID: <c>Replace</c> of <c>active</c> as the string <c>"False"</c>, <c>Add</c>/<c>Remove</c> of <c>members</c>), a path-less
/// object value (Okta: <c>{"active":false}</c>), and filter paths such as <c>members[value eq "id"]</c>.
/// </summary>
internal static class ScimPatchInterpreter
{
    private const string CoreUserPrefix = "urn:ietf:params:scim:schemas:core:2.0:user:";
    private const string CoreGroupPrefix = "urn:ietf:params:scim:schemas:core:2.0:group:";
    private const string UserExtensionPrefix = "urn:ietf:params:scim:schemas:extension:autheris:2.0:user:";
    private const string GroupExtensionPrefix = "urn:ietf:params:scim:schemas:extension:autheris:2.0:group:";
    private static readonly string[] ReadOnlyAttributes = ["id", "schemas", "meta"];

    // RFC 7643 core User attributes (and the enterprise extension) that Autheris does not store: they are skipped, not refused,
    // so a request that also deactivates the user is still applied.
    private static readonly HashSet<string> UnstoredUserAttributes = new(StringComparer.Ordinal)
    {
        "name", "nickname", "profileurl", "title", "usertype", "preferredlanguage", "locale", "timezone", "password",
        "phonenumbers", "addresses", "ims", "photos", "entitlements", "roles", "x509certificates"
    };

    private static readonly string[] ReadOnlyUserAttributes = ["id", "meta", "groups"];

    private enum Kind { Add, Replace, Remove }

    public static void ApplyUser(ScimPatchOperation op, ScimUserPatchState state)
    {
        var kind = ParseKind(op.Op);
        ValidatePathSyntax(op.Path);
        var path = NormalizeUserPath(op.Path);
        if (path.Length > 0 && TryIgnoreUser(state, path))
        {
            return;
        }

        if (path.Length == 0)
        {
            if (kind == Kind.Remove)
            {
                throw new ScimPatchException(ScimPatchErrorTypes.NoTarget, "PATCH remove requires a path.");
            }

            if (op.Value is not JsonElement { ValueKind: JsonValueKind.Object } obj)
            {
                throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "PATCH without a path requires an object value.");
            }

            foreach (var property in obj.EnumerateObject())
            {
                var name = NormalizeUserPath(property.Name);
                if (name.Length == 0)
                {
                    throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "PATCH attribute is not supported.");
                }

                if (IsReadOnly(name) || ReadOnlyUserAttributes.Contains(name, StringComparer.Ordinal))
                {
                    continue;
                }

                if (TryIgnoreUser(state, name, explicitPath: false))
                {
                    continue;
                }

                if (property.Value.ValueKind == JsonValueKind.Object
                    && string.Equals(property.Name, ScimSchemaUris.AutherisUserExtension, StringComparison.OrdinalIgnoreCase))
                {
                    foreach (var inner in property.Value.EnumerateObject())
                    {
                        SetUser(state, NormalizeUserPath(UserExtensionPrefix + inner.Name), inner.Value);
                    }

                    continue;
                }

                SetUser(state, name, property.Value);
            }

            return;
        }

        if (kind == Kind.Remove)
        {
            RemoveUser(state, path);
            return;
        }

        SetUser(state, path, op.Value ?? throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "PATCH requires a value."));
    }

    public static void ApplyGroup(ScimPatchOperation op, ScimGroupPatchState state)
    {
        var kind = ParseKind(op.Op);
        ValidatePathSyntax(op.Path);
        var path = NormalizeGroupPath(op.Path);
        if (path.StartsWith("urn:", StringComparison.Ordinal))
        {
            state.IgnoredAttributes.Add("extension");
            return;
        }

        if (path is "id" or "meta")
        {
            throw new ScimPatchException(ScimPatchErrorTypes.Mutability, "The attribute is read-only.");
        }

        if (path.Length == 0)
        {
            if (kind == Kind.Remove)
            {
                throw new ScimPatchException(ScimPatchErrorTypes.NoTarget, "PATCH remove requires a path.");
            }

            if (op.Value is not JsonElement { ValueKind: JsonValueKind.Object } obj)
            {
                throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "PATCH without a path requires an object value.");
            }

            foreach (var property in obj.EnumerateObject())
            {
                if (string.Equals(property.Name, ScimSchemaUris.AutherisGroupExtension, StringComparison.OrdinalIgnoreCase)
                    && property.Value.ValueKind == JsonValueKind.Object)
                {
                    foreach (var inner in property.Value.EnumerateObject())
                    {
                        SetGroup(state, kind, NormalizeGroupPath(GroupExtensionPrefix + inner.Name), inner.Value);
                    }

                    continue;
                }

                var name = NormalizeGroupPath(property.Name);
                if (name.Length == 0)
                {
                    throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "PATCH attribute is not supported.");
                }

                if (IsReadOnly(name))
                {
                    continue;
                }

                if (name.StartsWith("urn:", StringComparison.Ordinal))
                {
                    state.IgnoredAttributes.Add("extension");
                    continue;
                }

                SetGroup(state, kind, name, property.Value);
            }

            return;
        }

        if (path.StartsWith("members[", StringComparison.Ordinal))
        {
            if (kind != Kind.Remove)
            {
                throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "A member filter is only supported by remove.");
            }

            var target = ParseMemberFilter(op.Path!);
            state.Users.Remove(target);
            state.Children.Remove(target);
            return;
        }

        if (kind == Kind.Remove)
        {
            RemoveGroup(state, path, op.Value);
            return;
        }

        SetGroup(state, kind, path, op.Value ?? throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "PATCH requires a value."));
    }

    // ---- users ----

    private static string BaseAttribute(string path)
    {
        if (path.StartsWith("urn:", StringComparison.Ordinal))
        {
            return path;
        }

        var end = path.IndexOfAny(['[', '.']);
        return end < 0 ? path : path[..end];
    }

    /// <summary>
    /// True when the path addresses a valid attribute that is not stored (core, enterprise or an unknown extension) and was
    /// skipped; throws <c>mutability</c> for a read-only attribute addressed by an explicit path.
    /// </summary>
    private static bool TryIgnoreUser(ScimUserPatchState state, string path, bool explicitPath = true)
    {
        var attribute = BaseAttribute(path);
        if (ReadOnlyUserAttributes.Contains(attribute, StringComparer.Ordinal) && explicitPath)
        {
            throw new ScimPatchException(ScimPatchErrorTypes.Mutability, "The attribute is read-only.");
        }

        if (UnstoredUserAttributes.Contains(attribute) || attribute.StartsWith("urn:", StringComparison.Ordinal))
        {
            state.IgnoredAttributes.Add(attribute.StartsWith("urn:", StringComparison.Ordinal) ? "extension" : attribute);
            return true;
        }

        return false;
    }

    private static void ValidatePathSyntax(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        var depth = 0;
        foreach (var c in path)
        {
            if (c == '[')
            {
                depth++;
            }
            else if (c == ']' && --depth < 0)
            {
                break;
            }
        }

        if (depth != 0)
        {
            throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "The PATCH path is not valid.");
        }
    }

    private static void SetUser(ScimUserPatchState state, string attribute, object? value)
    {
        switch (attribute)
        {
            case "active":
                state.Active = ParseBool(value);
                break;
            case "username":
                state.UserName = ParseString(value) is { Length: > 0 } name
                    ? name
                    : throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "userName requires a non-empty value.");
                break;
            case "externalid":
                state.ExternalId = ParseString(value);
                break;
            case "displayname":
                state.DisplayName = ParseString(value);
                break;
            case "email":
            case "emails":
                state.Email = ParseEmail(value);
                break;
            case "objectsid":
                state.ObjectSid = ParseString(value);
                break;
            case "onpremisesimmutableid":
                state.ImmutableId = ParseString(value);
                break;
            case "userprincipalname":
                state.Upn = ParseString(value);
                break;
            case "entraobjectid":
                state.EntraObjectId = ParseString(value);
                break;
            default:
                throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "PATCH attribute is not supported.");
        }
    }

    private static void RemoveUser(ScimUserPatchState state, string attribute)
    {
        switch (attribute)
        {
            case "active":
            case "username":
                throw new ScimPatchException(ScimPatchErrorTypes.Mutability, "The attribute is required and cannot be removed.");
            case "externalid": state.ExternalId = null; break;
            case "displayname": state.DisplayName = null; break;
            case "email":
            case "emails": state.Email = null; break;
            case "objectsid": state.ObjectSid = null; break;
            case "onpremisesimmutableid": state.ImmutableId = null; break;
            case "userprincipalname": state.Upn = null; break;
            case "entraobjectid": state.EntraObjectId = null; break;
            default:
                throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "PATCH attribute is not supported.");
        }
    }

    // ---- groups ----

    private static void SetGroup(ScimGroupPatchState state, Kind kind, string attribute, object? value)
    {
        switch (attribute)
        {
            case "members":
                var members = ParseMembers(value, requireType: false);
                if (kind == Kind.Replace)
                {
                    state.Users.Clear();
                    state.Children.Clear();
                }

                foreach (var (memberValue, type) in members)
                {
                    (type == ScimMemberTypes.Group ? state.Children : state.Users).Add(memberValue);
                }

                break;
            case "displayname":
                var display = ParseString(value);
                if (string.IsNullOrWhiteSpace(display))
                {
                    throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "displayName requires a non-empty value.");
                }

                state.MetadataChanged |= !string.Equals(state.DisplayName, display, StringComparison.Ordinal);
                state.DisplayName = display;
                break;
            case "externalid":
                var external = ParseString(value);
                state.MetadataChanged |= !string.Equals(state.ExternalId, external, StringComparison.Ordinal);
                state.ExternalId = external;
                break;
            case "objectsid":
                var sid = ParseString(value);
                state.MetadataChanged |= !string.Equals(state.ObjectSid, sid, StringComparison.OrdinalIgnoreCase);
                state.ObjectSid = sid;
                break;
            default:
                throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "PATCH attribute is not supported.");
        }
    }

    private static void RemoveGroup(ScimGroupPatchState state, string attribute, object? value)
    {
        switch (attribute)
        {
            case "members":
                if (value is null or JsonElement { ValueKind: JsonValueKind.Null })
                {
                    state.Users.Clear();
                    state.Children.Clear();
                    return;
                }

                foreach (var (memberValue, type) in ParseMembers(value, requireType: true))
                {
                    if (type != ScimMemberTypes.Group)
                    {
                        state.Users.Remove(memberValue);
                    }

                    if (type != ScimMemberTypes.User)
                    {
                        state.Children.Remove(memberValue);
                    }
                }

                break;
            case "externalid":
                state.MetadataChanged |= state.ExternalId is not null;
                state.ExternalId = null;
                break;
            case "displayname":
            case "objectsid":
                throw new ScimPatchException(ScimPatchErrorTypes.Mutability, "The attribute is required and cannot be removed.");
            default:
                throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "PATCH attribute is not supported.");
        }
    }

    // ---- parsing helpers ----

    private static Kind ParseKind(string? op) => op?.Trim().ToLowerInvariant() switch
    {
        "add" => Kind.Add,
        "replace" => Kind.Replace,
        "remove" => Kind.Remove,
        _ => throw new ScimPatchException(ScimPatchErrorTypes.InvalidSyntax, "PATCH op must be add, remove or replace.")
    };

    private static bool IsReadOnly(string name) => ReadOnlyAttributes.Contains(name, StringComparer.Ordinal);

    private static string NormalizeUserPath(string? path)
    {
        var value = path?.Trim().ToLowerInvariant() ?? string.Empty;
        if (value.StartsWith(CoreUserPrefix, StringComparison.Ordinal))
        {
            value = value[CoreUserPrefix.Length..];
        }
        else if (value.StartsWith(UserExtensionPrefix, StringComparison.Ordinal))
        {
            value = value[UserExtensionPrefix.Length..];
        }

        // emails, emails.value and emails[type eq "work"].value all address the single stored address.
        return value.StartsWith("emails", StringComparison.Ordinal) && (value.Length == 6 || value[6] is '[' or '.') ? "emails" : value;
    }

    private static string NormalizeGroupPath(string? path)
    {
        var value = path?.Trim().ToLowerInvariant() ?? string.Empty;
        if (value.StartsWith(CoreGroupPrefix, StringComparison.Ordinal))
        {
            value = value[CoreGroupPrefix.Length..];
        }
        else if (value.StartsWith(GroupExtensionPrefix, StringComparison.Ordinal))
        {
            value = value[GroupExtensionPrefix.Length..];
        }

        return value;
    }

    private static string ParseMemberFilter(string path)
    {
        var trimmed = path.Trim();
        var open = trimmed.IndexOf('[', StringComparison.Ordinal);
        if (open < 0 || !trimmed.EndsWith(']', StringComparison.Ordinal))
        {
            throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "The member filter is not supported.");
        }

        var inner = trimmed[(open + 1)..^1].Trim();
        const string prefix = "value eq ";
        if (!inner.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "Only the filter 'value eq \"id\"' is supported for members.");
        }

        var literal = inner[prefix.Length..].Trim();
        if (literal.Length < 3 || literal[0] != '"' || literal[^1] != '"' || literal.IndexOf('"', 1, StringComparison.Ordinal) != literal.Length - 1)
        {
            throw new ScimPatchException(ScimPatchErrorTypes.InvalidPath, "The member filter value must be a quoted string.");
        }

        return literal[1..^1];
    }

    private static bool ParseBool(object? value) => value switch
    {
        bool b => b,
        JsonElement { ValueKind: JsonValueKind.True } => true,
        JsonElement { ValueKind: JsonValueKind.False } => false,
        JsonElement { ValueKind: JsonValueKind.String } je when bool.TryParse(je.GetString(), out var parsed) => parsed,
        string s when bool.TryParse(s, out var parsed) => parsed,
        _ => throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "active requires a boolean value.")
    };

    private static string? ParseString(object? value) => value switch
    {
        null => null,
        string s => s,
        JsonElement { ValueKind: JsonValueKind.String } je => je.GetString(),
        JsonElement { ValueKind: JsonValueKind.Null } => null,
        JsonElement je when je.ValueKind is JsonValueKind.Number => je.GetRawText(),
        _ => throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "The attribute requires a string value.")
    };

    private static string? ParseEmail(object? value)
    {
        if (value is JsonElement { ValueKind: JsonValueKind.Array } array)
        {
            JsonElement? chosen = null;
            foreach (var item in array.EnumerateArray())
            {
                chosen ??= item;
                if (item.ValueKind == JsonValueKind.Object
                    && item.TryGetProperty("primary", out var primary) && primary.ValueKind == JsonValueKind.True)
                {
                    chosen = item;
                    break;
                }
            }

            return chosen is null ? null : ParseEmail(chosen.Value);
        }

        if (value is JsonElement { ValueKind: JsonValueKind.Object } obj)
        {
            return obj.TryGetProperty("value", out var inner)
                ? ParseString(inner)
                : throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "An email requires a value.");
        }

        return ParseString(value);
    }

    private static List<(string Value, string? Type)> ParseMembers(object? value, bool requireType)
    {
        var result = new List<(string Value, string? Type)>();
        switch (value)
        {
            case JsonElement { ValueKind: JsonValueKind.Array } array:
                foreach (var item in array.EnumerateArray())
                {
                    result.Add(ParseMember(item, requireType));
                }

                break;
            case JsonElement { ValueKind: JsonValueKind.Object } single:
                result.Add(ParseMember(single, requireType));
                break;
            case ScimGroupMember member:
                result.Add(ParseMember(member, requireType));
                break;
            case IEnumerable<ScimGroupMember> members:
                result.AddRange(members.Select(m => ParseMember(m, requireType)));
                break;
            default:
                throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "members requires a member object or a list of member objects.");
        }

        return result;
    }

    private static (string Value, string? Type) ParseMember(JsonElement item, bool keepUntyped)
    {
        if (item.ValueKind != JsonValueKind.Object
            || !item.TryGetProperty("value", out var valueProperty)
            || valueProperty.ValueKind != JsonValueKind.String)
        {
            throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "A member requires a string 'value'.");
        }

        string? type = null;
        if (item.TryGetProperty("type", out var typeProperty) && typeProperty.ValueKind == JsonValueKind.String)
        {
            type = typeProperty.GetString();
        }

        return Finish(valueProperty.GetString(), type, keepUntyped);
    }

    private static (string Value, string? Type) ParseMember(ScimGroupMember member, bool keepUntyped) =>
        Finish(member.Value, member.Type, keepUntyped);

    // Additions are Users unless typed; a removal without a type addresses both a user and a nested group of that id.
    private static (string Value, string? Type) Finish(string? value, string? type, bool keepUntyped)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128 || value.Any(char.IsControl))
        {
            throw new ScimPatchException(ScimPatchErrorTypes.InvalidValue, "A member value must be a non-empty string up to 128 characters.");
        }

        if (string.IsNullOrWhiteSpace(type))
        {
            return (value, keepUntyped ? null : ScimMemberTypes.User);
        }

        return (value, ScimRequestValidator.NormalizeMemberType(type));
    }
}
