using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Linq;
using Autheris.Domain.Options;
using Microsoft.Extensions.Configuration;

namespace Autheris.Api.Configuration;

/// <summary>
/// The configuration binder silently drops a dictionary or list element whose value does not convert to the declared type, and the whole
/// entry (a profile, a quota, a scope tier, a realm restriction) then simply does not exist. This guard checks every value that sits
/// inside a collection against the typed schema and fails startup, in every environment, naming the key (never the value).
/// </summary>
public static class UnbindableValueGuard
{
    public static void ThrowIfUnbindable(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var bad = FindUnbindableKeys(configuration);
        if (bad.Count > 0)
        {
            throw new InvalidOperationException(BuildMessage(bad));
        }
    }

    /// <summary>Sorted, distinct full paths of collection keys and values that cannot be converted to their declared type.</summary>
    public static IReadOnlyList<string> FindUnbindableKeys(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var bad = new SortedSet<string>(StringComparer.Ordinal);
        Visit(configuration.GetSection(GatewayConfigurationSchema.Root), GatewayConfigurationSchema.Root,
            [(typeof(GatewayOptions), false), .. GatewayConfigurationSchema.TypesAt(GatewayConfigurationSchema.Root).Select(t => (t, false))], bad);
        foreach (var (path, type) in GatewayConfigurationSchema.RootBound)
        {
            Visit(configuration.GetSection(path), path, [(type, false)], bad);
        }

        return bad.ToList();
    }

    private static void Visit(IConfigurationSection section, string path, IReadOnlyList<(Type Type, bool InCollection)> types, SortedSet<string> bad)
    {
        foreach (var child in section.GetChildren())
        {
            var childPath = path + ":" + child.Key;
            if (GatewayConfigurationSchema.IsOwnedByOtherGuard(childPath))
            {
                continue;
            }

            var next = new List<(Type Type, bool InCollection)>();
            foreach (var (type, inCollection) in types)
            {
                switch (GatewayConfigurationSchema.Classify(type, out var element))
                {
                    case GatewayConfigurationSchema.Shape.Dictionary when element is not null:
                        if (!KeyConverts(type, child.Key))
                        {
                            bad.Add(childPath);
                        }

                        next.Add((element, true));
                        break;
                    case GatewayConfigurationSchema.Shape.List when element is not null
                        && int.TryParse(child.Key, NumberStyles.None, CultureInfo.InvariantCulture, out _):
                        next.Add((element, true));
                        break;
                    case GatewayConfigurationSchema.Shape.Complex:
                        var property = GatewayConfigurationSchema.FindProperty(type, child.Key);
                        if (property is not null)
                        {
                            next.Add((property.PropertyType, inCollection));
                        }

                        break;
                }
            }

            next.AddRange(GatewayConfigurationSchema.TypesAt(childPath).Select(t => (t, false)));
            if (!string.IsNullOrEmpty(child.Value) &&
                next.Any(n => n.InCollection && GatewayConfigurationSchema.Classify(n.Type, out _) == GatewayConfigurationSchema.Shape.Scalar && !Converts(n.Type, child.Value)))
            {
                bad.Add(childPath);
            }

            if (next.Count > 0)
            {
                Visit(child, childPath, next.Distinct().ToList(), bad);
            }
        }
    }

    private static bool KeyConverts(Type dictionaryType, string key)
    {
        var contract = (dictionaryType.IsInterface ? dictionaryType.GetInterfaces().Append(dictionaryType) : dictionaryType.GetInterfaces())
            .FirstOrDefault(i => i.IsGenericType &&
                (i.GetGenericTypeDefinition() == typeof(IDictionary<,>) || i.GetGenericTypeDefinition() == typeof(IReadOnlyDictionary<,>)));
        var keyType = contract?.GetGenericArguments()[0];
        return keyType is null || GatewayConfigurationSchema.Classify(keyType, out _) != GatewayConfigurationSchema.Shape.Scalar || Converts(keyType, key);
    }

    // Same conversion the configuration binder applies to a scalar: the invariant-culture type converter of the declared type.
    private static bool Converts(Type type, string value)
    {
        type = Nullable.GetUnderlyingType(type) ?? type;
        if (type == typeof(string) || value.Length == 0)
        {
            return true;
        }

        var converter = TypeDescriptor.GetConverter(type);
        if (!converter.CanConvertFrom(typeof(string)))
        {
            return true;
        }

        try
        {
            converter.ConvertFromInvariantString(value);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    internal static string BuildMessage(IReadOnlyList<string> keys)
    {
        var listed = keys.Take(UnknownGatewayKeyGuard.MaxListedKeys).Select(UnknownGatewayKeyGuard.Sanitize)
            .Select(k => $"{k} ({k.Replace(":", "__", StringComparison.Ordinal)})");
        var more = keys.Count > UnknownGatewayKeyGuard.MaxListedKeys ? $" and {keys.Count - UnknownGatewayKeyGuard.MaxListedKeys} more" : string.Empty;
        return $"Configuration values that cannot be converted to the declared type ({keys.Count}): {string.Join(", ", listed)}{more}. "
            + "Correct them. The Gateway never starts with such a value, because the configuration binder would drop the whole entry (and any restriction it carries). Only key names are listed, never values.";
    }
}
