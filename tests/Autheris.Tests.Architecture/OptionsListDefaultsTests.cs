using System.Collections;
using System.Reflection;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The configuration binder appends configured items to a list that is already filled, so a configured list could never replace
/// a non-empty default. A selection list (what is allowed, preferred or offered) therefore starts null with an effective-value accessor, so a
/// configured list replaces the default. A protection list (what is denied, excluded or classified) keeps its built-in entries and a configured
/// list only adds to them, so one configured entry never removes the built-in protection; those lists are named here with the reason.
/// </summary>
public sealed class OptionsListDefaultsTests
{
    private static readonly Dictionary<string, string> ProtectionLists = new(StringComparer.Ordinal)
    {
        ["Autheris.Domain.Options.Plugins.AuthPluginOptions.ProhibitedRoles"] = "roles a plugin may never grant; configured roles add to the built-in ones",
        ["Autheris.Domain.Options.ClassificationOptions.PiiCategories"] = "categories treated as personal data; configured categories add to the built-in ones",
        ["Autheris.Domain.Options.ClassificationOptions.SensitivityLevels"] = "sensitivity levels the classification knows; configured levels add to the built-in ones",
        ["Autheris.Domain.Options.UsageAccountingOptions.ExcludedGroupSidPrefixes"] = "built-in group prefixes excluded from usage attribution; configured prefixes add to them",
    };

    [Fact]
    [Trait("Category", "Security")]
    public void OptionsTypes_DoNotInitializeListPropertiesWithItems()
    {
        var offenders = new List<string>();
        var found = new List<string>();
        foreach (var type in typeof(GatewayOptions).Assembly.GetTypes()
                     .Where(t => t.IsClass && !t.IsAbstract && t.Namespace?.StartsWith("Autheris.Domain.Options", StringComparison.Ordinal) == true
                                 && t.GetConstructor(Type.EmptyTypes) is not null))
        {
            object instance;
            try
            {
                instance = Activator.CreateInstance(type)!;
            }
            catch (Exception)
            {
                continue;
            }

            foreach (var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
            {
                if (property.GetIndexParameters().Length > 0 || !property.CanRead || property.SetMethod is null
                    || property.PropertyType == typeof(string) || typeof(IDictionary).IsAssignableFrom(property.PropertyType)
                    || !typeof(IEnumerable).IsAssignableFrom(property.PropertyType))
                {
                    continue;
                }

                if (property.GetValue(instance) is ICollection { Count: > 0 })
                {
                    var name = $"{type.FullName}.{property.Name}";
                    if (ProtectionLists.ContainsKey(name))
                    {
                        found.Add(name);
                    }
                    else
                    {
                        offenders.Add(name);
                    }
                }
            }
        }

        found.OrderBy(n => n, StringComparer.Ordinal).ShouldBe(ProtectionLists.Keys.OrderBy(n => n, StringComparer.Ordinal), "a protection list that no longer has built-in entries must leave the allow-list");

        offenders.ShouldBeEmpty("Make the property nullable and expose a GetEffective accessor with the default, so a configured list replaces it: " + string.Join(", ", offenders));
    }
}
