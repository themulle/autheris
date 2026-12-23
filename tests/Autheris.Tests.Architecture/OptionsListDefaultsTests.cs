using System.Collections;
using System.Reflection;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The configuration binder appends configured items to a list that is already filled, so a configured list could never replace
/// a non-empty default. A list option therefore starts empty (or null with an effective-value accessor); the default lives in code.
/// </summary>
public sealed class OptionsListDefaultsTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void OptionsTypes_DoNotInitializeListPropertiesWithItems()
    {
        var offenders = new List<string>();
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
                    offenders.Add($"{type.FullName}.{property.Name}");
                }
            }
        }

        offenders.ShouldBeEmpty("Make the property nullable and expose a GetEffective accessor with the default, so a configured list replaces it: " + string.Join(", ", offenders));
    }
}
