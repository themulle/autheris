namespace Autheris.Tests.Common.Fakes;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;

/// <summary>
/// A test double that does nothing: void and <see cref="Task"/> methods complete, value-returning methods return an empty collection,
/// <see langword="false"/>, zero or <see langword="null"/>. It stands in for a dependency that production constructors now require
/// (#1858) where a test used to pass <see langword="null"/> and did not exercise it.
/// </summary>
public static class InertDependency
{
    public static T Of<T>()
        where T : class
    {
        if (!typeof(T).IsInterface)
        {
            throw new ArgumentException($"{typeof(T)} is not an interface.");
        }

        return DispatchProxy.Create<T, InertProxy>();
    }

    internal static object? DefaultFor(Type type)
    {
        if (type == typeof(void))
        {
            return null;
        }

        if (type == typeof(Task))
        {
            return Task.CompletedTask;
        }

        if (type == typeof(ValueTask))
        {
            return default(ValueTask);
        }

        if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Task<>))
        {
            var inner = type.GetGenericArguments()[0];
            return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(inner).Invoke(null, [DefaultFor(inner)]);
        }

        if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(ValueTask<>))
        {
            var inner = type.GetGenericArguments()[0];
            return Activator.CreateInstance(type, DefaultFor(inner));
        }

        if (type == typeof(string))
        {
            return null;
        }

        if (type.IsArray)
        {
            return Array.CreateInstance(type.GetElementType()!, 0);
        }

        if (type.IsGenericType && type.IsInterface)
        {
            var definition = type.GetGenericTypeDefinition();
            var arguments = type.GetGenericArguments();
            if (definition == typeof(IEnumerable<>) || definition == typeof(IReadOnlyList<>) || definition == typeof(IReadOnlyCollection<>)
                || definition == typeof(IList<>) || definition == typeof(ICollection<>))
            {
                return Activator.CreateInstance(typeof(List<>).MakeGenericType(arguments));
            }

            if (definition == typeof(IReadOnlySet<>) || definition == typeof(ISet<>))
            {
                return Activator.CreateInstance(typeof(HashSet<>).MakeGenericType(arguments));
            }

            if (definition == typeof(IReadOnlyDictionary<,>) || definition == typeof(IDictionary<,>))
            {
                return Activator.CreateInstance(typeof(Dictionary<,>).MakeGenericType(arguments));
            }
        }

        if (type.IsGenericType && !type.IsAbstract && !type.IsInterface
            && (type.GetGenericTypeDefinition() == typeof(List<>) || type.GetGenericTypeDefinition() == typeof(HashSet<>)
                || type.GetGenericTypeDefinition() == typeof(Dictionary<,>)))
        {
            return Activator.CreateInstance(type);
        }

        return type.IsValueType ? Activator.CreateInstance(type) : null;
    }

#pragma warning disable CA1852 // DispatchProxy needs a non-sealed proxy type
    public class InertProxy : DispatchProxy
#pragma warning restore CA1852
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            targetMethod is null ? null : DefaultFor(targetMethod.ReturnType);
    }
}
