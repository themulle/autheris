namespace Autheris.Tests.Unit.TestDoubles;

using System.Runtime.CompilerServices;
using Autheris.Application.Policy.Pdp;

/// <summary>
/// Enables inline <see cref="AccessDecisionPoint"/> construction for legacy hand-built unit-test services
/// without relaxing DI composition or non-unit environments.
/// </summary>
internal static class AccessDecisionPointFallbackSeam
{
    [ModuleInitializer]
    internal static void Install()
    {
        if (typeof(AccessDecisionPointFallbackSeam).Assembly.GetName().Name == "Autheris.Tests.Unit")
        {
            InstallCore();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void InstallCore() => AccessDecisionPointFallback.AllowInlineCreation = true;
}
