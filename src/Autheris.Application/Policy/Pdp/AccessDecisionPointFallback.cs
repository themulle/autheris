namespace Autheris.Application.Policy.Pdp;

using System;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Controls the inline fallback used when a data-path service is constructed without an explicit
/// <see cref="IAccessDecisionPoint"/>. Always disabled in production and integration hosts, and
/// never permitted when constructed through dependency injection (<see cref="IServiceProviderIsService"/> present).
/// Only <c>Autheris.Tests.Unit</c> enables the inline fallback for hand-built unit tests.
/// </summary>
public static class AccessDecisionPointFallback
{
    public static bool AllowInlineCreation { get; internal set; }

    internal static IAccessDecisionPoint CreateOrThrow(
        IServiceProviderIsService? servicePresence,
        string consumerName,
        Func<AccessDecisionPoint> fallbackFactory)
    {
        if (servicePresence is not null)
        {
            throw new InvalidOperationException(
                $"{nameof(IAccessDecisionPoint)} must be registered in the DI container when constructing {consumerName}.");
        }

        if (!AllowInlineCreation)
        {
            throw new InvalidOperationException(
                $"{nameof(IAccessDecisionPoint)} must be supplied when constructing {consumerName}; inline fallback is only permitted in unit tests.");
        }

        return fallbackFactory();
    }
}
