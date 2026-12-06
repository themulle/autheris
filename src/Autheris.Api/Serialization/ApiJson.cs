using System.Text.Json;
using Autheris.Domain.Common;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;

namespace Autheris.Api.Serialization;

/// <summary>
/// The one HTTP enum wire format: UPPER_SNAKE strings, case-insensitive input, no integers. Applies to HTTP request and
/// response options only; persisted, audit, signed and hashed payloads keep their own options.
/// </summary>
public static class ApiJson
{
    private sealed class WireEnumConverter() : JsonStringEnumConverter(EnumWireNamingPolicy.Instance, allowIntegerValues: false);

    public static JsonConverter CreateEnumConverter() =>
        new WireEnumConverter();

    public static JsonSerializerOptions Apply(JsonSerializerOptions options)
    {
        System.ArgumentNullException.ThrowIfNull(options);
        // Idempotent: a second call (for example a shared options object) must not stack a second converter.
        foreach (var existing in options.Converters)
        {
            if (existing is WireEnumConverter)
            {
                return options;
            }
        }

        options.Converters.Add(CreateEnumConverter());
        return options;
    }

    public static IServiceCollection AddGatewayHttpJson(this IServiceCollection services)
    {
        System.ArgumentNullException.ThrowIfNull(services);
        return services.ConfigureHttpJsonOptions(o => Apply(o.SerializerOptions));
    }
}
