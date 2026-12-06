using System.Text.Json;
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
    public static JsonConverter CreateEnumConverter() =>
        new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseUpper, allowIntegerValues: false);

    public static JsonSerializerOptions Apply(JsonSerializerOptions options)
    {
        System.ArgumentNullException.ThrowIfNull(options);
        options.Converters.Add(CreateEnumConverter());
        return options;
    }

    public static IServiceCollection AddGatewayHttpJson(this IServiceCollection services)
    {
        System.ArgumentNullException.ThrowIfNull(services);
        return services.ConfigureHttpJsonOptions(o => Apply(o.SerializerOptions));
    }
}
