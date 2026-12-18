namespace Autheris.Samples.WeatherPlugin;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Plugins;
using Microsoft.Extensions.Configuration;

/// <summary>
/// Sample HTTP data source plugin: serves the plugin tables <c>forecast</c> of two sources (see <c>weather.api.yaml</c> and
/// <c>meteo.api.yaml</c>) from weather APIs that answer <c>GET {baseUrl}/forecast?city=&lt;city&gt;&amp;days=&lt;days&gt;</c> with
/// <c>[{ "hour": 0, "temperature": 3.5, "reporter": "..." }]</c>. One plugin serves both sources: each declaration carries its own
/// <c>baseUrl</c> setting and its own <c>apiKey</c> secret.
/// </summary>
/// <remarks>
/// The gateway hands a declared plugin table only its declared, validated arguments (<c>city</c> as string, <c>days</c> as long,
/// <c>cities</c> as an object array of strings), the declared settings (<see cref="PluginExecutionContext.Settings"/>) and only the declared
/// secrets (<see cref="PluginExecutionContext.Secrets"/>), and applies row policies, masks, limits and audit to the returned rows itself.
/// Outbound requests must use <see cref="PluginExecutionContext.HttpClientFactory"/>, which is the gateway's SSRF-protected client.
/// </remarks>
public sealed class SampleWeatherPlugin : IHttpDataSourcePlugin
{
    public const string PluginName = "SampleWeatherPlugin";

    /// <summary>
    /// Key of the default base URL in the plugin's own configuration section <c>Gateway:Plugins:Settings:SampleWeatherPlugin</c>; a table's
    /// <c>baseUrl</c> setting overrides it.
    /// </summary>
    public const string BaseUrlKey = "BaseUrl";

    /// <summary>Declared setting with the base URL of the source's weather API.</summary>
    public const string BaseUrlSetting = "baseUrl";

    /// <summary>Declared secret with the source's API key, sent as <c>X-Api-Key</c>; optional.</summary>
    public const string ApiKeySecret = "apiKey";

    private const int MaxRowsPerCity = 1000;
    private readonly Uri _baseUrl;

    public SampleWeatherPlugin()
        : this(configuration: null)
    {
    }

    /// <summary>
    /// The gateway injects the plugin's own configuration section (<c>Gateway:Plugins:Settings:SampleWeatherPlugin</c>), never the host
    /// configuration or its secret store.
    /// </summary>
    public SampleWeatherPlugin(IConfiguration? configuration)
    {
        var configured = configuration?[BaseUrlKey];
        _baseUrl = new Uri(string.IsNullOrWhiteSpace(configured) ? "https://weather.example.com/" : configured.TrimEnd('/') + "/");
    }

    public string Name => PluginName;

    public async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        var days = context.Arguments.TryGetValue("days", out var d) && d is long requested ? Math.Clamp(requested, 1, 7) : 1;

        var cities = new List<string>();
        if (context.Arguments.TryGetValue("city", out var city) && city is string single)
        {
            cities.Add(single);
        }

        if (context.Arguments.TryGetValue("cities", out var list) && list is object[] many)
        {
            foreach (var item in many)
            {
                if (item is string name && !cities.Contains(name, StringComparer.Ordinal))
                {
                    cities.Add(name);
                }
            }
        }

        var baseUrl = context.Settings.TryGetValue(BaseUrlSetting, out var declared) && !string.IsNullOrWhiteSpace(declared)
            ? new Uri(declared.TrimEnd('/') + "/")
            : _baseUrl;

        // only secrets declared for this table resolve; an unavailable one throws and the gateway answers with a fixed 502.
        var apiKey = context.Secrets.Contains(ApiKeySecret) ? context.Secrets.Get(ApiKeySecret) : null;

        var client = context.HttpClientFactory.CreateClient(PluginName);
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        foreach (var name in cities)
        {
            var uri = new Uri(baseUrl, $"forecast?city={Uri.EscapeDataString(name)}&days={days.ToString(CultureInfo.InvariantCulture)}");
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            if (apiKey is not null)
            {
                request.Headers.TryAddWithoutValidation("X-Api-Key", apiKey);
            }

            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

            // the gateway reports a failed call with a fixed message; never put upstream bodies into exception texts.
            response.EnsureSuccessStatusCode();
            var hours = await response.Content.ReadFromJsonAsync<List<ForecastHour>>(ct).ConfigureAwait(false) ?? [];
            for (int i = 0; i < hours.Count && i < MaxRowsPerCity; i++)
            {
                rows.Add(new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = name,
                    ["hour"] = hours[i].Hour,
                    ["temperature"] = hours[i].Temperature,
                    ["reporter"] = hours[i].Reporter
                });
            }
        }

        return rows;
    }

    private sealed record ForecastHour(int Hour, double Temperature, string? Reporter);
}
