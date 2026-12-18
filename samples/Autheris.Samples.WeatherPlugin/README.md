# Sample HTTP data source plugin

`SampleWeatherPlugin` serves the plugin tables `weather.ext.forecast` ([`weather.api.yaml`](weather.api.yaml)) and
`weather.meteo.forecast` ([`meteo.api.yaml`](meteo.api.yaml)) from two weather APIs. One plugin serves both sources: each declaration
carries its own `baseUrl` setting and its own `apiKey` secret, which the plugin reads from `PluginExecutionContext.Settings` and
`PluginExecutionContext.Secrets`.
The reference documentation is [F-EXT-02 HTTP plugin tables](../../docs/features/f-ext-02-http-plugin-tables.md).

## Build

The project references `Autheris.Application` and `Autheris.Domain` of this repository without copying them: plugins compile
against the assemblies of the same release (ADR-021) and the gateway provides them at runtime.

```bash
dotnet publish samples/Autheris.Samples.WeatherPlugin -c Release -o out/plugins/weather
ls out/plugins/weather   # Autheris.Samples.WeatherPlugin.dll (+ .pdb)
```

Rebuild the plugin for every gateway release; a plugin built against another release is not supported.

## Install and pin

Copy the DLL into `Gateway:Plugins:Directory` and pin its SHA-256 (uppercase or lowercase hex) in `Gateway:Plugins:TrustedPluginHashes`.
Outside Development every file in the directory must be listed, otherwise the gateway does not start.

```bash
sha256sum out/plugins/weather/Autheris.Samples.WeatherPlugin.dll
# PowerShell: (Get-FileHash .\Autheris.Samples.WeatherPlugin.dll -Algorithm SHA256).Hash
```

```json
{
  "Gateway": {
    "Plugins": {
      "Directory": "/opt/autheris/plugins",
      "TrustedPluginHashes": {
        "weather/Autheris.Samples.WeatherPlugin.dll": "<sha256 hex>"
      },
      "Settings": {
        "SampleWeatherPlugin": { "BaseUrl": "https://weather.example.com" }
      }
    }
  }
}
```

The key is the path relative to the plugin directory (forward slashes) or the file name. `Gateway:Plugins:Settings:SampleWeatherPlugin`
is the plugin's own configuration (injected as its `IConfiguration`); `BaseUrl` there is only the fallback for tables without a `baseUrl`
setting. The plugin does not receive the host configuration or the host secret store.

## Provide the API keys

The declarations reference one secret per source in the plugin namespace `datasource:{domain}:_plugin:{sourceName}:{key}`. Mount each
as a file below the secrets directory (default `/run/secrets`):

```text
/run/secrets/autheris-datasource/weather/_plugin/weather/apikey   # key of the weather.example.com API
/run/secrets/autheris-datasource/weather/_plugin/meteo/apikey     # key of the api.meteo.example.eu API
```

In Kubernetes, mount a Secret volume at `/run/secrets/autheris-datasource` with `items[].path: weather/_plugin/weather/apikey` and
`weather/_plugin/meteo/apikey`. A table can only read the secrets its own declaration names; the plugin sends the key as `X-Api-Key`.

## Declare the table

Commit [`weather.api.yaml`](weather.api.yaml) and [`meteo.api.yaml`](meteo.api.yaml) to the Git repository synchronised through
`POST /api/v1/products/sync/apply`. The Catalog API (`PUT /api/v1/catalog/datasets/weather.ext.forecast/definition` with
`"kind": "plugin"`) accepts the same table with `plugin.settings`, but no secrets.
The plugin must be loaded on the instance that validates the declaration.

## Query

```sql
SELECT city, hour, temperature FROM weather.ext.forecast WHERE city = 'Berlin' AND days = 2
```
