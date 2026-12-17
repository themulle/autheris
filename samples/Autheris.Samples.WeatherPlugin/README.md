# Sample HTTP data source plugin

`SampleWeatherPlugin` serves the plugin table `weather.ext.forecast` (see [`weather.api.yaml`](weather.api.yaml)) from a weather API.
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
      }
    }
  },
  "SampleWeather": { "BaseUrl": "https://weather.example.com" }
}
```

The key is the path relative to the plugin directory (forward slashes) or the file name.

## Declare the table

Commit [`weather.api.yaml`](weather.api.yaml) to the Git repository synchronised through `POST /api/v1/products/sync/apply`, or declare
the same table through the Catalog API (`PUT /api/v1/catalog/datasets/weather.ext.forecast/definition` with `"kind": "plugin"`).
The plugin must be loaded on the instance that validates the declaration.

## Query

```sql
SELECT city, hour, temperature FROM weather.ext.forecast WHERE city = 'Berlin' AND days = 2
```
