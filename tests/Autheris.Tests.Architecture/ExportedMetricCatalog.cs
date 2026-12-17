using System.Diagnostics.Metrics;
using System.Net;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using Autheris.Api.Telemetry;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Logging;
using Prometheus;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The Prometheus series the gateway can export, derived from code: every instrument created by the production assemblies (static
/// instruments of src/ and modules/) plus the instruments of the framework meters (a real Kestrel host is started once so the ASP.NET
/// Core hosting and Kestrel meters publish theirs), filtered by the production scrape filter <see cref="AutherisTelemetrySources.IsExposedMeter"/>.
/// Each instrument is mirrored into a private prometheus-net registry through the same meter adapter as <c>/metrics</c>, so the series
/// names are produced by the exporter itself and not re-implemented here. An instrument created per instance (in a constructor of a
/// service) is not discovered; a rule or dashboard that selects it fails the reference check until the instrument is made static.
/// </summary>
internal sealed class ExportedMetricCatalog
{
    private static readonly Lazy<Task<ExportedMetricCatalog>> Instance = new(BuildAsync);

    private ExportedMetricCatalog(IReadOnlyList<ExposedInstrument> instruments, IReadOnlySet<string> seriesNames)
    {
        Instruments = instruments;
        SeriesNames = seriesNames;
    }

    /// <summary>The distinct (meter, instrument, histogram) triples that pass the scrape filter.</summary>
    public IReadOnlyList<ExposedInstrument> Instruments { get; }

    /// <summary>Every series name of the Prometheus text exposition, including <c>_bucket</c>, <c>_sum</c> and <c>_count</c>.</summary>
    public IReadOnlySet<string> SeriesNames { get; }

    internal sealed record ExposedInstrument(string MeterName, string Name, bool IsHistogram);

    public static Task<ExportedMetricCatalog> GetAsync() => Instance.Value;

    private static async Task<ExportedMetricCatalog> BuildAsync()
    {
        var published = new List<Instrument>();
        using (var listener = new MeterListener())
        {
            listener.InstrumentPublished = (instrument, _) =>
            {
                lock (published)
                {
                    published.Add(instrument);
                }
            };
            listener.Start();
            InitializeStaticInstruments();
            await StartFrameworkHostOnceAsync().ConfigureAwait(false);
        }

        List<Instrument> snapshot;
        lock (published)
        {
            snapshot = [.. published];
        }

        var exposed = snapshot
            .Where(AutherisTelemetrySources.IsExposedMeter)
            .Select(i => new ExposedInstrument(i.Meter.Name, i.Name, IsHistogram(i)))
            .Distinct()
            .OrderBy(i => i.MeterName, StringComparer.Ordinal)
            .ThenBy(i => i.Name, StringComparer.Ordinal)
            .ToList();

        var series = await ExportThroughAdapterAsync(exposed).ConfigureAwait(false);
        return new ExportedMetricCatalog(exposed, series);
    }

    private static bool IsHistogram(Instrument instrument) =>
        instrument.GetType().IsGenericType && instrument.GetType().GetGenericTypeDefinition() == typeof(Histogram<>);

    /// <summary>Runs the type initializers of every production type that holds a meter, an instrument or its own singleton statically.</summary>
    private static void InitializeStaticInstruments()
    {
        foreach (var assembly in ProductionAssemblies())
        {
            foreach (var type in LoadableTypes(assembly))
            {
                if (type.IsGenericTypeDefinition || !HoldsTelemetryStatically(type))
                {
                    continue;
                }

                try
                {
                    RuntimeHelpers.RunClassConstructor(type.TypeHandle);
                }
                catch (TypeInitializationException)
                {
                    // A type whose initializer needs a runtime environment contributes no instruments here; a metric it owns then
                    // shows up as unknown in the reference check instead of passing silently.
                }
            }
        }
    }

    private static bool HoldsTelemetryStatically(Type type)
    {
        foreach (var field in type.GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
        {
            var fieldType = field.FieldType;
            if (fieldType == typeof(Meter) || typeof(Instrument).IsAssignableFrom(fieldType) || fieldType == type)
            {
                return true;
            }
        }

        return false;
    }

    private static IEnumerable<Assembly> ProductionAssemblies()
    {
        var directory = AppContext.BaseDirectory;
        var names = Directory.EnumerateFiles(directory, "*.dll")
            .Select(Path.GetFileNameWithoutExtension)
            .OfType<string>()
            .Where(n => (n.StartsWith("Autheris.", StringComparison.Ordinal) && !n.Contains(".Tests", StringComparison.Ordinal))
                        || n.Equals("TrinoSqlEngine", StringComparison.Ordinal))
            .Order(StringComparer.Ordinal)
            .ToList();
        if (names.Count == 0)
        {
            throw new InvalidOperationException($"No production assemblies found next to the test assembly in {directory}.");
        }

        return names.Select(n => Assembly.Load(new AssemblyName(n)));
    }

    private static IEnumerable<Type> LoadableTypes(Assembly assembly)
    {
        try
        {
            return assembly.GetTypes();
        }
        catch (ReflectionTypeLoadException ex)
        {
            return ex.Types.OfType<Type>();
        }
    }

    /// <summary>Starts and stops a minimal Kestrel host so the hosting and Kestrel meters create their instruments.</summary>
    private static async Task StartFrameworkHostOnceAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
        await using var app = builder.Build();
        app.MapGet("/", () => "ok");
        await app.StartAsync().ConfigureAwait(false);
        await app.StopAsync().ConfigureAwait(false);
    }

    private static async Task<IReadOnlySet<string>> ExportThroughAdapterAsync(IReadOnlyList<ExposedInstrument> exposed)
    {
        var meters = new Dictionary<string, Meter>(StringComparer.Ordinal);
        var mirrors = new HashSet<Instrument>();
        var record = new List<Action>();
        try
        {
            foreach (var instrument in exposed)
            {
                if (!meters.TryGetValue(instrument.MeterName, out var meter))
                {
                    meter = new Meter(instrument.MeterName);
                    meters.Add(instrument.MeterName, meter);
                }

                if (instrument.IsHistogram)
                {
                    var histogram = meter.CreateHistogram<double>(instrument.Name);
                    mirrors.Add(histogram);
                    record.Add(() => histogram.Record(1));
                }
                else
                {
                    var counter = meter.CreateCounter<long>(instrument.Name);
                    mirrors.Add(counter);
                    record.Add(() => counter.Add(1));
                }
            }

            var registry = Metrics.NewCustomRegistry();
            using var adapter = MeterAdapter.StartListening(new MeterAdapterOptions
            {
                Registry = registry,
                MetricFactory = Metrics.WithCustomRegistry(registry),
                InstrumentFilterPredicate = mirrors.Contains,
            });
            foreach (var action in record)
            {
                action();
            }

            using var stream = new MemoryStream();
            await registry.CollectAndExportAsTextAsync(stream).ConfigureAwait(false);
            return ParseSeriesNames(Encoding.UTF8.GetString(stream.ToArray()));
        }
        finally
        {
            foreach (var meter in meters.Values)
            {
                meter.Dispose();
            }
        }
    }

    private static HashSet<string> ParseSeriesNames(string exposition)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in exposition.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var end = line.IndexOfAny(['{', ' ']);
            names.Add(end < 0 ? line : line[..end]);
        }

        return names;
    }
}
