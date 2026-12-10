namespace Autheris.Tests.Unit.Telemetry;

using System.Collections.Generic;
using System.Diagnostics.Metrics;
using Autheris.Domain.Diagnostics;
using Autheris.Infrastructure.Telemetry;
using Shouldly;
using Xunit;

public sealed class SqlClientMetricsBridgeTests
{
    private static Dictionary<string, object?> Counter(string name, string valueKey, object value) =>
        new() { ["Name"] = name, [valueKey] = value, ["DisplayName"] = "x" };

    [Fact]
    public void Exported_counters_are_published_as_tagged_gauge()
    {
        using var bridge = new SqlClientMetricsBridge();
        bridge.Record(Counter("active-hard-connections", "Mean", 7.0));
        bridge.Record(Counter("hard-connects", "Increment", 3.0));

        var observed = new Dictionary<string, double>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Meter == GatewayDiagnostics.Meter && instrument.Name == SqlClientMetricsBridge.GaugeName)
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>((_, value, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "counter" && tag.Value is string name)
                {
                    observed[name] = value;
                }
            }
        });
        listener.Start();
        listener.RecordObservableInstruments();

        observed["active-hard-connections"].ShouldBe(7.0);
        observed["hard-connects"].ShouldBe(3.0);
    }

    [Fact]
    public void Unknown_counters_and_malformed_payloads_are_ignored()
    {
        using var bridge = new SqlClientMetricsBridge();
        bridge.Record(Counter("Server=db;Password=pw", "Mean", 1.0));
        bridge.Record(new Dictionary<string, object?> { ["Name"] = "number-of-free-connections" });
        bridge.Record(new Dictionary<string, object?> { ["Mean"] = 1.0 });

        bridge.Values.ShouldBeEmpty();
    }
}
