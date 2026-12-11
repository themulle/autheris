using System.Diagnostics.Metrics;
using System.Text;
using Autheris.Application.Streaming;
using Autheris.Application.Streaming.Crypto;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.CdcStream;

/// <summary>REQ-CDC-99 I1-C: no row, key or key-material sentinel in logs, exception texts or metric labels (SEC-CDC99-14, -16, -19, -20; ST-12 crypto part).</summary>
[Trait("Category", "Security")]
public sealed class CdcStreamScrubbingTests
{
    private const string Sentinel = "SENTINEL-ROW-VALUE-7731";

    private sealed class Capture : ILogger<CdcStreamCrypto>
    {
        public List<string> Lines { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Lines.Add(formatter(state, exception) + exception);
    }

    [Fact]
    public async Task RoundTripAndIntegrityFailure_LeakNothing()
    {
        // The meter is process-wide and other tests emit on it in parallel: a stream id of its own scopes the listener to the
        // measurements of this test; every label of such a measurement is still checked.
        var id = CdcStreamId.New();
        var labels = new List<string>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (i, l) =>
        {
            if (ReferenceEquals(i.Meter, GatewayDiagnostics.Meter) && i.Name.StartsWith("autheris_cdc_stream_", StringComparison.Ordinal))
            {
                l.EnableMeasurementEvents(i);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            var ours = false;
            foreach (var t in tags)
            {
                ours |= t.Key == "stream" && Equals(t.Value, id.Value);
            }

            if (!ours)
            {
                return;
            }

            lock (labels)
            {
                foreach (var t in tags)
                {
                    labels.Add($"{t.Key}={t.Value}");
                }
            }
        });
        listener.Start();

        var store = new FakeKeyStore();
        var keks = new FakeKekProvider().Add("k1");
        var monitor = Substitute.For<IOptionsMonitor<GatewayOptions>>();
        monitor.CurrentValue.Returns(new GatewayOptions());
        var log = new Capture();
        var crypto = new CdcStreamCrypto(new CdcStreamKeyring(store, keks, monitor, new FakeTimeProvider()), log);

        var payload = CdcPayloadCodec.EncodeChange(new CdcChangePayload(
            new Dictionary<string, object?> { ["Id"] = Sentinel }, null, new Dictionary<string, object?> { ["Name"] = Sentinel }, false, false));
        var blob = await crypto.ProtectEventAsync(id, 1, CdcStreamEventKind.Change, CdcTenantScope.Row, "acme", null, payload);
        var rec = new CdcStreamEventRecord(id, 2, 1, CdcStreamEventKind.Change, CdcOperation.Insert, CdcTenantScope.Row, "acme", null, blob, DateTimeOffset.UnixEpoch);
        var ex = await Should.ThrowAsync<CdcStreamKeyUnavailableException>(async () => await crypto.UnprotectEventAsync(rec)); // wrong offset -> integrity failure

        var haystack = string.Join("\n", log.Lines.Append(ex.ToString()).Append(string.Join(",", labels)));
        haystack.ShouldNotContain(Sentinel);
        haystack.ShouldNotContain(Convert.ToBase64String(store.Keys[0].WrappedKey));
        haystack.ShouldNotContain(Convert.ToHexStringLower(store.Keys[0].WrappedKey));
        labels.ShouldNotBeEmpty();
        labels.ShouldAllBe(l => l == $"stream={id.Value}");
        log.Lines.ShouldNotBeEmpty();
        Encoding.UTF8.GetString(blob.Data).ShouldNotContain(Sentinel);
    }
}
