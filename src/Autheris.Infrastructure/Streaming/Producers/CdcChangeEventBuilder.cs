namespace Autheris.Infrastructure.Streaming.Producers;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Streaming;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>Events and image writes of one append, with offsets <c>head + 1 .. NewHead</c>.</summary>
public sealed record CdcBuiltBatch(IReadOnlyList<CdcStreamEventRecord> Events, IReadOnlyList<CdcRowImageWrite> ImageWrites, long NewHead);

/// <summary>
/// 99 D-A4 step 2, D-A6, D-A9, 01/-03: turns source rows into stream event records. Fingerprints each key per
/// stream, supplies the before-image from the last-image store (or marks it unknown),
/// serialises and encrypts with the offset bound into the AAD. Offsets are assigned here, before encryption. Nothing is written; a
/// failure (unsupported type, key unavailable) leaves the stream untouched.
/// </summary>
public sealed class CdcChangeEventBuilder
{
    private readonly ICdcStreamStore _store;
    private readonly ICdcStreamCrypto _crypto;
    private readonly ICdcPayloadCodec _codec;
    private readonly IOptionsMonitor<GatewayOptions> _options;
    private readonly TimeProvider _time;

    public CdcChangeEventBuilder(
        ICdcStreamStore store,
        ICdcStreamCrypto crypto,
        ICdcPayloadCodec codec,
        IOptionsMonitor<GatewayOptions> options,
        TimeProvider? timeProvider = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _crypto = crypto ?? throw new ArgumentNullException(nameof(crypto));
        _codec = codec ?? throw new ArgumentNullException(nameof(codec));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<CdcBuiltBatch> BuildChangesAsync(
        CdcActivation activation, long headOffset, IReadOnlyList<CdcSourceRow> rows, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(activation);
        ArgumentNullException.ThrowIfNull(rows);
        if (rows.Count == 0)
        {
            return new CdcBuiltBatch([], [], headOffset);
        }

        var streamId = activation.Stream.Id;
        var maxBytes = Math.Max(1, _options.CurrentValue.CdcStream.MaxEventPayloadBytes);

        // fingerprints of every key of the batch, then the last images in one call
        var fingerprints = new byte[rows.Count][];
        for (var i = 0; i < rows.Count; i++)
        {
            fingerprints[i] = await _crypto.FingerprintAsync(streamId, rows[i].KeyValues, ct).ConfigureAwait(false);
        }

        var state = new Dictionary<string, ImageState>(StringComparer.Ordinal);
        var distinct = fingerprints.GroupBy(Convert.ToHexString).Select(g => g.First()).ToList();
        var stored = await _store.GetRowImagesAsync(streamId, distinct, ct).ConfigureAwait(false);
        foreach (var record in stored)
        {
            var plaintext = await _crypto.UnprotectImageAsync(streamId, record, ct).ConfigureAwait(false);
            state[Convert.ToHexString(record.KeyFingerprint)] = new ImageState(_codec.DeserializeImage(plaintext));
        }

        var now = _time.GetUtcNow();
        var events = new List<CdcStreamEventRecord>(rows.Count);
        var latest = new Dictionary<string, (long Offset, IReadOnlyDictionary<string, object?>? Image)>(StringComparer.Ordinal);
        var offset = headOffset;

        for (var i = 0; i < rows.Count; i++)
        {
            var row = rows[i];
            var fp = Convert.ToHexString(fingerprints[i]);
            state.TryGetValue(fp, out var previous);
            offset++;

            var before = row.Operation == CdcOperation.Insert ? null : previous?.Image;
            var beforeUnknown = row.Operation != CdcOperation.Insert && before is null;

            var payload = new CdcChangePayload(row.Key, before, row.Row, beforeUnknown, PayloadOversize: false);
            var bytes = Serialize(payload);
            var oversize = bytes.Length > maxBytes;
            if (oversize)
            {
                bytes = Serialize(new CdcChangePayload(new Dictionary<string, object?>(), null, null, false, PayloadOversize: true));
            }

            var blob = await _crypto.ProtectEventAsync(streamId, offset, CdcStreamEventKind.Change, bytes, ct).ConfigureAwait(false);
            events.Add(new CdcStreamEventRecord(streamId, offset, row.Version, CdcStreamEventKind.Change, row.Operation, blob, now));

            // the row image after this change (a later row of the same key in this batch sees it as its before-image)
            var isDelete = row.Operation == CdcOperation.Delete;
            IReadOnlyDictionary<string, object?>? image = isDelete || oversize ? null : row.Row;
            state[fp] = new ImageState(image);
            latest[fp] = (offset, image);
        }

        var writes = new List<CdcRowImageWrite>(latest.Count);
        foreach (var (fp, entry) in latest)
        {
            var fingerprint = Convert.FromHexString(fp);
            CdcProtectedBlob? blob = null;
            if (entry.Image is not null)
            {
                blob = await _crypto.ProtectImageAsync(streamId, fingerprint, SerializeImage(entry.Image), ct).ConfigureAwait(false);
            }

            writes.Add(new CdcRowImageWrite(fingerprint, blob, entry.Offset));
        }

        return new CdcBuiltBatch(events, writes, offset);
    }

    /// <summary>A control event (<c>WatermarkExpired</c>, <c>Resync</c>): never row data.</summary>
    public async Task<CdcStreamEventRecord> BuildControlAsync(
        CdcActivation activation, long offset, CdcStreamEventKind kind, CdcControlPayload payload, long changeVersion, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(activation);
        ArgumentNullException.ThrowIfNull(payload);
        var bytes = _codec.SerializeControl(payload);
        var streamId = activation.Stream.Id;
        var blob = await _crypto.ProtectEventAsync(streamId, offset, kind, bytes, ct).ConfigureAwait(false);
        return new CdcStreamEventRecord(streamId, offset, changeVersion, kind, null, blob, _time.GetUtcNow());
    }

    private byte[] Serialize(CdcChangePayload payload)
    {
        try
        {
            return _codec.SerializeChange(payload);
        }
        catch (NotSupportedException)
        {
            throw new CdcSourceConfigurationException(CdcActivationCodes.UnsupportedType);
        }
    }

    private byte[] SerializeImage(IReadOnlyDictionary<string, object?> image)
    {
        try
        {
            return _codec.SerializeImage(image);
        }
        catch (NotSupportedException)
        {
            throw new CdcSourceConfigurationException(CdcActivationCodes.UnsupportedType);
        }
    }

    private sealed record ImageState(IReadOnlyDictionary<string, object?>? Image);
}
