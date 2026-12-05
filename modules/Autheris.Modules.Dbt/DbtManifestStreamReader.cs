namespace Autheris.Modules.Dbt;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>Thrown when a buffered JSON subtree exceeds the per-subtree byte budget.</summary>
internal sealed class DbtManifestSubtreeTooLargeException(
    int maxSubtreeBytes,
    string reasonCode = DbtSyncReasonCodes.SubtreeSizeExceeded)
    : Exception($"JSON subtree exceeded the maximum allowed size ({maxSubtreeBytes} bytes; {reasonCode}).")
{
    public int MaxSubtreeBytes { get; } = maxSubtreeBytes;
    public string ReasonCode { get; } = reasonCode;
}

/// <summary>
/// Incremental UTF-8 JSON stream reader backed by a small pooled SOH buffer (64 KB).
/// Large skipped sections (such as <c>parent_map</c>, <c>macros</c>, <c>docs</c>, or unused node properties)
/// are discarded token-by-token without buffering the full manifest in memory or polluting
/// <see cref="ArrayPool{T}.Shared"/> with LOH arrays.
/// </summary>
internal sealed class DbtManifestStreamReader : IDisposable
{
    internal const int DefaultBufferSize = 64 * 1024;
    // Intended: a single manifest subtree is capped at 1 MiB (SUBTREE_SIZE_EXCEEDED) so one oversized node cannot exhaust memory while the rest streams.
    internal const int DefaultMaxSubtreeBytes = 1024 * 1024;
    private const int MaxRetainedSubtreeBufferCapacity = 128 * 1024;

    internal static readonly IReadOnlyDictionary<string, string> EmptyStringDictionary =
        new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));

    private static readonly JsonReaderOptions ReaderOptions = new()
    {
        AllowTrailingCommas = true,
        CommentHandling = JsonCommentHandling.Skip,
        MaxDepth = 64
    };

    private readonly Stream _stream;
    private byte[] _buffer;
    private bool _bufferFromPool;
    private int _bytesInBuffer;
    private int _consumed;
    private bool _isFinalBlock;
    private bool _bomChecked;
    private JsonReaderState _state;
    private JsonTokenType _tokenType;
    private int _tokenStart;
    private int _valueOffset;
    private int _valueLength;
    private bool _valueIsEscaped;
    private ArrayBufferWriter<byte> _subtreeBuffer = new(4096);
    private readonly int _maxSubtreeBytes;
    private bool _disposed;

    public DbtManifestStreamReader(Stream stream, int maxSubtreeBytes = DefaultMaxSubtreeBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxSubtreeBytes);
        _stream = stream ?? throw new ArgumentNullException(nameof(stream));
        _maxSubtreeBytes = maxSubtreeBytes;
        _buffer = ArrayPool<byte>.Shared.Rent(DefaultBufferSize);
        _bufferFromPool = true;
        _state = new JsonReaderState(ReaderOptions);
    }

    public JsonTokenType TokenType => _tokenType;

    public async ValueTask<bool> ReadAsync(CancellationToken ct)
    {
        if (!_bomChecked)
        {
            await EnsureBomCheckedAsync(ct).ConfigureAwait(false);
        }

        while (true)
        {
            if (_consumed < _bytesInBuffer || _isFinalBlock)
            {
                if (TryReadNextToken())
                {
                    return true;
                }

                if (_isFinalBlock)
                {
                    return false;
                }
            }

            await FillBufferAsync(ct).ConfigureAwait(false);
        }
    }

    public bool ValueTextEquals(ReadOnlySpan<byte> utf8Text)
    {
        if (_tokenType is not (JsonTokenType.PropertyName or JsonTokenType.String))
        {
            return false;
        }

        if (!_valueIsEscaped)
        {
            return _buffer.AsSpan(_valueOffset, _valueLength).SequenceEqual(utf8Text);
        }

        var decoded = GetString();
        var expected = Encoding.UTF8.GetString(utf8Text);
        return string.Equals(decoded, expected, StringComparison.Ordinal);
    }

    public string GetString()
    {
        if (_tokenType == JsonTokenType.Null)
        {
            return string.Empty;
        }

        if (_tokenType is not (JsonTokenType.String or JsonTokenType.PropertyName))
        {
            throw new JsonException($"Expected string token but found {_tokenType}.");
        }

        if (_valueLength == 0)
        {
            return string.Empty;
        }

        if (!_valueIsEscaped)
        {
            return Encoding.UTF8.GetString(_buffer, _valueOffset, _valueLength);
        }

        var quotedLength = (_valueOffset + _valueLength + 1) - _tokenStart;
        var tempReader = new Utf8JsonReader(_buffer.AsSpan(_tokenStart, quotedLength), isFinalBlock: true, state: default);
        if (!tempReader.Read())
        {
            throw new JsonException("Failed to decode escaped JSON string token.");
        }

        return tempReader.GetString() ?? string.Empty;
    }

    public string? GetNullableString() =>
        _tokenType == JsonTokenType.String ? GetString() : null;

    public string GetRawText() =>
        _valueLength == 0 ? string.Empty : Encoding.UTF8.GetString(_buffer, _valueOffset, _valueLength);

    public async ValueTask SkipValueAsync(CancellationToken ct)
    {
        if (_tokenType is not (JsonTokenType.StartObject or JsonTokenType.StartArray))
        {
            return;
        }

        var depth = 1;
        while (depth > 0)
        {
            if (!await ReadAsync(ct).ConfigureAwait(false))
            {
                throw new JsonException("Unexpected end of JSON stream while skipping value.");
            }

            if (_tokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                depth++;
            }
            else if (_tokenType is JsonTokenType.EndObject or JsonTokenType.EndArray)
            {
                depth--;
            }
        }
    }

    public async ValueTask<IReadOnlyList<string>> ReadStringArrayAsync(bool skipWhitespace, CancellationToken ct)
    {
        if (_tokenType != JsonTokenType.StartArray)
        {
            await SkipValueAsync(ct).ConfigureAwait(false);
            return Array.Empty<string>();
        }

        List<string>? result = null;
        while (await ReadAsync(ct).ConfigureAwait(false))
        {
            if (_tokenType == JsonTokenType.EndArray)
            {
                return result is null ? Array.Empty<string>() : result;
            }

            if (_tokenType == JsonTokenType.String)
            {
                var value = GetString();
                if (!skipWhitespace || !string.IsNullOrWhiteSpace(value))
                {
                    result ??= new List<string>();
                    result.Add(value);
                }
            }
            else if (_tokenType == JsonTokenType.Null)
            {
                // Preserve null skip semantics of item.GetString() is string s
            }
            else
            {
                throw new InvalidOperationException($"Cannot get the value of a token type '{_tokenType}' as a string.");
            }
        }

        throw new JsonException("Unexpected end of JSON stream while reading string array.");
    }

    public async ValueTask<IReadOnlyDictionary<string, string>> ReadMetaDictionaryAsync(CancellationToken ct)
    {
        if (_tokenType != JsonTokenType.StartObject)
        {
            await SkipValueAsync(ct).ConfigureAwait(false);
            return EmptyStringDictionary;
        }

        Dictionary<string, string>? dict = null;
        while (await ReadAsync(ct).ConfigureAwait(false))
        {
            if (_tokenType == JsonTokenType.EndObject)
            {
                return dict is null ? EmptyStringDictionary : dict;
            }

            if (_tokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException($"Expected PropertyName in meta object, found {_tokenType}.");
            }

            var key = GetString();
            if (!await ReadAsync(ct).ConfigureAwait(false))
            {
                throw new JsonException("Unexpected end of JSON stream in meta object.");
            }

            var val = await ReadValueAsTextAsync(ct).ConfigureAwait(false);
            dict ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            dict[key] = val;
        }

        throw new JsonException("Unexpected end of JSON stream while reading meta object.");
    }

    public async ValueTask<string> ReadValueAsTextAsync(CancellationToken ct)
    {
        return _tokenType switch
        {
            JsonTokenType.String => GetString(),
            JsonTokenType.True => "true",
            JsonTokenType.False => "false",
            JsonTokenType.Null => string.Empty,
            JsonTokenType.Number => GetRawText(),
            JsonTokenType.StartObject or JsonTokenType.StartArray => await ReadSubtreeRawJsonAsync(ct).ConfigureAwait(false),
            _ => string.Empty
        };
    }

    public async ValueTask<JsonDocument> ReadSubtreeDocumentAsync(CancellationToken ct)
    {
        await WriteCurrentSubtreeToBufferAsync(ct).ConfigureAwait(false);
        var copy = _subtreeBuffer.WrittenSpan.ToArray();
        ResetSubtreeBuffer();
        return JsonDocument.Parse(copy);
    }

    public async ValueTask<string> ReadSubtreeRawJsonAsync(CancellationToken ct)
    {
        await WriteCurrentSubtreeToBufferAsync(ct).ConfigureAwait(false);
        var text = Encoding.UTF8.GetString(_subtreeBuffer.WrittenSpan);
        ResetSubtreeBuffer();
        return text;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_bufferFromPool)
        {
            ArrayPool<byte>.Shared.Return(_buffer);
            _bufferFromPool = false;
        }

        _buffer = Array.Empty<byte>();
        _subtreeBuffer = new ArrayBufferWriter<byte>();
    }

    private async ValueTask WriteCurrentSubtreeToBufferAsync(CancellationToken ct)
    {
        _subtreeBuffer.Clear();
        var exceeded = false;
        var remainingDepth = 0;

        using (var writer = new Utf8JsonWriter(_subtreeBuffer))
        {
            if (WouldExceedSubtreeBudget(writer))
            {
                exceeded = true;
                remainingDepth = _tokenType is JsonTokenType.StartObject or JsonTokenType.StartArray ? 1 : 0;
            }
            else
            {
                WriteCurrentToken(writer);
                if (writer.BytesCommitted + writer.BytesPending > _maxSubtreeBytes)
                {
                    exceeded = true;
                    remainingDepth = _tokenType is JsonTokenType.StartObject or JsonTokenType.StartArray ? 1 : 0;
                }
                else if (_tokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                {
                    var depth = 1;
                    while (depth > 0)
                    {
                        if (!await ReadAsync(ct).ConfigureAwait(false))
                        {
                            throw new JsonException("Unexpected end of JSON stream while buffering subtree.");
                        }

                        if (_tokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                        {
                            depth++;
                        }
                        else if (_tokenType is JsonTokenType.EndObject or JsonTokenType.EndArray)
                        {
                            depth--;
                        }

                        if (WouldExceedSubtreeBudget(writer))
                        {
                            exceeded = true;
                            remainingDepth = depth;
                            break;
                        }

                        WriteCurrentToken(writer);
                        if (writer.BytesCommitted + writer.BytesPending > _maxSubtreeBytes)
                        {
                            exceeded = true;
                            remainingDepth = depth;
                            break;
                        }
                    }
                }

                if (!exceeded)
                {
                    writer.Flush();
                }
            }
        }

        if (exceeded)
        {
            ResetSubtreeBuffer();
            await DrainRemainingSubtreeAsync(remainingDepth, ct).ConfigureAwait(false);
            throw new DbtManifestSubtreeTooLargeException(_maxSubtreeBytes);
        }
    }

    private bool WouldExceedSubtreeBudget(Utf8JsonWriter writer)
    {
        long estimatedTokenBytes = _tokenType switch
        {
            JsonTokenType.String => (_valueIsEscaped ? (long)_valueLength * 2L : _valueLength) + 4L,
            JsonTokenType.PropertyName => (_valueIsEscaped ? (long)_valueLength * 2L : _valueLength) + 5L,
            JsonTokenType.Number => _valueLength + 1L,
            JsonTokenType.True or JsonTokenType.Null => 4L,
            JsonTokenType.False => 5L,
            _ => 2L
        };

        return writer.BytesCommitted + writer.BytesPending + estimatedTokenBytes > _maxSubtreeBytes;
    }

    private async ValueTask DrainRemainingSubtreeAsync(int depth, CancellationToken ct)
    {
        while (depth > 0)
        {
            if (!await ReadAsync(ct).ConfigureAwait(false))
            {
                throw new JsonException("Unexpected end of JSON stream while skipping oversized subtree.");
            }

            if (_tokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                depth++;
            }
            else if (_tokenType is JsonTokenType.EndObject or JsonTokenType.EndArray)
            {
                depth--;
            }
        }
    }

    private void WriteCurrentToken(Utf8JsonWriter writer)
    {
        switch (_tokenType)
        {
            case JsonTokenType.StartObject:
                writer.WriteStartObject();
                break;
            case JsonTokenType.EndObject:
                writer.WriteEndObject();
                break;
            case JsonTokenType.StartArray:
                writer.WriteStartArray();
                break;
            case JsonTokenType.EndArray:
                writer.WriteEndArray();
                break;
            case JsonTokenType.PropertyName:
                if (!_valueIsEscaped)
                {
                    writer.WritePropertyName(_buffer.AsSpan(_valueOffset, _valueLength));
                }
                else
                {
                    writer.WritePropertyName(GetString());
                }
                break;
            case JsonTokenType.String:
                if (!_valueIsEscaped)
                {
                    writer.WriteStringValue(_buffer.AsSpan(_valueOffset, _valueLength));
                }
                else
                {
                    writer.WriteStringValue(GetString());
                }
                break;
            case JsonTokenType.Number:
                writer.WriteRawValue(_buffer.AsSpan(_valueOffset, _valueLength), skipInputValidation: true);
                break;
            case JsonTokenType.True:
                writer.WriteBooleanValue(true);
                break;
            case JsonTokenType.False:
                writer.WriteBooleanValue(false);
                break;
            case JsonTokenType.Null:
                writer.WriteNullValue();
                break;
            default:
                throw new JsonException($"Unexpected JSON token type '{_tokenType}'.");
        }
    }

    private void ResetSubtreeBuffer()
    {
        if (_subtreeBuffer.Capacity > MaxRetainedSubtreeBufferCapacity)
        {
            _subtreeBuffer = new ArrayBufferWriter<byte>(4096);
        }
        else
        {
            _subtreeBuffer.Clear();
        }
    }

    private bool TryReadNextToken()
    {
        var unread = _buffer.AsSpan(_consumed, _bytesInBuffer - _consumed);
        var reader = new Utf8JsonReader(unread, _isFinalBlock, _state);
        if (!reader.Read())
        {
            _consumed += (int)reader.BytesConsumed;
            _state = reader.CurrentState;
            return false;
        }

        _tokenType = reader.TokenType;
        _tokenStart = _consumed + (int)reader.TokenStartIndex;
        _valueIsEscaped = reader.ValueIsEscaped;

        if (!reader.ValueSpan.IsEmpty)
        {
            var offsetInUnread = (int)Unsafe.ByteOffset(
                ref MemoryMarshal.GetReference(unread),
                ref MemoryMarshal.GetReference(reader.ValueSpan));
            _valueOffset = _consumed + offsetInUnread;
            _valueLength = reader.ValueSpan.Length;
        }
        else
        {
            _valueOffset = _consumed;
            _valueLength = 0;
        }

        _consumed += (int)reader.BytesConsumed;
        _state = reader.CurrentState;
        return true;
    }

    private async ValueTask EnsureBomCheckedAsync(CancellationToken ct)
    {
        while (_bytesInBuffer < 3 && !_isFinalBlock)
        {
            var read = await _stream.ReadAsync(_buffer.AsMemory(_bytesInBuffer, _buffer.Length - _bytesInBuffer), ct).ConfigureAwait(false);
            if (read == 0)
            {
                _isFinalBlock = true;
            }
            else
            {
                _bytesInBuffer += read;
            }
        }

        if (_bytesInBuffer >= 3 && _buffer[0] == 0xEF && _buffer[1] == 0xBB && _buffer[2] == 0xBF)
        {
            _consumed = 3;
        }

        _bomChecked = true;
    }

    private async ValueTask FillBufferAsync(CancellationToken ct)
    {
        var remaining = _bytesInBuffer - _consumed;

        // If a previous oversized string token forced a transient non-pooled buffer, shrink back to the 64 KB pooled buffer immediately.
        if (!_bufferFromPool && remaining <= DefaultBufferSize)
        {
            var pooled = ArrayPool<byte>.Shared.Rent(DefaultBufferSize);
            if (remaining > 0)
            {
                Buffer.BlockCopy(_buffer, _consumed, pooled, 0, remaining);
            }

            _buffer = pooled;
            _bufferFromPool = true;
            _consumed = 0;
            _bytesInBuffer = remaining;
        }
        else if (_consumed > 0)
        {
            if (remaining > 0)
            {
                Buffer.BlockCopy(_buffer, _consumed, _buffer, 0, remaining);
            }

            _consumed = 0;
            _bytesInBuffer = remaining;
        }

        if (_bytesInBuffer == _buffer.Length)
        {
            // Single JSON token exceeds current buffer size: allocate a transient non-pooled array so ArrayPool.Shared never holds LOH arrays.
            var newSize = checked(_buffer.Length * 2);
            var grown = new byte[newSize];
            Buffer.BlockCopy(_buffer, 0, grown, 0, _bytesInBuffer);
            if (_bufferFromPool)
            {
                ArrayPool<byte>.Shared.Return(_buffer);
                _bufferFromPool = false;
            }

            _buffer = grown;
        }

        var read = await _stream.ReadAsync(_buffer.AsMemory(_bytesInBuffer, _buffer.Length - _bytesInBuffer), ct).ConfigureAwait(false);
        if (read == 0)
        {
            _isFinalBlock = true;
        }
        else
        {
            _bytesInBuffer += read;
        }
    }
}
