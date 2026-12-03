namespace Autheris.Application.Extensibility.Interceptors;

using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Audit;
using Autheris.Application.Extensibility;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

public sealed class AuditLineageEgressInterceptor : IEgressInterceptor
{
    private readonly IAuditPurgeKeyProvider? _keyProvider;

    public AuditLineageEgressInterceptor(
        IOptions<GatewayOptions> options,
        IAuditPurgeKeyProvider? keyProvider = null)
    {
        _ = options;
        _keyProvider = keyProvider;
    }

    public int Order => 100;

    public ValueTask<EgressResult> OnEgressAsync(EgressContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        var governanceStatus = ResolveGovernanceStatus(context);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-Governance-Status"] = governanceStatus
        };

        if (string.Equals(governanceStatus, "Evaluated", StringComparison.Ordinal) ||
            string.Equals(governanceStatus, "Denied", StringComparison.Ordinal))
        {
            headers["X-Governance-Mode"] = "Standard-Zero-Trust";
        }

        // Resolve distributed W3C TraceId for correlating APM traces with audit entries.
        var traceId = Autheris.Application.Common.TraceContextResolver.GetCurrentTraceId();
        headers["X-Trace-Id"] = traceId;

        var hmacKey = _keyProvider?.GetAuditHmacKey();
        using var hasher = hmacKey is { Length: > 0 }
            ? IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, hmacKey)
            : IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        AppendUtf8(hasher, traceId);
        ReadOnlySpan<byte> separator = [(byte)':'];
        hasher.AppendData(separator);

        if (context.ResponseBytes is { IsEmpty: false } responseBytes)
        {
            hasher.AppendData(responseBytes.Span);
        }
        else if (!string.IsNullOrEmpty(context.ResponseBodyText))
        {
            AppendUtf8(hasher, context.ResponseBodyText);
        }
        else
        {
            AppendUtf8(hasher, context.IngressContext.Path);
            hasher.AppendData(separator);
            Span<byte> statusBuffer = stackalloc byte[16];
            if (Utf8Formatter.TryFormat(context.StatusCode, statusBuffer, out int statusWritten))
            {
                hasher.AppendData(statusBuffer[..statusWritten]);
            }
        }

        Span<byte> digest = stackalloc byte[32];
        hasher.TryGetHashAndReset(digest, out int bytesWritten);
        var lineageHash = Convert.ToHexStringLower(digest[..bytesWritten]);

        headers["X-Audit-Lineage-Hash"] = lineageHash;
        context.AuditLineageHash = lineageHash;
        context.GovernanceStatus ??= governanceStatus;

        return ValueTask.FromResult(new EgressResult
        {
            Handled = false,
            AdditionalHeaders = headers
        });
    }

    private static string ResolveGovernanceStatus(EgressContext context)
    {
        if (!string.IsNullOrWhiteSpace(context.GovernanceStatus))
        {
            return context.GovernanceStatus;
        }

        return context.StatusCode switch
        {
            401 or 403 or 429 => "Denied",
            >= 500 => "Error",
            _ => "NotEvaluated"
        };
    }

    private static void AppendUtf8(IncrementalHash hasher, ReadOnlySpan<char> text)
    {
        if (text.IsEmpty)
        {
            return;
        }

        if (text.Length <= 256)
        {
            Span<byte> stackBuffer = stackalloc byte[Encoding.UTF8.GetMaxByteCount(text.Length)];
            int bytesWritten = Encoding.UTF8.GetBytes(text, stackBuffer);
            hasher.AppendData(stackBuffer[..bytesWritten]);
            return;
        }

        const int charChunkSize = 4096;
        var maxChunkBytes = Encoding.UTF8.GetMaxByteCount(charChunkSize);
        var rented = ArrayPool<byte>.Shared.Rent(maxChunkBytes);
        try
        {
            var encoder = Encoding.UTF8.GetEncoder();
            int offset = 0;
            while (offset < text.Length)
            {
                int sliceLen = Math.Min(charChunkSize, text.Length - offset);
                bool flush = offset + sliceLen == text.Length;
                encoder.Convert(text.Slice(offset, sliceLen), rented, flush, out _, out int bytesWritten, out _);
                if (bytesWritten > 0)
                {
                    hasher.AppendData(rented.AsSpan(0, bytesWritten));
                }

                offset += sliceLen;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }
}
