namespace Autheris.Application.Runtime.Jobs.Services;

using System;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Capabilities;

/// <summary>
/// The scratch bytes one running async job may write. Bytes are reserved from the node's scratch quota in grants as the result file
/// grows, so finished results and every running job together stay within <c>AsyncJobOptions.MaxScratchBytes</c>; once a grant is
/// refused, the write fails with <see cref="SqlLimitKind.ResultBytes"/>. Disposal returns the reservation (a completed job's file is
/// then counted through its descriptor). One instance belongs to one job and is not thread-safe.
/// </summary>
internal sealed class AsyncJobScratchAllowance : IDisposable
{
    /// <summary>Bytes reserved per grant, so the quota gate is taken once per grant rather than per write.</summary>
    internal const long GrantBytes = 4L * 1024 * 1024;

    private readonly Func<long, bool> _tryReserve;
    private readonly Action<long> _release;
    private readonly long _maximum;
    private long _reserved;
    private long _used;
    private bool _disposed;

    internal AsyncJobScratchAllowance(Func<long, bool> tryReserve, Action<long> release, long maximum)
    {
        ArgumentNullException.ThrowIfNull(tryReserve);
        ArgumentNullException.ThrowIfNull(release);
        _tryReserve = tryReserve;
        _release = release;
        _maximum = maximum;
    }

    /// <summary>An allowance of at most <paramref name="maximumBytes"/> for one job, outside any shared quota.</summary>
    internal static AsyncJobScratchAllowance ForLimit(long maximumBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumBytes);
        long reserved = 0;
        return new AsyncJobScratchAllowance(
            bytes =>
            {
                if (bytes > maximumBytes - reserved)
                {
                    return false;
                }

                reserved += bytes;
                return true;
            },
            bytes => reserved -= bytes,
            maximumBytes);
    }

    /// <summary>Bytes the job has written so far.</summary>
    public long UsedBytes => _used;

    /// <summary>Charges <paramref name="bytes"/> about to be written; throws when the scratch quota cannot cover them.</summary>
    public void Consume(long bytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);
        ObjectDisposedException.ThrowIf(_disposed, this);
        var used = _used + bytes;
        if (used > _reserved)
        {
            var needed = used - _reserved;
            var grant = Math.Max(needed, GrantBytes);
            if (_tryReserve(grant))
            {
                _reserved += grant;
            }
            else if (grant != needed && _tryReserve(needed))
            {
                _reserved += needed;
            }
            else
            {
                throw new SqlLimitExceededException(SqlLimitKind.ResultBytes, TargetSqlDialect.Ansi, used, _maximum);
            }
        }

        _used = used;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_reserved > 0)
        {
            _release(_reserved);
            _reserved = 0;
        }
    }
}
