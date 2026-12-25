namespace Autheris.Application.Products;

using System;
using System.Collections.Concurrent;
using Autheris.Application.Common;
using Autheris.Application.Sql.Errors;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The failed loads of <c>live</c> and <c>onDemand</c> products on this node: how long reads wait before one of them loads again. The pause
/// doubles with every failure in a row, up to a maximum. A failure that only a change of the definition, the source or its rights can repair
/// (and a load that hits its limits, which costs the source the full limit every time) starts higher and has a higher maximum. A successful
/// load, a changed definition, changed limits and changed load settings start over.
/// <para>
/// The state is per node on purpose: results are cached per node, and a cause such as the network path of one node must not stop healthy
/// nodes from loading. Loads of one product never run at the same time (cluster lease), so N nodes cost the source at most N short attempts
/// per pause, and the pause grows on each of them.
/// </para>
/// </summary>
internal sealed class ProductLoadBackoff(TimeProvider time)
{
    internal static readonly TimeSpan FirstPause = TimeSpan.FromSeconds(10);
    internal static readonly TimeSpan MaxPause = TimeSpan.FromMinutes(5);
    internal static readonly TimeSpan FirstLastingPause = TimeSpan.FromMinutes(1);
    internal static readonly TimeSpan MaxLastingPause = TimeSpan.FromMinutes(15);

    /// <summary>A transient failure is recorded at the product (status, catalog) once it repeated this often; the reads of one bad moment are not.</summary>
    internal const int FailuresBeforeStatus = 3;

    private sealed record Failure(DateTimeOffset At, string Attempt, string Code, int Count, bool Lasting, bool Recorded);

    private readonly ConcurrentDictionary<TableIdentifier, Failure> _failures = new();

    /// <summary>Counts a failed load. True when the product's status is to be written now: at most once per row of failures.</summary>
    public bool Failed(DataProduct product, TableIdentifier key, string code, bool lasting)
    {
        var attempt = ProductResultBinding.OfAttempt(product);
        var previous = _failures.TryGetValue(key, out var known) && string.Equals(known.Attempt, attempt, StringComparison.Ordinal) ? known : null;
        var count = (previous?.Count ?? 0) + 1;
        var record = previous is not { Recorded: true } && (lasting || count >= FailuresBeforeStatus);
        _failures[key] = new Failure(time.GetUtcNow(), attempt, code, count, lasting, record || previous is { Recorded: true });
        return record;
    }

    public void Succeeded(TableIdentifier key) => _failures.TryRemove(key, out _);

    /// <summary>The code of the last failed load of this definition, with these limits and load settings, while its pause lasts, otherwise null.</summary>
    public string? Active(DataProduct product, TableIdentifier key) =>
        _failures.TryGetValue(key, out var failure)
        && string.Equals(failure.Attempt, ProductResultBinding.OfAttempt(product), StringComparison.Ordinal)
        && time.GetUtcNow() - failure.At < Pause(failure.Count, failure.Lasting)
            ? failure.Code
            : null;

    internal static TimeSpan Pause(int failures, bool lasting)
    {
        var (first, max) = lasting ? (FirstLastingPause, MaxLastingPause) : (FirstPause, MaxPause);
        var pause = first * Math.Pow(2, Math.Min(failures - 1, 16));
        return pause < max ? pause : max;
    }

    /// <summary>
    /// True for a failure that the next attempt repeats: a load limit, a statement that does not compile or that the source refuses, and
    /// missing rights. Timeouts, an unavailable source, throttling and unknown failures are transient.
    /// </summary>
    public static bool IsLasting(string code, Exception failure)
    {
        if (code is ProductErrorCodes.LimitExceeded)
        {
            return true;
        }

        // the engine's failure may be wrapped into the load exception, which the mapper would answer for
        var cause = failure is ProductLoadException ? failure.InnerException : failure;
        return cause is not null
            && SqlCompilerErrorMapper.TryMap(cause, out var mapped)
            && (mapped.Status is 400 or 403 or 404 or 422 || mapped.Code is SourceDriftErrors.SchemaMismatchCode or SourceDriftErrors.PermissionDeniedCode);
    }
}
