namespace Autheris.Application.Governance.Policies;

using System.Threading;
using System.Threading.Tasks;

public interface IPolicyEpochService
{
    ValueTask<long> GetEpochAsync(CancellationToken ct = default);
    ValueTask<long> IncrementEpochAsync(CancellationToken ct = default);
}

public sealed class PolicyEpochService : IPolicyEpochService
{
    private long _epoch = 1;

    public ValueTask<long> GetEpochAsync(CancellationToken ct = default) =>
        ValueTask.FromResult(Interlocked.Read(ref _epoch));

    public ValueTask<long> IncrementEpochAsync(CancellationToken ct = default) =>
        ValueTask.FromResult(Interlocked.Increment(ref _epoch));
}
