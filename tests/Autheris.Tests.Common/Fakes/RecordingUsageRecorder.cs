namespace Autheris.Tests.Common.Fakes;

using System.Collections.Concurrent;
using Autheris.Application.Usage;
using Autheris.Domain.Common;

/// <summary>An <see cref="IUsageRecorder"/> that keeps every recorded fact with its actor.</summary>
public sealed class RecordingUsageRecorder : IUsageRecorder
{
    private readonly ConcurrentQueue<(UsageFact Fact, Sid Actor)> _recorded = new();

    public IReadOnlyList<UsageFact> Facts => _recorded.Select(static r => r.Fact).ToArray();

    public IReadOnlyList<(UsageFact Fact, Sid Actor)> Recorded => _recorded.ToArray();

    public void Clear() => _recorded.Clear();

    public void Record(in UsageFact fact, Sid actor) => _recorded.Enqueue((fact, actor));
}
