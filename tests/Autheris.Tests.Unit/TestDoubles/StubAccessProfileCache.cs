using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Tests.Unit.TestDoubles;

internal sealed class StubAccessProfileCache : IAccessProfileCache
{
    public Func<CancellationToken, Task>? OnInvalidateTenant { get; set; }

    public IReadOnlyList<AccessProfile> Profiles { get; init; } = [];

    public ValueTask<IReadOnlyList<AccessProfile>> GetProfilesAsync(string subject, CancellationToken ct = default)
        => ValueTask.FromResult(Profiles);

    public ValueTask<IReadOnlyList<AccessProfile>> GetProfilesForSubjectsAsync(
        IReadOnlyCollection<string> users,
        IReadOnlyCollection<string> groups,
        IReadOnlyCollection<string> roles,
        CancellationToken ct = default)
        => ValueTask.FromResult(Profiles);

    public Task InvalidateAllAsync(CancellationToken ct = default)
    {
        return OnInvalidateTenant is not null ? OnInvalidateTenant(ct) : Task.CompletedTask;
    }
}
