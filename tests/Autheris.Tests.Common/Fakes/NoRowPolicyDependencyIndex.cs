using Autheris.Application.Policy.WriteGrants;
using Autheris.Domain.Common;

namespace Autheris.Tests.Common.Fakes;

/// <summary>A row policy dependency index that reports no dependency: for tests whose subject is not the dependency check.</summary>
public sealed class NoRowPolicyDependencyIndex : IRowPolicyDependencyIndex
{
    public static NoRowPolicyDependencyIndex Instance { get; } = new();

    public ValueTask<bool> IsPolicyDependencyAsync(TableIdentifier table, CancellationToken ct = default) => ValueTask.FromResult(false);
}
