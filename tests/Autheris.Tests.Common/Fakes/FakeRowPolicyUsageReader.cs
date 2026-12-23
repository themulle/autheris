using Autheris.Application.VirtualFilters;

namespace Autheris.Tests.Common.Fakes;

/// <summary>Row policy usage lookup with fixed answers per policy name; it can also fail, to test the fail-closed path.</summary>
public sealed class FakeRowPolicyUsageReader : IRowPolicyUsageReader
{
    public static FakeRowPolicyUsageReader None { get; } = new();

    private readonly Dictionary<string, List<RowPolicyGrantee>> _byPolicy = new(StringComparer.Ordinal);

    /// <summary>When set, every lookup throws it.</summary>
    public Exception? Failure { get; set; }

    public List<string> Lookups { get; } = [];

    public FakeRowPolicyUsageReader Use(string policyName, string subject, RowPolicyGranteeKind kind = RowPolicyGranteeKind.User)
    {
        if (!_byPolicy.TryGetValue(policyName, out var list))
        {
            _byPolicy[policyName] = list = [];
        }

        list.Add(new RowPolicyGrantee(subject, kind));
        return this;
    }

    public Task<IReadOnlyList<RowPolicyGrantee>> GetGranteesAsync(string policyName, CancellationToken ct = default)
    {
        Lookups.Add(policyName);
        if (Failure is not null)
        {
            throw Failure;
        }

        return Task.FromResult<IReadOnlyList<RowPolicyGrantee>>(
            _byPolicy.TryGetValue(policyName, out var list) ? list.ToList() : []);
    }
}
