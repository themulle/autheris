namespace Autheris.Tests.Unit.Data;

using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Changes;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.TestSupport;
using Shouldly;
using Xunit;

/// <summary>changesSince runs under the caller's per-scope limits (#1556 A2).</summary>
[Trait("Category", "Security")]
public sealed class ChangesSinceScopeLimitTests
{
    private static readonly Autheris.Domain.Common.TableIdentifier Table = ChangesSinceDisclosureTests.Table;

    private static InMemoryChangeVersionStore Deletes(int count)
    {
        var store = new InMemoryChangeVersionStore();
        for (int i = 0; i < count; i++)
        {
            store.RecordChange(Table, new SourceChangeRecord(new Dictionary<string, object?> { ["id"] = i }, CdcOperation.Delete, 2 + i, new Dictionary<string, object?> { ["id"] = i }));
        }

        return store;
    }

    private static Task<ChangesSinceResponse> Run(GovernedChangeDetectionService service, string cursor) =>
        service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, ChangesSinceDisclosureTests.User(), ChangesSinceDisclosureTests.Tenant));

    private static TableMetadata Customers() => ChangesSinceDisclosureTests.Customers(tenanted: false, policy: DeletedKeyPolicy.AllDeletedKeys);

    [Fact]
    public async Task ChangesSince_ScopeMaxResultRows_ClampsChangeCap()
    {
        var (service, _, cursor) = ChangesSinceDisclosureTests.Setup(Deletes(5), Customers(), scopeGuard: ScopeGuards.With(maxRows: 2));

        var result = await Run(service, cursor);

        result.Removed.Count.ShouldBe(2);
        result.HasMore.ShouldBeTrue();
    }

    [Fact]
    public async Task ChangesSince_WithoutScopeRowLimit_UsesMaxChangesPerCall()
    {
        var (service, _, cursor) = ChangesSinceDisclosureTests.Setup(Deletes(5), Customers(), maxChanges: 4, scopeGuard: ScopeGuards.With());

        var result = await Run(service, cursor);

        result.Removed.Count.ShouldBe(4);
        result.HasMore.ShouldBeTrue();
    }

    [Fact]
    public async Task ChangesSince_ScopeConcurrencyExceeded_Throws()
    {
        var guard = ScopeGuards.With(maxConcurrent: 1);
        var (service, _, cursor) = ChangesSinceDisclosureTests.Setup(Deletes(1), Customers(), scopeGuard: guard);

        await using (await ScopeGuards.HoldSlotAsync(guard, ChangesSinceDisclosureTests.User()))
        {
            await Should.ThrowAsync<ScopeConcurrencyExceededException>(() => Run(service, cursor));
        }

        // The slot is free again: the same call now runs.
        (await Run(service, cursor)).Removed.Count.ShouldBe(1);
    }
}
