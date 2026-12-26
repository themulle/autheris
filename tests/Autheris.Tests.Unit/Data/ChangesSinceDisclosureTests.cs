namespace Autheris.Tests.Unit.Data;

using Autheris.Application.Policy.Pdp;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Changes;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>VF-11 / VF-13: changesSince discloses removals only with proof of visibility, is bounded, and is not advertised without a change log.</summary>
[Trait("Category", "Security")]
public sealed class ChangesSinceDisclosureTests
{
    internal static readonly TableIdentifier Table = new("crm", "public", "customers");

    internal static ClaimsPrincipal User() =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1"), new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-1")], "test"));

    private const string EuRowFilter = "region = 'EU'";

    /// <summary>A customers table; <paramref name="tenanted"/> adds the <c>region</c> column that the row-filter cases scope on.</summary>
    internal static TableMetadata Customers(bool tenanted = true, DeletedKeyPolicy policy = DeletedKeyPolicy.KnownKeysOnly) => new()
    {
        Identifier = Table,
        PrimaryKeyColumns = ["id"],
        DeletedKeyPolicy = policy,
        Table = new Table { SourceName = "crm", SourceType = "PostgreSQL", DataSourceType = DataSourceType.Sql, SchemaName = "public", TableName = "customers", IsActive = true },
        Columns = tenanted
            ? [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "name", DataType = "varchar" }, new TableColumn { ColumnName = "region", DataType = "varchar" }]
            : [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "name", DataType = "varchar" }]
    };

    /// <summary>Shared with <see cref="ChangesSinceScopeLimitTests"/>.</summary>
    internal static (GovernedChangeDetectionService Service, IChangeVersionProvider Provider, string Cursor) Setup(
        IChangeVersionProvider provider, TableMetadata metadata, int maxChanges = 1000, Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? scopeGuard = null,
        string? rowFilter = null)
    {
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(Table, Arg.Any<CancellationToken>()).Returns(metadata);
        var pdp = Substitute.For<IAccessDecisionPoint>();
        pdp.DecideAsync(Arg.Is<AccessRequest>(r => r.Object.Identifier == Table), Arg.Any<CancellationToken>())
            .Returns(TableAccessDecision.Allowed(
                Table,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["id"] = ColumnAccessLevel.Clear, ["name"] = ColumnAccessLevel.Clear },
                rowFilter,
                hasUnconstrainedColumnAllow: true) with { Grants = Autheris.Tests.Common.Fakes.ClassReadProbe.Mark });
        var service = new GovernedChangeDetectionService(
            repo, pdp, provider, Substitute.For<IColumnMaskingProvider>(), Substitute.For<IAuditLogRepository>(),
            options: Options.Create(new ChangeDetectionOptions { MaxChangesPerCall = maxChanges }),
            scopeGuard: scopeGuard);
        return (service, provider, service.IssueCursor(Table, User(), syncVersion: 1L));
    }

    private static Dictionary<string, object?> Key(int id) => new() { ["id"] = id };

    private static SourceChangeRecord Delete(int id, long version, string? region = "EU", bool preImage = true) =>
        new(Key(id), CdcOperation.Delete, version, preImage ? new Dictionary<string, object?> { ["id"] = id, ["region"] = region } : null);

    [Fact]
    public async Task ChangesSince_KnownKeyOfRowOutsideRowFilter_NotInRemoved()
    {
        var store = new InMemoryChangeVersionStore();
        store.RecordChange(Table, Delete(7, 2, region: "US"));
        var (service, _, cursor) = Setup(store, Customers(), rowFilter: EuRowFilter);

        var result = await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User(), KnownKeys: [Key(7)]));

        result.Removed.ShouldBeEmpty();
    }

    [Fact]
    public async Task ChangesSince_DeleteWithVisiblePreImage_InRemoved()
    {
        var store = new InMemoryChangeVersionStore();
        store.RecordChange(Table, Delete(7, 2));
        var (service, _, cursor) = Setup(store, Customers(), rowFilter: EuRowFilter);
        using var probe = new Autheris.Tests.Common.Fakes.ClassReadProbe();

        var result = await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User()));

        result.Removed.Select(r => Convert.ToInt32(r["id"])).ShouldBe([7]);
        probe.Counted.ShouldBe([$"{Table} CLASS:PUBLIC:NO_GROUP:REST=1"]);
    }

    [Fact]
    public async Task ChangesSince_AllDeletedKeysOnRowFilteredTable_OnlyVisibleRows()
    {
        var store = new InMemoryChangeVersionStore();
        store.RecordChange(Table, Delete(1, 2, region: "EU"));
        store.RecordChange(Table, Delete(2, 3, region: "US"));
        store.RecordChange(Table, Delete(3, 4, preImage: false));
        var (service, _, cursor) = Setup(store, Customers(policy: DeletedKeyPolicy.AllDeletedKeys), rowFilter: EuRowFilter);

        var result = await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User()));

        result.Removed.Select(r => Convert.ToInt32(r["id"])).ShouldBe([1]);
    }

    [Fact]
    public async Task ChangesSince_NullRegionRow_NotUpserted()
    {
        var store = new InMemoryChangeVersionStore();
        store.RecordChange(Table, new SourceChangeRecord(Key(5), CdcOperation.Insert, 2));
        store.SetCurrentRows(Table, [new Dictionary<string, object?> { ["id"] = 5, ["name"] = "shared", ["region"] = null }]);
        var (service, _, cursor) = Setup(store, Customers(), rowFilter: EuRowFilter);

        var result = await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User()));

        result.Upserted.ShouldBeEmpty();
    }

    [Fact]
    public async Task ChangesSince_ScopedTableWithoutPreImages_NotSupported()
    {
        var (service, _, cursor) = Setup(new NoChangeLogVersionProvider(), Customers(), rowFilter: EuRowFilter);

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User())));

        ex.ErrorCode.ShouldBe(ChangeDetectionErrorCodes.ChangeTrackingNotSupported);
    }

    [Fact]
    public async Task ChangesSince_KnownKeys_NarrowRemovedList()
    {
        var store = new InMemoryChangeVersionStore();
        store.RecordChange(Table, Delete(1, 2));
        store.RecordChange(Table, Delete(2, 3));
        var (service, _, cursor) = Setup(store, Customers());

        var result = await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User(), KnownKeys: [Key(2)]));

        result.Removed.Select(r => Convert.ToInt32(r["id"])).ShouldBe([2]);
    }

    // ---- VF-13 ----

    [Fact]
    public async Task ChangesSince_DefaultProvider_NotSupported()
    {
        var (service, _, cursor) = Setup(new NoChangeLogVersionProvider(), Customers(tenanted: false));

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User())));

        ex.ErrorCode.ShouldBe(ChangeDetectionErrorCodes.ChangeTrackingNotSupported);
    }

    [Fact]
    public async Task ChangesSince_OverCap_HasMoreAndCursorAtLastCompleteVersion()
    {
        var store = new InMemoryChangeVersionStore();
        store.RecordChange(Table, Delete(1, 2));
        store.RecordChange(Table, Delete(2, 3));
        store.RecordChange(Table, Delete(3, 4));
        var (service, _, cursor) = Setup(store, Customers(), maxChanges: 2);

        var first = await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User()));

        first.HasMore.ShouldBeTrue();
        first.SyncVersion.ShouldBe(3L);
        first.Removed.Select(r => Convert.ToInt32(r["id"])).ShouldBe([1, 2]);

        var second = await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, first.NextCursor, User()));

        second.HasMore.ShouldBeFalse();
        second.Removed.Select(r => Convert.ToInt32(r["id"])).ShouldBe([3]);
    }

    [Fact]
    public async Task ChangesSince_SingleVersionOverCap_NotSupported()
    {
        var store = new InMemoryChangeVersionStore();
        store.RecordChange(Table, Delete(1, 2));
        store.RecordChange(Table, Delete(2, 2));
        store.RecordChange(Table, Delete(3, 2));
        var (service, _, cursor) = Setup(store, Customers(), maxChanges: 2);

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User())));

        ex.ErrorCode.ShouldBe(ChangeDetectionErrorCodes.ChangeTrackingNotSupported);
    }

    [Fact]
    public async Task ChangesSince_ProviderReceivesCapPlusOne()
    {
        var provider = new RecordingChangeVersionProvider(currentVersion: 5L);
        var (service, _, cursor) = Setup(provider, Customers(), maxChanges: 10);

        await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User()));

        provider.RangeCalls.ShouldBe([(Table, 1L, 5L, 11)]);
    }

    [Fact]
    public async Task ChangesSince_MaxChanges_LowersCapWithoutSkipping()
    {
        var store = new InMemoryChangeVersionStore();
        store.RecordChange(Table, Delete(1, 2));
        store.RecordChange(Table, Delete(2, 3));
        store.RecordChange(Table, Delete(3, 4));
        var (service, _, cursor) = Setup(store, Customers(), maxChanges: 1000);

        var first = await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User(), MaxChanges: 2));

        first.HasMore.ShouldBeTrue();
        first.SyncVersion.ShouldBe(3L);
        first.Removed.Select(r => Convert.ToInt32(r["id"])).ShouldBe([1, 2]);

        var second = await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, first.NextCursor, User(), MaxChanges: 2));

        second.HasMore.ShouldBeFalse();
        second.Removed.Select(r => Convert.ToInt32(r["id"])).ShouldBe([3]);
    }

    [Fact]
    public async Task ChangesSince_MaxChangesAboveOption_DoesNotRaiseCap()
    {
        var provider = new RecordingChangeVersionProvider(currentVersion: 5L);
        var (service, _, cursor) = Setup(provider, Customers(), maxChanges: 10);

        await service.GetChangesSinceAsync(new ChangesSinceRequest(Table, cursor, User(), MaxChanges: 500));

        provider.RangeCalls.ShouldBe([(Table, 1L, 5L, 11)]);
    }

    /// <summary>An empty change log at a fixed version that records the ranges it is asked for.</summary>
    private sealed class RecordingChangeVersionProvider(long currentVersion) : IChangeVersionProvider
    {
        public List<(TableIdentifier Table, long Since, long UpTo, int MaxRecords)> RangeCalls { get; } = [];

        public bool ProvidesPreImages => true;

        public ValueTask<long?> GetCurrentVersionAsync(TableIdentifier table, CancellationToken ct = default) => new(currentVersion);

        public ValueTask<long?> GetMinValidVersionAsync(TableIdentifier table, CancellationToken ct = default) => new(0L);

        public Task<IReadOnlyList<SourceChangeRecord>> GetChangesBetweenAsync(TableIdentifier table, long sinceVersion, long upToVersion, int maxRecords, CancellationToken ct = default)
        {
            RangeCalls.Add((table, sinceVersion, upToVersion, maxRecords));
            return Task.FromResult<IReadOnlyList<SourceChangeRecord>>(Array.Empty<SourceChangeRecord>());
        }

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ReadCurrentRowsByPrimaryKeysAsync(TableIdentifier table, IReadOnlyList<string> primaryKeyColumns, IReadOnlyList<CompositeKey> keys, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>(Array.Empty<IReadOnlyDictionary<string, object?>>());
    }
}
