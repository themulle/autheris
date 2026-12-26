namespace Autheris.Tests.Unit.Security;

using System.Text;
using Autheris.Application.Security;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>#1936: in-place replacement, rollback, cache invalidation and key rotation of stored datasource secrets.</summary>
[Trait("Category", "Security")]
public sealed class ManagedSecretStoreTests : IDisposable
{
    private const string KeyA = "0123456789abcdef0123456789abcdef-kek-one";
    private const string KeyB = "fedcba9876543210fedcba9876543210-kek-two";
    private const string KeyC = "cccccccccccccccccccccccccccccccc-cccc";
    private const string Ref = "datasource:acme:weather:auth_secret";
    private readonly TempDirectory _dir = new();
    private readonly InMemoryDatasourceSecretStore _store = new();
    private readonly FakeTimeProvider _time = new();

    public void Dispose() => _dir.Dispose();

    private DefaultEnvironmentSecretProvider Provider(string? primary = KeyA, string? secondary = null, string? previous = null)
    {
        var values = new Dictionary<string, string?>();
        if (primary is not null)
        {
            values["DATASOURCE_SECRET_KEK"] = primary;
        }

        if (secondary is not null)
        {
            values["DATASOURCE_SECRET_KEK_SECONDARY"] = secondary;
        }

        if (previous is not null)
        {
            values["DATASOURCE_SECRET_KEK_PREVIOUS"] = previous;
        }

        return new(
            new ConfigurationBuilder().AddInMemoryCollection(values).Build(),
            new TestHostEnvironment(Environments.Production),
            null,
            _dir.Path,
            _store,
            _time);
    }

    private static byte[] Bytes(string value) => Encoding.UTF8.GetBytes(value);

    private static string Text(byte[] value) => Encoding.UTF8.GetString(value);

    [Fact]
    public void Replace_WithTheCurrentETag_ReplacesInPlace_KeepsTheReference_AndRetainsThePrevious()
    {
        var provider = Provider();
        provider.SetSecret(Ref, Bytes("v1-secret"));
        var before = provider.Describe(Ref);
        Text(provider.GetSecretBytes(Ref)).ShouldBe("v1-secret");

        var result = provider.Replace(Ref, Bytes("v2-secret"), before.ETag!);

        result.Status.ShouldBe(ManagedSecretWriteStatus.Written);
        result.ETag.ShouldNotBe(before.ETag);
        Text(provider.GetSecretBytes(Ref)).ShouldBe("v2-secret");
        var after = provider.Describe(Ref);
        after.ETag.ShouldBe(result.ETag);
        after.Domain.ShouldBe("acme");
        after.PreviousRetainedUntil.ShouldBe(_time.GetUtcNow() + IManagedSecretStore.PreviousVersionRetention);
        _store.Rows.Keys.ShouldBe([Ref]);
        Encoding.UTF8.GetString(_store.Rows[Ref].PreviousCiphertext!).ShouldNotContain("v1-secret");
    }

    [Fact]
    public void Replace_WithAStaleOrMissingETag_IsRefused_AndChangesNothing()
    {
        var provider = Provider();
        provider.SetSecret(Ref, Bytes("v1-secret"));
        var etag = provider.Describe(Ref).ETag!;
        provider.Replace(Ref, Bytes("v2-secret"), etag);

        provider.Replace(Ref, Bytes("v3-secret"), etag).Status.ShouldBe(ManagedSecretWriteStatus.PreconditionFailed);
        provider.Replace("datasource:acme:weather:missing", Bytes("x"), "0000").Status.ShouldBe(ManagedSecretWriteStatus.PreconditionFailed);
        Text(provider.GetSecretBytes(Ref)).ShouldBe("v2-secret");
        _store.Rows.Keys.ShouldBe([Ref]);
    }

    [Fact]
    public void Rollback_RestoresThePrevious_WithinTheRetention_AndNotAfterIt()
    {
        var provider = Provider();
        provider.SetSecret(Ref, Bytes("v1-secret"));
        var v2 = provider.Replace(Ref, Bytes("v2-secret"), provider.Describe(Ref).ETag!);

        var rolledBack = provider.Rollback(Ref, v2.ETag!);

        rolledBack.Status.ShouldBe(ManagedSecretWriteStatus.Written);
        Text(provider.GetSecretBytes(Ref)).ShouldBe("v1-secret");
        provider.Rollback(Ref, v2.ETag!).Status.ShouldBe(ManagedSecretWriteStatus.PreconditionFailed);

        _time.Advance(IManagedSecretStore.PreviousVersionRetention + TimeSpan.FromSeconds(1));
        provider.Rollback(Ref, rolledBack.ETag!).Status.ShouldBe(ManagedSecretWriteStatus.NoPreviousVersion);
        provider.Describe(Ref).PreviousRetainedUntil.ShouldBeNull();
    }

    [Fact]
    public void Rollback_WithoutAPreviousVersion_IsRefused()
    {
        var provider = Provider();
        provider.SetSecret(Ref, Bytes("v1-secret"));

        provider.Rollback(Ref, provider.Describe(Ref).ETag!).Status.ShouldBe(ManagedSecretWriteStatus.NoPreviousVersion);
        Text(provider.GetSecretBytes(Ref)).ShouldBe("v1-secret");
    }

    [Theory]
    [InlineData("datasource:acme:_gitsync:weather:api-key")]
    [InlineData("datasource:acme:_plugin:weather:api-key")]
    [InlineData("forwardauth-secret")]
    [InlineData("datasource:ac.me:weather:auth_secret")]
    [InlineData("datasource:acme")]
    public void OperatorMountedAndForeignReferences_AreNeverManaged(string secretRef)
    {
        var provider = Provider();

        Should.Throw<ArgumentException>(() => provider.Replace(secretRef, Bytes("x"), "0000"));
        Should.Throw<ArgumentException>(() => provider.Rollback(secretRef, "0000"));
        Should.Throw<ArgumentException>(() => provider.Describe(secretRef));
        _store.Rows.ShouldBeEmpty();
    }

    [Fact]
    public void ValueLimits_AreEnforced()
    {
        var provider = Provider();
        provider.SetSecret(Ref, Bytes("v1-secret"));
        var etag = provider.Describe(Ref).ETag!;

        Should.Throw<ArgumentException>(() => provider.Replace(Ref, [], etag));
        Should.Throw<ArgumentException>(() => provider.Replace(Ref, new byte[(16 * 1024) + 1], etag));
    }

    [Fact]
    public void AnotherReplica_SeesTheReplacement_WithinTheCacheBound_OrAtOnceWhenInvalidated()
    {
        var replicaA = Provider();
        var replicaB = Provider();
        replicaA.SetSecret(Ref, Bytes("v1-secret"));
        Text(replicaB.GetSecretBytes(Ref)).ShouldBe("v1-secret");

        replicaA.Replace(Ref, Bytes("v2-secret"), replicaA.Describe(Ref).ETag!);
        Text(replicaB.GetSecretBytes(Ref)).ShouldBe("v1-secret");
        ((ISecretChangeListener)replicaB).OnSecretChanged(Ref);
        Text(replicaB.GetSecretBytes(Ref)).ShouldBe("v2-secret");

        replicaA.Replace(Ref, Bytes("v3-secret"), replicaA.Describe(Ref).ETag!);
        _time.Advance(DefaultEnvironmentSecretProvider.StoredSecretCacheTtl + TimeSpan.FromSeconds(1));
        Text(replicaB.GetSecretBytes(Ref)).ShouldBe("v3-secret");
    }

    [Fact]
    public void KeyRotation_PreviousKeyIsReadable_ReencryptionMovesEveryRowToThePrimary_AndKeepsValuesAndPrevious()
    {
        var old = Provider(KeyA);
        old.SetSecret(Ref, Bytes("v1-secret"));
        old.Replace(Ref, Bytes("v2-secret"), old.Describe(Ref).ETag!);
        old.SetSecret("datasource:acme:other:secret", Bytes("other-secret"));
        var oldKekId = _store.Rows[Ref].KekId;

        var rotated = Provider(KeyB, previous: KeyA);
        Text(rotated.GetSecretBytes(Ref)).ShouldBe("v2-secret");

        var result = rotated.RunMaintenance(batchSize: 1, CancellationToken.None);

        result.Reencrypted.ShouldBe(2);
        result.Unreadable.ShouldBe(0);
        result.Deferred.ShouldBe(0);
        result.Complete.ShouldBeTrue();
        result.TargetKekId.ShouldBe(_store.Rows[Ref].KekId);
        _store.Rows.Values.ShouldAllBe(r => r.KekId != oldKekId && (r.PreviousKekId == null || r.PreviousKekId != oldKekId));
        var newOnly = Provider(KeyB);
        Text(newOnly.GetSecretBytes(Ref)).ShouldBe("v2-secret");
        Text(newOnly.GetSecretBytes("datasource:acme:other:secret")).ShouldBe("other-secret");
        newOnly.Rollback(Ref, newOnly.Describe(Ref).ETag!).Status.ShouldBe(ManagedSecretWriteStatus.Written);
        Text(newOnly.GetSecretBytes(Ref)).ShouldBe("v1-secret");
    }

    /// <summary>The primary key can change while a pass runs: a value is stored under the key it was encrypted with, never under the one the pass started with.</summary>
    [Fact]
    public void KeyRotation_KeyChangesDuringThePass_EveryValueStaysReadable()
    {
        Provider(KeyA).SetSecret(Ref, Bytes("v1-secret"));
        var keys = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["DATASOURCE_SECRET_KEK"] = KeyB, ["DATASOURCE_SECRET_KEK_PREVIOUS"] = KeyA }).Build();
        var store = new StoreWithListHook(_store, () =>
        {
            keys["DATASOURCE_SECRET_KEK"] = KeyC;
            _time.Advance(DatasourceSecretCipher.KeyCacheTtl + TimeSpan.FromSeconds(1));
        });
        var provider = new DefaultEnvironmentSecretProvider(keys, new TestHostEnvironment(Environments.Production), null, _dir.Path, store, _time);

        provider.RunMaintenance(batchSize: 10, CancellationToken.None);

        Text(Provider(KeyC).GetSecretBytes(Ref)).ShouldBe("v1-secret");
    }

    private sealed class StoreWithListHook(IDatasourceSecretStore inner, Action listed) : IDatasourceSecretStore
    {
        public DatasourceSecretRecord? Find(string normalizedRef) => inner.Find(normalizedRef);
        public bool TryInsert(DatasourceSecretRecord record) => inner.TryInsert(record);
        public bool TryReplace(DatasourceSecretRecord record, byte[] expectedCiphertext) => inner.TryReplace(record, expectedCiphertext);
        public int PurgeExpiredPrevious(DateTimeOffset now) => inner.PurgeExpiredPrevious(now);

        public IReadOnlyList<DatasourceSecretRecord> ListNotUnderKey(string primaryKekId, string afterRef, int limit)
        {
            var rows = inner.ListNotUnderKey(primaryKekId, afterRef, limit);
            listed();
            return rows;
        }
    }

    [Fact]
    public void KeyRotation_WithoutTheOldKey_FailsClosed_AndRowsStayUntouched()
    {
        var old = Provider(KeyA);
        old.SetSecret(Ref, Bytes("v1-secret"));
        var row = _store.Rows[Ref];

        var rotated = Provider(KeyB);

        Should.Throw<InvalidOperationException>(() => rotated.GetSecretBytes(Ref)).Message.ShouldBe(DatasourceSecretCipher.UnavailableMessage);
        var result = rotated.RunMaintenance(batchSize: 10, CancellationToken.None);
        result.Unreadable.ShouldBe(1);
        result.Reencrypted.ShouldBe(0);
        result.Complete.ShouldBeFalse();
        _store.Rows[Ref].ShouldBeSameAs(row);
    }

    /// <summary>
    /// #2011 M-5: during the swap a replica that still runs with the staged configuration (old key primary, new key secondary) reads
    /// the rows already moved to the new key but never moves them back, and does not report completion.
    /// </summary>
    [Fact]
    public void KeyRotation_ALaggingReplica_NeverMovesRowsUnderTheStagedSecondaryKeyBack()
    {
        Provider(KeyA).SetSecret(Ref, Bytes("v1-secret"));
        Provider(KeyA).SetSecret("datasource:acme:other:secret", Bytes("other-secret"));
        var swapped = Provider(KeyB, previous: KeyA);
        swapped.RunMaintenance(batchSize: 10, CancellationToken.None).Complete.ShouldBeTrue();
        var newKekId = _store.Rows[Ref].KekId;
        var before = _store.Rows.Values.ToList();

        var lagging = Provider(KeyA, secondary: KeyB);
        Text(lagging.GetSecretBytes(Ref)).ShouldBe("v1-secret");
        var result = lagging.RunMaintenance(batchSize: 10, CancellationToken.None);

        result.Reencrypted.ShouldBe(0);
        result.Deferred.ShouldBe(2);
        result.Complete.ShouldBeFalse();
        result.TargetKekId.ShouldNotBe(newKekId);
        _store.Rows.Values.ShouldAllBe(r => r.KekId == newKekId);
        _store.Rows.Values.ToList().ShouldBe(before);
    }

    /// <summary>#2011 M-5: a retained previous version under the staged secondary key is not moved either.</summary>
    [Fact]
    public void KeyRotation_ARowWithItsRetainedVersionUnderTheSecondaryKey_IsDeferred()
    {
        var swapped = Provider(KeyB, previous: KeyA);
        swapped.SetSecret(Ref, Bytes("v1-secret"));
        var row = _store.Rows[Ref];

        var lagging = Provider(KeyA, secondary: KeyB);
        lagging.Replace(Ref, Bytes("v2-secret"), lagging.Describe(Ref).ETag!).Status.ShouldBe(ManagedSecretWriteStatus.Written);
        var replaced = _store.Rows[Ref];
        replaced.PreviousKekId.ShouldBe(row.KekId);
        var result = lagging.RunMaintenance(batchSize: 10, CancellationToken.None);

        result.Deferred.ShouldBe(1);
        result.Complete.ShouldBeFalse();
        _store.Rows[Ref].ShouldBeSameAs(replaced);
    }

    /// <summary>#2011 M-5: the old key configured as secondary after the swap is read-only; the rows stay and the pass is incomplete.</summary>
    [Fact]
    public void KeyRotation_TheOldKeyAsSecondary_KeepsRowsReadable_ButDoesNotMoveThem()
    {
        Provider(KeyA).SetSecret(Ref, Bytes("v1-secret"));
        var row = _store.Rows[Ref];

        var rotated = Provider(KeyB, secondary: KeyA);
        Text(rotated.GetSecretBytes(Ref)).ShouldBe("v1-secret");
        var result = rotated.RunMaintenance(batchSize: 10, CancellationToken.None);

        result.Reencrypted.ShouldBe(0);
        result.Deferred.ShouldBe(1);
        result.Complete.ShouldBeFalse();
        _store.Rows[Ref].ShouldBeSameAs(row);
    }

    [Fact]
    public void Maintenance_PurgesExpiredPreviousVersions()
    {
        var provider = Provider();
        provider.SetSecret(Ref, Bytes("v1-secret"));
        provider.Replace(Ref, Bytes("v2-secret"), provider.Describe(Ref).ETag!);
        _time.Advance(IManagedSecretStore.PreviousVersionRetention + TimeSpan.FromSeconds(1));

        var result = provider.RunMaintenance(batchSize: 10, CancellationToken.None);

        result.Purged.ShouldBe(1);
        _store.Rows[Ref].PreviousCiphertext.ShouldBeNull();
        _store.Rows[Ref].PreviousKekId.ShouldBeNull();
        Text(provider.GetSecretBytes(Ref)).ShouldBe("v2-secret");
    }

    [Fact]
    public async Task MaintenanceService_ReencryptsAfterTheInitialDelay_UnderTheClusterLease()
    {
        Provider(KeyA).SetSecret(Ref, Bytes("v1-secret"));
        var oldKekId = _store.Rows[Ref].KekId;
        var cluster = new Autheris.Application.State.InMemoryClusterStateProvider(_time);
        using var service = new DatasourceSecretMaintenanceService(
            Provider(KeyB, previous: KeyA), cluster, NullLogger<DatasourceSecretMaintenanceService>.Instance, _time);

        await service.StartAsync(CancellationToken.None);
        _store.Rows[Ref].KekId.ShouldBe(oldKekId);
        // ExecuteAsync starts on a background thread: keep moving the clock until its first pass ran.
        await WaitHelper.WaitUntil(
            () =>
            {
                _time.Advance(TimeSpan.FromSeconds(30));
                return _store.Rows[Ref].KekId != oldKekId;
            },
            WaitHelper.HangGuard,
            "the first maintenance pass re-encrypts the row");

        await service.StopAsync(CancellationToken.None);
        _store.Rows[Ref].KekId.ShouldNotBe(oldKekId);
        Text(Provider(KeyB).GetSecretBytes(Ref)).ShouldBe("v1-secret");
    }

    [Fact]
    public void MaintenanceService_IgnoresAProviderWithoutStoredSecrets()
    {
        var other = NSubstitute.Substitute.For<Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider>();
        using var service = new DatasourceSecretMaintenanceService(
            other, new Autheris.Application.State.InMemoryClusterStateProvider(_time), NullLogger<DatasourceSecretMaintenanceService>.Instance, _time);

        service.RunOnce(CancellationToken.None).ShouldBeNull();
    }

    [Fact]
    public void DevelopmentFallback_SupportsReplaceAndRollback_InMemory()
    {
        var provider = new DefaultEnvironmentSecretProvider(
            new ConfigurationBuilder().Build(), new TestHostEnvironment(Environments.Development), null, _dir.Path, _store, _time);
        provider.SetSecret(Ref, Bytes("v1-secret"));

        var replaced = provider.Replace(Ref, Bytes("v2-secret"), provider.Describe(Ref).ETag!);
        Text(provider.GetSecretBytes(Ref)).ShouldBe("v2-secret");
        provider.Rollback(Ref, replaced.ETag!).Status.ShouldBe(ManagedSecretWriteStatus.Written);

        Text(provider.GetSecretBytes(Ref)).ShouldBe("v1-secret");
        _store.Rows.ShouldBeEmpty();
    }
}
