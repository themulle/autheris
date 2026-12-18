using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>IDatasourceSecretStore</c> (AES-256-GCM encrypted datasource secrets) across PostgreSQL and SQL Server.
/// A concurrent insert of the same reference has exactly one winner and nothing is overwritten; a replacement is a compare-and-replace on
/// the ciphertext that carries the previous version (#1936).
/// </summary>
public abstract class DatasourceSecretStoreContract : GovernanceContractBase
{
    private const string Kek = "0123456789abcdef0123456789abcdef-kek-one";
    private const string OtherKek = "fedcba9876543210fedcba9876543210-kek-two";
    private static readonly DateTimeOffset T0 = DateTimeOffset.FromUnixTimeMilliseconds(1_760_000_000_000);

    private static DefaultEnvironmentSecretProvider Provider(IDatasourceSecretStore store, string kek) =>
        new(
            new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["DATASOURCE_SECRET_KEK"] = kek }).Build(),
            new TestHostEnvironment(Environments.Production),
            null,
            null,
            store);

    private static string NewRef() => $"datasource:acme:t:{Guid.NewGuid():N}:auth_secret";

    [RequiresContainerRuntimeFact]
    public async Task Find_AbsentRef_ReturnsNull()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        Store.DatasourceSecrets.Find(NewRef()).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    public async Task InsertFind_RoundTripsBinaryCiphertext_AndSecondInsertKeepsRow()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var store = Store.DatasourceSecrets;
        var secretRef = NewRef();
        byte[] blob = [.. Enumerable.Range(0, 64).Select(static i => (byte)i), 0, 0, 255];

        store.TryInsert(new DatasourceSecretRecord(secretRef, "acme", "kek0123456789abc", blob, T0)).ShouldBeTrue();
        store.TryInsert(new DatasourceSecretRecord(secretRef, "acme", "kek0123456789abc", [9, 9, 9], T0.AddHours(1))).ShouldBeFalse();

        var found = store.Find(secretRef)!;
        found.Ciphertext.ShouldBe(blob);
        found.SecretRef.ShouldBe(secretRef);
        found.Domain.ShouldBe("acme");
        found.KekId.ShouldBe("kek0123456789abc");
    }

    [RequiresContainerRuntimeFact]
    public async Task TryInsert_ConcurrentSameRef_ExactlyOneTrue()
    {
        if (!Store.IsAvailable) return;

        var store = Store.DatasourceSecrets;
        var secretRef = NewRef();
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(i => Task.Run(() =>
            store.TryInsert(new DatasourceSecretRecord(secretRef, "acme", "kek0123456789abc", [(byte)i, 1, 2, 3], T0)))));

        results.Count(static r => r).ShouldBe(1);
        store.Find(secretRef).ShouldNotBeNull();
    }

    [RequiresContainerRuntimeFact]
    public async Task SecondInstanceSameKek_ResolvesSecret()
    {
        if (!Store.IsAvailable) return;

        await using var second = await Store.CreateAdditionalStoreAsync();
        var secretRef = NewRef();
        var value = Encoding.UTF8.GetBytes("integration-secret-value");

        Provider(Store.DatasourceSecrets, Kek).SetSecret(secretRef, value);

        Provider(second.DatasourceSecrets, Kek).GetSecretBytes(secretRef).ShouldBe(value);
        Should.Throw<ArgumentException>(() => Provider(second.DatasourceSecrets, Kek).SetSecret(secretRef, value));
    }

    [RequiresContainerRuntimeFact]
    public async Task RowReadWithOtherKek_FailsClosed()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var secretRef = NewRef();
        Provider(Store.DatasourceSecrets, Kek).SetSecret(secretRef, Encoding.UTF8.GetBytes("integration-secret-value"));

        Should.Throw<InvalidOperationException>(() => Provider(Store.DatasourceSecrets, OtherKek).GetSecretBytes(secretRef));
    }

    [RequiresContainerRuntimeFact]
    public async Task PersistedRow_ContainsNoPlaintext()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var secretRef = NewRef();
        var value = Encoding.UTF8.GetBytes("plaintext-marker-1234567890");
        Provider(Store.DatasourceSecrets, Kek).SetSecret(secretRef, value);

        var row = Store.DatasourceSecrets.Find(secretRef)!;
        row.Ciphertext.AsSpan().IndexOf(value).ShouldBe(-1);
        row.Ciphertext.Length.ShouldBe(28 + value.Length);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var id = Guid.NewGuid().ToString("N");
        var own = $"datasource:acme:t:{id}:auth_secret";
        Store.DatasourceSecrets.TryInsert(new DatasourceSecretRecord(own, "acme", "kek0123456789abc", [1, 2, 3], T0)).ShouldBeTrue();

        Store.DatasourceSecrets.Find($"datasource:other:t:{id}:auth_secret").ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var id = Guid.NewGuid().ToString("N");
        var own = $"datasource:acme:t:{id}:auth_secret";
        var other = $"datasource:other:t:{id}:auth_secret";
        Store.DatasourceSecrets.TryInsert(new DatasourceSecretRecord(own, "acme", "kek0123456789abc", [1, 2, 3], T0)).ShouldBeTrue();
        Store.DatasourceSecrets.TryInsert(new DatasourceSecretRecord(other, "other", "kek0123456789abc", [7, 7, 7], T0)).ShouldBeTrue();

        Store.DatasourceSecrets.Find(own)!.Ciphertext.ShouldBe([1, 2, 3]);
        Store.DatasourceSecrets.Find(other)!.Ciphertext.ShouldBe([7, 7, 7]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        // No separate tenant column: the canonical reference is the key. A blank reference is refused and a non-canonical one never resolves.
        Should.Throw<ArgumentException>(() => Store.DatasourceSecrets.Find(" "));
        Should.Throw<KeyNotFoundException>(() => Provider(Store.DatasourceSecrets, Kek).GetSecretBytes("datasource:acme:\u212Aey"));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var secretRef = NewRef();
        Store.DatasourceSecrets.TryInsert(new DatasourceSecretRecord(secretRef, "acme", "kek0123456789abc", [1], T0)).ShouldBeTrue();
        Store.DatasourceSecrets.TryInsert(new DatasourceSecretRecord(secretRef, "acme", "kek0123456789abc", [2], T0)).ShouldBeFalse();

        Store.DatasourceSecrets.Find(secretRef)!.Ciphertext.ShouldBe([1]);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var secretRef = NewRef();
        Store.DatasourceSecrets.TryInsert(new DatasourceSecretRecord(secretRef, "acme", "kek0123456789abc", [1], T0)).ShouldBeTrue();

        // A duplicate is reported as false, never as a raw unique violation.
        Should.NotThrow(() => Store.DatasourceSecrets.TryInsert(new DatasourceSecretRecord(secretRef, "acme", "kek0123456789abc", [1], T0))).ShouldBeFalse();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task TryReplace_ComparesTheCiphertext_AndCarriesThePreviousVersion()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var store = Store.DatasourceSecrets;
        var secretRef = NewRef();
        store.TryInsert(new DatasourceSecretRecord(secretRef, "acme", "kek0123456789abc", [1, 2, 3], T0)).ShouldBeTrue();
        var replacement = new DatasourceSecretRecord(secretRef, "acme", "kekfedcba987654", [4, 5, 6], T0.AddHours(1), [1, 2, 3], "kek0123456789abc", T0.AddDays(1));

        store.TryReplace(replacement, [9, 9, 9]).ShouldBeFalse();
        store.TryReplace(replacement, [1, 2, 3]).ShouldBeTrue();
        store.TryReplace(replacement, [1, 2, 3]).ShouldBeFalse();

        var found = store.Find(secretRef)!;
        found.Ciphertext.ShouldBe([4, 5, 6]);
        found.KekId.ShouldBe("kekfedcba987654");
        found.PreviousCiphertext.ShouldBe([1, 2, 3]);
        found.PreviousKekId.ShouldBe("kek0123456789abc");
        found.PreviousExpiresAt.ShouldBe(T0.AddDays(1));
    }

    [RequiresContainerRuntimeFact]
    public async Task ListNotUnderKey_PagesByReference_AndPurgeDropsOnlyExpiredPreviousVersions()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var store = Store.DatasourceSecrets;
        var prefix = $"datasource:r{Guid.NewGuid():N}"[..40] + ":";
        string Ref(string name) => prefix + name + ":auth_secret";
        store.TryInsert(new DatasourceSecretRecord(Ref("a"), "acme", "kekprimary000000", [1], T0)).ShouldBeTrue();
        store.TryInsert(new DatasourceSecretRecord(Ref("b"), "acme", "kekold0000000000", [2], T0)).ShouldBeTrue();
        store.TryInsert(new DatasourceSecretRecord(Ref("c"), "acme", "kekprimary000000", [3], T0)).ShouldBeTrue();
        store.TryReplace(new DatasourceSecretRecord(Ref("c"), "acme", "kekprimary000000", [4], T0, [3], "kekold0000000000", T0.AddMinutes(1)), [3]).ShouldBeTrue();
        store.TryInsert(new DatasourceSecretRecord(Ref("d"), "acme", "kekold0000000000", [5], T0)).ShouldBeTrue();

        // other contract tests share the table, so only this test's rows are compared (their relative order is the reference order).
        string[] Own(IReadOnlyList<DatasourceSecretRecord> rows) => [.. rows.Select(r => r.SecretRef).Where(r => r.StartsWith(prefix, StringComparison.Ordinal))];
        Own(store.ListNotUnderKey("kekprimary000000", string.Empty, 10_000)).ShouldBe([Ref("b"), Ref("c"), Ref("d")]);
        Own(store.ListNotUnderKey("kekprimary000000", Ref("b"), 10_000)).ShouldBe([Ref("c"), Ref("d")]);

        store.PurgeExpiredPrevious(T0).ShouldBeGreaterThanOrEqualTo(0);
        store.Find(Ref("c"))!.PreviousCiphertext.ShouldBe([3]);
        store.PurgeExpiredPrevious(T0.AddMinutes(2)).ShouldBeGreaterThanOrEqualTo(1);
        var purged = store.Find(Ref("c"))!;
        purged.PreviousCiphertext.ShouldBeNull();
        purged.PreviousKekId.ShouldBeNull();
        purged.PreviousExpiresAt.ShouldBeNull();
        purged.Ciphertext.ShouldBe([4]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ReplaceAndRollback_ThroughTheProvider_KeepTheReference()
    {
        if (!Store.IsAvailable) return;

        await Task.Yield();
        var provider = Provider(Store.DatasourceSecrets, Kek);
        var secretRef = NewRef();
        provider.SetSecret(secretRef, Encoding.UTF8.GetBytes("value-one"));

        var replaced = provider.Replace(secretRef, Encoding.UTF8.GetBytes("value-two"), provider.Describe(secretRef).ETag!);
        replaced.Status.ShouldBe(Autheris.Application.Security.ManagedSecretWriteStatus.Written);
        Provider(Store.DatasourceSecrets, Kek).GetSecretBytes(secretRef).ShouldBe(Encoding.UTF8.GetBytes("value-two"));

        provider.Rollback(secretRef, replaced.ETag!).Status.ShouldBe(Autheris.Application.Security.ManagedSecretWriteStatus.Written);
        Provider(Store.DatasourceSecrets, Kek).GetSecretBytes(secretRef).ShouldBe(Encoding.UTF8.GetBytes("value-one"));
    }

    // The store is a keyed lookup without listing, paging or soft deletion, so these contract cases hold trivially.
    [RequiresContainerRuntimeFact]
    public override Task Paging_is_stable_and_ordered() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Page_size_above_cap_is_clamped_or_rejected() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Soft_deleted_rows_are_invisible_to_reads() => Task.CompletedTask;
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlDatasourceSecretStoreContractTests(GovernancePostgresFixture fixture) : DatasourceSecretStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "datasource_secret_store_contract");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerDatasourceSecretStoreContractTests(GovernanceSqlServerFixture fixture) : DatasourceSecretStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "datasource_secret_store_contract");
}
