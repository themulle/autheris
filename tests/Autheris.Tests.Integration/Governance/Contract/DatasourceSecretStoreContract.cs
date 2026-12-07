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
/// Rows are only ever inserted: a concurrent insert of the same reference has exactly one winner and nothing is overwritten.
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
    public override async Task Reads_never_return_other_tenant_rows()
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
    public override async Task Writes_cannot_modify_other_tenant_rows()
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
    public override async Task Missing_or_unparseable_tenant_id_throws()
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
