namespace Autheris.Tests.Unit.Caching;

using System.Globalization;
using Autheris.Domain.Caching.TableCache;
using Autheris.Domain.Common;
using Autheris.Domain.Options.TableCache;
using Autheris.Infrastructure.Caching.TableCache;
using Microsoft.Extensions.Options;
using Shouldly;

/// <summary>Generations of a cached table in both stores: conditional eviction and the replacement by an empty result.</summary>
public sealed class TableCacheGenerationTests : IDisposable
{
    private static readonly TableIdentifier Table = new("crm", "public", "customers");
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "autheris_generation_" + Guid.NewGuid().ToString("N"));
    private ITableCacheStore? _store;

    public void Dispose()
    {
        (_store as IDisposable)?.Dispose();
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Evicting_an_earlier_generation_keeps_the_active_one(bool persistent)
    {
        var store = Create(persistent);
        await LoadAsync(store, 1, ["id"], [[1L]]);
        await LoadAsync(store, 2, ["id"], [[2L]]);

        await store.EvictGenerationAsync(Table, 1);
        (await ReadAsync(store, "SELECT id FROM ")).ShouldBe("2");

        await store.EvictGenerationAsync(Table, 2);
        await Should.ThrowAsync<Exception>(() => ReadAsync(store, "SELECT id FROM "));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Empty_result_with_other_columns_brings_its_own_columns(bool persistent)
    {
        var store = Create(persistent);
        await LoadAsync(store, 1, ["id"], [[1L]]);

        await LoadAsync(store, 2, ["id", "name"], []);

        (await ReadAsync(store, "SELECT COUNT(name) FROM ")).ShouldBe("0");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Cached_copy_of_a_table_is_not_replaced_by_an_empty_generation(bool persistent)
    {
        var store = Create(persistent);
        await LoadAsync(store, 1, ["id"], [[1L]]);

        await Should.ThrowAsync<InvalidOperationException>(() => LoadAsync(store, 2, ["id"], [], replaceWithEmpty: false));

        (await ReadAsync(store, "SELECT id FROM ")).ShouldBe("1");
    }

    private ITableCacheStore Create(bool persistent)
    {
        var options = Options.Create(new TableCacheOptions
        {
            Enabled = true, PersistentDirectory = _directory, DefaultMemoryLimitMb = 256, DefaultDiskLimitMb = 100,
            Encryption = new TableCacheEncryptionOptions { Enabled = persistent }
        });
        return _store = persistent
            ? new DuckDbPersistentTableCacheStore(options, customEncryptionKey: System.Text.Encoding.UTF8.GetBytes("01234567890123456789012345678901"))
            : new InMemoryTableCacheStore(options);
    }

    private static async Task LoadAsync(ITableCacheStore store, long epoch, string[] columns, object?[][] rows, bool replaceWithEmpty = true)
    {
        var shadow = await store.StageShadowGenerationAsync(Table, epoch, columns, Rows(rows));
        await store.SwapActiveGenerationAsync(Table, epoch, shadow, rows.Length, 1, expiresAt: null, replaceWithEmpty);
    }

    private static async IAsyncEnumerable<IReadOnlyList<object?>> Rows(object?[][] rows)
    {
        await Task.CompletedTask;
        foreach (var row in rows)
        {
            yield return row;
        }
    }

    private static async Task<string> ReadAsync(ITableCacheStore store, string query)
    {
        var view = InMemoryTableCacheStore.GetActiveViewName(Table);
        var connection = await store.LeaseReaderConnectionAsync(Table);
        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = $"{query}\"{view}\"";
            return Convert.ToString(await command.ExecuteScalarAsync(), CultureInfo.InvariantCulture)!;
        }
        finally
        {
            store.ReturnReaderConnection(Table, connection);
        }
    }
}
