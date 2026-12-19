namespace Autheris.Tests.Unit.Persistence;

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

public sealed class FileAuditChainAnchorStoreAsyncTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "autheris-anchor-async-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task SaveAsync_persists_monotonically_under_concurrent_writes()
    {
        var path = Path.Combine(_tempDir, "anchor.json");
        using var store = new FileAuditChainAnchorStore(path);
        var now = DateTimeOffset.UtcNow;

        await Task.WhenAll(Enumerable.Range(1, 16)
            .Select(i => store.SaveAsync(new AuditChainAnchor(i, $"hash-{i}", now, $"sig-{i}"))));

        var loaded = store.Load();
        loaded.ShouldNotBeNull();
        loaded.Sequence.ShouldBe(16);
        loaded.EntryHash.ShouldBe("hash-16");

        // Lower sequence must never overwrite the higher anchor.
        await store.SaveAsync(new AuditChainAnchor(3, "stale", now, "sig-3"));
        store.Load()!.Sequence.ShouldBe(16);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }
}
