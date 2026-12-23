namespace Autheris.Modules.DataProducts.Tests.Glossaries;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging.Abstractions;

/// <summary>The glossary store in memory, with the rules of the real one: row version and terms that are unique over all glossaries.</summary>
internal sealed class FakeGlossaryStore : IGlossaryStore
{
    public Dictionary<string, StoredGlossary> Stored { get; } = [];

    public int Writes { get; private set; }

    public bool Refuses { get; set; }

    public Task<long> GetGenerationAsync(CancellationToken ct = default) => Task.FromResult(1L + Writes);

    public Task<GlossaryStoreSnapshot> LoadAllAsync(CancellationToken ct = default) => Task.FromResult(new GlossaryStoreSnapshot(1L + Writes, [.. Stored.Values]));

    public Task<bool> ReplaceAsync(GlossaryDocument document, long expectedRowVersion, string updatedBy, DateTimeOffset updatedAt, CancellationToken ct = default)
    {
        var version = Stored.GetValueOrDefault(document.Id)?.RowVersion ?? 0;
        if (Refuses || version != expectedRowVersion)
        {
            return Task.FromResult(false);
        }

        Stored[document.Id] = new StoredGlossary(document, version + 1);
        Writes++;
        return Task.FromResult(true);
    }

    public GlossaryProvider Provider() => new(this, new Events(), NullLogger<GlossaryProvider>.Instance, TimeProvider.System);

    private sealed class Events : IEventBus, IDisposable
    {
        public event Action? ConnectionRestored { add { } remove { } }

        public Task PublishAsync<T>(string channel, T message, CancellationToken ct = default) => Task.CompletedTask;

        public IDisposable Subscribe<T>(string channel, Func<T, Task> handler) => this;

        public Task<long> IncrementCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(1L);

        public Task<long> GetCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(0L);

        public void Dispose()
        {
        }
    }
}
