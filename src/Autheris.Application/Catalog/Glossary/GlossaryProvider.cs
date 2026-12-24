namespace Autheris.Application.Catalog.Glossary;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// The glossary of this replica. It follows the glossary generation like the catalog follows its version: compared at most once per poll interval and, with
/// an event bus (<see cref="Follow"/>), at once after a change event. A glossary that cannot be read leaves the last one in place; terms are information and never decide access.
/// </summary>
public sealed class GlossaryProvider : IDisposable
{
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan RefreshTimeout = TimeSpan.FromSeconds(10);

    private readonly IGlossaryStore _store;
    private readonly ILogger<GlossaryProvider> _logger;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _refresh = new(1, 1);
    private readonly Lock _attachLock = new();
    private IEventBus? _events;
    private IDisposable? _subscription;
    private CatalogGlossary _current = CatalogGlossary.Empty;
    private (CatalogSnapshot Source, CatalogGlossary Glossary, CatalogSnapshot Result)? _attached;
    private long _nextCheck = long.MinValue;
    private int _invalidated = 1;

    public GlossaryProvider(IGlossaryStore store, ILogger<GlossaryProvider> logger, TimeProvider time)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = time ?? throw new ArgumentNullException(nameof(time));
    }

    /// <summary>
    /// Announces changes of this replica on <paramref name="events"/> and follows the ones of the others at once. Without it every replica follows by
    /// polling. Called once, before the provider is used.
    /// </summary>
    public GlossaryProvider Follow(IEventBus events)
    {
        ArgumentNullException.ThrowIfNull(events);
        _events = events;
        _subscription = events.Subscribe<object>(CatalogSearchWarmupService.CatalogVisibilityChangedEventChannel, _ =>
        {
            Invalidate();
            return Task.CompletedTask;
        });
        return this;
    }

    public async ValueTask<CatalogGlossary> GetAsync(CancellationToken ct = default)
    {
        if (IsCurrent())
        {
            return Volatile.Read(ref _current);
        }

        await _refresh.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!IsCurrent())
            {
                await RefreshAsync(ct).ConfigureAwait(false);
            }

            return Volatile.Read(ref _current);
        }
        finally
        {
            _refresh.Release();
        }
    }

    /// <summary>The snapshot with the glossary bindings attached to its tables; built once per snapshot and glossary.</summary>
    public async ValueTask<CatalogSnapshot> AttachAsync(CatalogSnapshot snapshot, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var glossary = await GetAsync(ct).ConfigureAwait(false);
        lock (_attachLock)
        {
            if (_attached is { } known && ReferenceEquals(known.Source, snapshot) && ReferenceEquals(known.Glossary, glossary))
            {
                return known.Result;
            }

            var result = snapshot.WithTables(glossary.Attach(snapshot.Tables));
            _attached = (snapshot, glossary, result);
            return result;
        }
    }

    /// <summary>Replaces a glossary and tells every replica to read it and to rebuild its search index.</summary>
    public async Task<bool> ReplaceAsync(GlossaryDocument document, long expectedRowVersion, string updatedBy, CancellationToken ct = default)
    {
        if (!await _store.ReplaceAsync(document, expectedRowVersion, updatedBy, _time.GetUtcNow(), ct).ConfigureAwait(false))
        {
            return false;
        }

        Invalidate();
        if (_events is null)
        {
            return true;
        }

#pragma warning disable CA1031 // The write is committed. A lost event only delays the other replicas until their next poll.
        try
        {
            await _events.PublishAsync(CatalogSearchWarmupService.CatalogVisibilityChangedEventChannel, document.Id, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning("The glossary change event was not published ({ExceptionType}); replicas follow by polling.", ex.GetType().Name);
        }
#pragma warning restore CA1031

        return true;
    }

    public void Dispose()
    {
        _subscription?.Dispose();
        _refresh.Dispose();
    }

    private void Invalidate() => Volatile.Write(ref _invalidated, 1);

    private bool IsCurrent() => Volatile.Read(ref _invalidated) == 0 && _time.GetTimestamp() < Volatile.Read(ref _nextCheck);

    private async Task RefreshAsync(CancellationToken ct)
    {
        // Cleared before the read: a change that lands during it makes the next read compare again.
        Volatile.Write(ref _invalidated, 0);
        var wait = PollInterval;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(RefreshTimeout);
#pragma warning disable CA1031 // Any failure keeps the last glossary.
        try
        {
            if (await _store.GetGenerationAsync(timeout.Token).ConfigureAwait(false) != _current.Generation)
            {
                var loaded = await _store.LoadAllAsync(timeout.Token).ConfigureAwait(false);
                Volatile.Write(ref _current, new CatalogGlossary(loaded.Generation, loaded.Glossaries.SelectMany(g => g.Document.Concepts)));
            }
        }
        catch (Exception ex)
        {
            if (ct.IsCancellationRequested)
            {
                Invalidate();
                throw;
            }

            wait = RetryInterval;
            _logger.LogWarning("The glossary could not be read ({ExceptionType}); the last one stays in use.", ex.GetType().Name);
        }
#pragma warning restore CA1031

        Volatile.Write(ref _nextCheck, _time.GetTimestamp() + (long)(wait.TotalSeconds * _time.TimestampFrequency));
    }
}
