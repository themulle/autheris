namespace Autheris.Tests.Common;

using System.Collections.Concurrent;
using Autheris.Infrastructure.Security;

/// <summary>Atomic in-memory <see cref="IDatasourceSecretStore"/> that records calls and can inject faults, shared by provider instances to model restarts and replicas.</summary>
public sealed class InMemoryDatasourceSecretStore : IDatasourceSecretStore
{
    private readonly ConcurrentDictionary<string, DatasourceSecretRecord> _rows = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<DatasourceSecretRecord> _writes = new();
    private int _findCalls;
    private int _insertCalls;

    public IReadOnlyDictionary<string, DatasourceSecretRecord> Rows => _rows;

    public IReadOnlyCollection<DatasourceSecretRecord> Writes => _writes;

    public int FindCalls => Volatile.Read(ref _findCalls);

    public int InsertCalls => Volatile.Read(ref _insertCalls);

    public int TotalCalls => FindCalls + InsertCalls;

    public Exception? FindFault { get; set; }

    public Exception? InsertFault { get; set; }

    public DatasourceSecretRecord? Find(string normalizedRef)
    {
        Interlocked.Increment(ref _findCalls);
        if (FindFault is not null)
        {
            throw FindFault;
        }

        return _rows.TryGetValue(normalizedRef, out var row) ? row : null;
    }

    public bool TryInsert(DatasourceSecretRecord record)
    {
        Interlocked.Increment(ref _insertCalls);
        if (InsertFault is not null)
        {
            throw InsertFault;
        }

        if (!_rows.TryAdd(record.SecretRef, record))
        {
            return false;
        }

        _writes.Enqueue(record);
        return true;
    }

    public bool TryReplace(DatasourceSecretRecord record, byte[] expectedCiphertext)
    {
        Interlocked.Increment(ref _insertCalls);
        if (InsertFault is not null)
        {
            throw InsertFault;
        }

        if (!_rows.TryGetValue(record.SecretRef, out var current) || !current.Ciphertext.AsSpan().SequenceEqual(expectedCiphertext) ||
            !_rows.TryUpdate(record.SecretRef, record, current))
        {
            return false;
        }

        _writes.Enqueue(record);
        return true;
    }

    /// <summary>Replaces a row without going through <see cref="TryInsert"/>, to model tampering or a copied row.</summary>
    public void Put(string key, DatasourceSecretRecord record) => _rows[key] = record;
}
