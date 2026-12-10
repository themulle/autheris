using System.Collections;
using System.Collections.ObjectModel;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// Delegating reader of a SQL Server source command: a failure while rows are fetched (a timeout, a cancelled command, a broken
/// transport) is reported to the connection's <see cref="SqlServerConnectionRecovery"/> before it is rethrown unchanged. Every member
/// forwards to the driver reader; nothing is buffered.
/// </summary>
[SuppressMessage("Design", "CA1010", Justification = "Thin delegating wrapper.")]
internal sealed class FailureObservingDataReader(DbDataReader inner, MetadataGuardedConnection connection) : DbDataReader, IDbColumnSchemaGenerator
{
    private bool _innerDisposed;

    public override object this[int ordinal] => inner[ordinal];

    public override object this[string name] => inner[name];

    public override int Depth => inner.Depth;

    public override int FieldCount => inner.FieldCount;

    public override bool HasRows => inner.HasRows;

    public override bool IsClosed => inner.IsClosed;

    public override int RecordsAffected => inner.RecordsAffected;

    public override int VisibleFieldCount => inner.VisibleFieldCount;

    public override bool GetBoolean(int ordinal) => inner.GetBoolean(ordinal);

    public override byte GetByte(int ordinal) => inner.GetByte(ordinal);

    public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length)
    {
        try
        {
            return inner.GetBytes(ordinal, dataOffset, buffer, bufferOffset, length);
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    public override char GetChar(int ordinal) => inner.GetChar(ordinal);

    public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length)
    {
        try
        {
            return inner.GetChars(ordinal, dataOffset, buffer, bufferOffset, length);
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    public override string GetDataTypeName(int ordinal) => inner.GetDataTypeName(ordinal);

    public override DateTime GetDateTime(int ordinal) => inner.GetDateTime(ordinal);

    public override decimal GetDecimal(int ordinal) => inner.GetDecimal(ordinal);

    public override double GetDouble(int ordinal) => inner.GetDouble(ordinal);

    public override IEnumerator GetEnumerator() => inner.GetEnumerator();

    public override Type GetFieldType(int ordinal) => inner.GetFieldType(ordinal);

    public override float GetFloat(int ordinal) => inner.GetFloat(ordinal);

    public override Guid GetGuid(int ordinal) => inner.GetGuid(ordinal);

    public override short GetInt16(int ordinal) => inner.GetInt16(ordinal);

    public override int GetInt32(int ordinal) => inner.GetInt32(ordinal);

    public override long GetInt64(int ordinal) => inner.GetInt64(ordinal);

    public override string GetName(int ordinal) => inner.GetName(ordinal);

    public override int GetOrdinal(string name) => inner.GetOrdinal(name);

    public override string GetString(int ordinal) => inner.GetString(ordinal);

    public override object GetValue(int ordinal) => inner.GetValue(ordinal);

    public override int GetValues(object[] values) => inner.GetValues(values);

    public override bool IsDBNull(int ordinal) => inner.IsDBNull(ordinal);

    public override T GetFieldValue<T>(int ordinal) => inner.GetFieldValue<T>(ordinal);

    public override Type GetProviderSpecificFieldType(int ordinal) => inner.GetProviderSpecificFieldType(ordinal);

    public override object GetProviderSpecificValue(int ordinal) => inner.GetProviderSpecificValue(ordinal);

    public override int GetProviderSpecificValues(object[] values) => inner.GetProviderSpecificValues(values);

    public override Stream GetStream(int ordinal) => inner.GetStream(ordinal);

    public override TextReader GetTextReader(int ordinal) => inner.GetTextReader(ordinal);

    public override DataTable? GetSchemaTable() => inner.GetSchemaTable();

    public override Task<DataTable?> GetSchemaTableAsync(CancellationToken cancellationToken = default) => inner.GetSchemaTableAsync(cancellationToken);

    public override Task<ReadOnlyCollection<DbColumn>> GetColumnSchemaAsync(CancellationToken cancellationToken = default) =>
        inner.GetColumnSchemaAsync(cancellationToken);

    public ReadOnlyCollection<DbColumn> GetColumnSchema() =>
        inner.CanGetColumnSchema() ? inner.GetColumnSchema() : throw new NotSupportedException();

    public override bool Read()
    {
        try
        {
            return inner.Read();
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    public override async Task<bool> ReadAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await inner.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    public override bool NextResult()
    {
        try
        {
            return inner.NextResult();
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    public override async Task<bool> NextResultAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await inner.NextResultAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    public override async Task<T> GetFieldValueAsync<T>(int ordinal, CancellationToken cancellationToken)
    {
        try
        {
            return await inner.GetFieldValueAsync<T>(ordinal, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    public override async Task<bool> IsDBNullAsync(int ordinal, CancellationToken cancellationToken)
    {
        try
        {
            return await inner.IsDBNullAsync(ordinal, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    public override void Close()
    {
        try
        {
            inner.Close();
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    public override async Task CloseAsync()
    {
        try
        {
            await inner.CloseAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_innerDisposed)
        {
            _innerDisposed = true;
            try
            {
                inner.Dispose();
            }
            catch (Exception ex)
            {
                connection.ObserveFailure(ex);
                throw;
            }
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        try
        {
            _innerDisposed = true;
            await inner.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            connection.ObserveFailure(ex);
            throw;
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }
}
