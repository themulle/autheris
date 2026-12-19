namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.Data.SqlClient;

/// <summary>
/// A prepared SQL Server database kept as a <c>COPY_ONLY</c> backup on its server, so tests can restore fresh, independent copies of
/// it instead of preparing (for example migrating) every database again. SQL Server has no <c>CREATE DATABASE ... TEMPLATE</c>; a
/// restore yields the same schema and rows as the prepared database. The backup file is deleted at process exit (best effort).
/// </summary>
internal sealed class SqlServerBackupTemplate
{
    private readonly string _adminConnectionString;
    private readonly string _backupFile;
    private readonly string _dataDirectory;
    private readonly string _logDirectory;
    private readonly IReadOnlyList<(string LogicalName, bool IsLog)> _files;

    private SqlServerBackupTemplate(
        string adminConnectionString,
        string backupFile,
        string dataDirectory,
        string logDirectory,
        IReadOnlyList<(string LogicalName, bool IsLog)> files)
    {
        _adminConnectionString = adminConnectionString;
        _backupFile = backupFile;
        _dataDirectory = dataDirectory;
        _logDirectory = logDirectory;
        _files = files;
    }

    /// <summary>
    /// Creates <paramref name="templateName"/>, lets <paramref name="prepare"/> fill it (it receives the database's connection string
    /// and must not keep connections open), backs it up and drops it again.
    /// </summary>
    public static async Task<SqlServerBackupTemplate> CaptureAsync(string adminConnectionString, string templateName, Func<string, Task> prepare)
    {
        await using (var conn = new SqlConnection(adminConnectionString))
        {
            await conn.OpenAsync().ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = $"CREATE DATABASE [{templateName}]";
            await cmd.ExecuteNonQueryAsync().ConfigureAwait(false);
        }

        try
        {
            var templateConnectionString = new SqlConnectionStringBuilder(adminConnectionString)
            {
                InitialCatalog = templateName,
                TrustServerCertificate = true
            }.ConnectionString;
            await prepare(templateConnectionString).ConfigureAwait(false);
            SqlConnection.ClearPool(new SqlConnection(templateConnectionString));

            await using var conn = new SqlConnection(adminConnectionString);
            await conn.OpenAsync().ConfigureAwait(false);

            string dataDirectory;
            string logDirectory;
            string backupDirectory;
            await using (var paths = conn.CreateCommand())
            {
                paths.CommandText =
                    "SELECT CONVERT(nvarchar(4000), SERVERPROPERTY('InstanceDefaultDataPath')), " +
                    "CONVERT(nvarchar(4000), SERVERPROPERTY('InstanceDefaultLogPath')), " +
                    "CONVERT(nvarchar(4000), SERVERPROPERTY('InstanceDefaultBackupPath'))";
                await using var reader = await paths.ExecuteReaderAsync().ConfigureAwait(false);
                await reader.ReadAsync().ConfigureAwait(false);
                dataDirectory = reader.GetString(0);
                logDirectory = reader.IsDBNull(1) ? dataDirectory : reader.GetString(1);
                backupDirectory = reader.IsDBNull(2) ? dataDirectory : reader.GetString(2);
            }

            var files = new List<(string LogicalName, bool IsLog)>();
            await using (var fileList = conn.CreateCommand())
            {
                fileList.CommandText = $"SELECT name, type FROM [{templateName}].sys.database_files ORDER BY file_id";
                await using var reader = await fileList.ExecuteReaderAsync().ConfigureAwait(false);
                while (await reader.ReadAsync().ConfigureAwait(false))
                {
                    files.Add((reader.GetString(0), reader.GetByte(1) == 1));
                }
            }

            var backupFile = InDirectory(backupDirectory, templateName + ".bak");
            await using (var backup = conn.CreateCommand())
            {
                backup.CommandTimeout = 300;
                backup.CommandText = $"BACKUP DATABASE [{templateName}] TO DISK = N'{Quote(backupFile)}' WITH INIT, COPY_ONLY";
                await backup.ExecuteNonQueryAsync().ConfigureAwait(false);
            }

            AppDomain.CurrentDomain.ProcessExit += (_, _) => DeleteBackupFile(adminConnectionString, backupFile);
            return new SqlServerBackupTemplate(adminConnectionString, backupFile, dataDirectory, logDirectory, files);
        }
        finally
        {
            try
            {
                await DropDatabaseAsync(adminConnectionString, templateName).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort cleanup: only the backup is needed once it exists.
            }
        }
    }

    /// <summary>Restores the backup as the new database <paramref name="dbName"/> with its own data and log files.</summary>
    public async Task RestoreAsync(string dbName)
    {
        var moves = new List<string>(_files.Count);
        for (var i = 0; i < _files.Count; i++)
        {
            var (logicalName, isLog) = _files[i];
            var physical = isLog
                ? InDirectory(_logDirectory, $"{dbName}_{i}.ldf")
                : InDirectory(_dataDirectory, $"{dbName}_{i}.mdf");
            moves.Add($"MOVE N'{Quote(logicalName)}' TO N'{Quote(physical)}'");
        }

        await using var conn = new SqlConnection(_adminConnectionString);
        await conn.OpenAsync().ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandTimeout = 300;
        cmd.CommandText = $"RESTORE DATABASE [{dbName}] FROM DISK = N'{Quote(_backupFile)}' WITH {string.Join(", ", moves)}, RECOVERY";
        await cmd.ExecuteNonQueryAsync().ConfigureAwait(false);
    }

    /// <summary>Deletes the backup file now (best effort) for an owner that outlives no further restores.</summary>
    public Task DeleteAsync() => Task.Run(() => DeleteBackupFile(_adminConnectionString, _backupFile));

    /// <summary>Drops <paramref name="dbName"/> if it exists, closing its open connections first.</summary>
    public static async Task DropDatabaseAsync(string adminConnectionString, string dbName)
    {
        await using var conn = new SqlConnection(adminConnectionString);
        await conn.OpenAsync().ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"IF DB_ID(N'{dbName}') IS NOT NULL BEGIN ALTER DATABASE [{dbName}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{dbName}]; END";
        await cmd.ExecuteNonQueryAsync().ConfigureAwait(false);
    }

    private static void DeleteBackupFile(string adminConnectionString, string backupFile)
    {
        // Best effort at process exit: an ephemeral container takes the file with it; a reused container or an external server
        // would otherwise keep one small backup per test process.
        try
        {
            var builder = new SqlConnectionStringBuilder(adminConnectionString) { ConnectTimeout = 5 };
            using var conn = new SqlConnection(builder.ConnectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandTimeout = 5;
            cmd.CommandText = $"EXEC master.sys.xp_delete_files N'{Quote(backupFile)}'";
            cmd.ExecuteNonQuery();
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static string InDirectory(string directory, string fileName)
    {
        var separator = directory.Contains('\\') && !directory.Contains('/') ? '\\' : '/';
        return directory.EndsWith('/') || directory.EndsWith('\\') ? directory + fileName : directory + separator + fileName;
    }

    private static string Quote(string literal) => literal.Replace("'", "''", StringComparison.Ordinal);
}
