namespace Autheris.Tests.Integration;

using System;
using System.Threading.Tasks;
using Npgsql;

/// <summary>
/// A fresh PostgreSQL database on the shared test server (<see cref="SharedDatabaseServers"/>). Tables, schemas, extensions,
/// collations and advisory locks are database-scoped, so each consumer is isolated as with its own container.
/// <see cref="IsAvailable"/> is false when Docker is missing; the tests then return early, unless the run requires its databases
/// (<see cref="ContainerStartup"/>), which fails the startup instead.
/// </summary>
public sealed class PostgreSqlTestDatabase : IAsyncDisposable
{
    private string? _server;
    private string? _name;

    public bool IsAvailable { get; private set; }
    public string ConnectionString { get; private set; } = string.Empty;

    public static Task<PostgreSqlTestDatabase> CreateAsync() =>
        CreateCoreAsync(static (admin, name) => ExecuteAsync(admin, $"CREATE DATABASE \"{name}\""));

    /// <summary>
    /// Creates the database object for <paramref name="createDatabase"/> (server connection string, database name) on the shared
    /// server. A failure marks it unavailable or, when the run requires its databases, fails the startup (<see cref="ContainerStartup"/>).
    /// </summary>
    internal static async Task<PostgreSqlTestDatabase> CreateCoreAsync(Func<string, string, Task> createDatabase)
    {
        var db = new PostgreSqlTestDatabase();
        try
        {
            db._server = await SharedDatabaseServers.PostgreSqlServerAsync();
            db._name = "autheris_" + Guid.NewGuid().ToString("N");
            await createDatabase(db._server, db._name);
            db.ConnectionString = new NpgsqlConnectionStringBuilder(db._server) { Database = db._name }.ConnectionString;
            db.IsAvailable = true;
        }
        catch (Exception ex)
        {
            db.IsAvailable = false; // no Docker on this machine
            ContainerStartup.FailIfRequired(ex, "The PostgreSQL test database");
        }

        return db;
    }

    internal static async Task ExecuteAsync(string server, string sql)
    {
        await using var admin = new NpgsqlConnection(server);
        await admin.OpenAsync();
        await using var cmd = admin.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }

    /// <summary>Best effort: a leftover database only costs space on the shared server, which is removed at process exit anyway.</summary>
    internal static async Task DropDatabaseAsync(string server, string name)
    {
        try
        {
            await ExecuteAsync(server, $"DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)");
        }
        catch (Exception)
        {
            // Best effort.
        }
    }

    /// <summary>Drops the database so idle pooled connections do not exhaust the shared server's connection limit.</summary>
    public async ValueTask DisposeAsync()
    {
        if (!IsAvailable)
        {
            return;
        }

        NpgsqlConnection.ClearPool(new NpgsqlConnection(ConnectionString));
        await DropDatabaseAsync(_server!, _name!);
    }
}
