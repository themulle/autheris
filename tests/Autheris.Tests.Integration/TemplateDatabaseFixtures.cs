namespace Autheris.Tests.Integration;

using System.Threading.Tasks;
using Npgsql;
using Xunit;

/// <summary>
/// Class fixture that prepares one PostgreSQL template database on first use (for example a migrated and initialized schema) and
/// hands every test its own copy (<c>CREATE DATABASE ... TEMPLATE</c>), so the preparation runs once per class instead of once per
/// test. The template is dropped with the fixture. A failed preparation is not cached; the database is then unavailable (or fails
/// the run when it requires its databases) exactly like <see cref="PostgreSqlTestDatabase.CreateAsync"/>. xUnit runs the tests of a
/// class one at a time, so the fixture needs no locking.
/// </summary>
public abstract class PostgreSqlTemplateFixture : IAsyncLifetime
{
    private string? _server;
    private string? _template;

    /// <summary>Fills the template from its connection string; must not keep connections open (a copy needs a template without sessions).</summary>
    protected abstract Task PrepareAsync(string connectionString);

    /// <summary>A fresh database with the template's schema and rows.</summary>
    public Task<PostgreSqlTestDatabase> CreateDatabaseAsync() =>
        PostgreSqlTestDatabase.CreateCoreAsync(async (server, name) =>
        {
            var template = await GetTemplateAsync(server);
            await PostgreSqlTestDatabase.ExecuteAsync(server, $"CREATE DATABASE \"{name}\" TEMPLATE \"{template}\"");
        });

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        if (_template is not null)
        {
            await PostgreSqlTestDatabase.DropDatabaseAsync(_server!, _template);
        }
    }

    private async Task<string> GetTemplateAsync(string server)
    {
        if (_template is not null)
        {
            return _template;
        }

        var template = "autheris_tmpl_" + System.Guid.NewGuid().ToString("N");
        await PostgreSqlTestDatabase.ExecuteAsync(server, $"CREATE DATABASE \"{template}\"");
        var connectionString = new NpgsqlConnectionStringBuilder(server) { Database = template }.ConnectionString;
        try
        {
            await PrepareAsync(connectionString);
        }
        catch
        {
            NpgsqlConnection.ClearPool(new NpgsqlConnection(connectionString));
            await PostgreSqlTestDatabase.DropDatabaseAsync(server, template);
            throw;
        }

        NpgsqlConnection.ClearPool(new NpgsqlConnection(connectionString));
        _server = server;
        _template = template;
        return template;
    }
}

/// <summary>
/// Class fixture that prepares one SQL Server database on first use (for example a migrated and initialized schema), keeps it as a
/// backup (<see cref="SqlServerBackupTemplate"/>) and hands every test its own restore, so the preparation runs once per class instead
/// of once per test. The backup is deleted with the fixture. A failed preparation is not cached; the database is then unavailable (or
/// fails the run when it requires its databases) exactly like <see cref="SqlServerTestDatabase.CreateAsync()"/>. xUnit runs the tests
/// of a class one at a time, so the fixture needs no locking.
/// </summary>
public abstract class SqlServerTemplateFixture : IAsyncLifetime
{
    private SqlServerBackupTemplate? _template;

    /// <summary>Fills the template from its connection string; must not keep connections open.</summary>
    protected abstract Task PrepareAsync(string connectionString);

    /// <summary>A fresh database with the template's schema and rows.</summary>
    public Task<SqlServerTestDatabase> CreateDatabaseAsync() =>
        SqlServerTestDatabase.CreateCoreAsync(
            System.Environment.GetEnvironmentVariable("AUTHERIS_TEST_MSSQL"),
            ContainerStartup.IsRequired(),
            async (server, name) =>
            {
                var template = await GetTemplateAsync(server);
                await template.RestoreAsync(name);
            });

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        if (_template is not null)
        {
            await _template.DeleteAsync();
        }
    }

    private async Task<SqlServerBackupTemplate> GetTemplateAsync(string server)
    {
        return _template ??= await SqlServerBackupTemplate.CaptureAsync(
            server, "autheris_gov_tmpl_" + System.Guid.NewGuid().ToString("N"), PrepareAsync);
    }
}
