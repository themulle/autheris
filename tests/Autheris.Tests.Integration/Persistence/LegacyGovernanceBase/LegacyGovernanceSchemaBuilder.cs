namespace Autheris.Tests.Integration.Persistence.LegacyGovernanceBase;

using System;
using System.Data.Common;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence.Migrations;
using Microsoft.Data.SqlClient;
using Npgsql;

/// <summary>
/// Builds a database exactly as the retired governance base did: the legacy 0001 baseline DDL, then the legacy steps 0002..N parsed from the
/// embedded <c>legacy-governance.&lt;engine&gt;/</c> fixture, each in its own transaction like the former runner. Optionally writes the legacy
/// history rows (name <c>baseline_governance_schema</c> and the legacy identity checksum for row 1, the legacy step names and checksums above).
/// </summary>
internal static class LegacyGovernanceSchemaBuilder
{
    internal const int LastLegacyVersion = 60;

    private const string PostgreSqlHistoryDdl =
        "CREATE TABLE IF NOT EXISTS autheris_schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at TEXT NOT NULL, applied_by TEXT NOT NULL)";

    private const string SqlServerHistoryDdl =
        "IF OBJECT_ID(N'dbo.autheris_schema_migrations', N'U') IS NULL CREATE TABLE dbo.autheris_schema_migrations (version INT NOT NULL PRIMARY KEY, name NVARCHAR(256) NOT NULL, checksum NVARCHAR(128) NOT NULL, applied_at NVARCHAR(64) NOT NULL, applied_by NVARCHAR(256) NOT NULL)";

    /// <summary>The legacy step fixture of an engine (0002..0060), parsed from the embedded resources.</summary>
    internal static System.Collections.Generic.IReadOnlyList<SqlMigrationStep> LoadLegacySteps(string engine)
    {
        var assembly = typeof(LegacyGovernanceSchemaBuilder).Assembly;
        var folder = "legacy-governance." + engine + "/";
        var resources = assembly.GetManifestResourceNames()
            .Select(n => (Manifest: n, Normalized: n.Replace('\\', '/')))
            .Where(x => x.Normalized.StartsWith(folder, StringComparison.Ordinal))
            .ToDictionary(x => x.Normalized[folder.Length..], x => x.Manifest, StringComparer.Ordinal);

        // The fixture also carries the legacy v0001 shape snapshot, which is not a step file.
        var files = resources.Keys.Where(f => f.Length > 4 && char.IsDigit(f[0])).ToArray();
        if (files.Length == 0)
        {
            throw new InvalidOperationException("The legacy governance fixture for '" + engine + "' is not embedded (fail closed).");
        }

        return SqlMigrationStep.Load(
            engine,
            files,
            file =>
            {
                using var stream = assembly.GetManifestResourceStream(resources[file])
                    ?? throw new InvalidOperationException("Missing legacy fixture resource " + file);
                using var reader = new StreamReader(stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
                return reader.ReadToEnd();
            },
            requireCompatibility: false);
    }

    /// <summary>The legacy identity checksum of history row 1 (the retired base).</summary>
    internal static string LegacyBaseChecksum(string engine) => MigrationStep.ComputeChecksum(engine + ":0001:baseline_governance_schema:v1");

    /// <summary>Builds the legacy schema up to <paramref name="upToVersion"/> (1 = baseline only, 60 = everything); optionally with the legacy history rows.</summary>
    internal static async Task BuildAsync(string engine, string connectionString, int upToVersion = LastLegacyVersion, bool writeHistory = true, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(upToVersion, 1);
        var steps = LoadLegacySteps(engine).Where(s => s.Version <= upToVersion).OrderBy(s => s.Version).ToArray();
        await using var conn = OpenConnection(engine, connectionString);
        await conn.OpenAsync(ct);

        if (conn is NpgsqlConnection pg)
        {
            LegacyPostgreSqlBaselineSchema.Apply(pg, null);
        }
        else
        {
            LegacySqlServerBaselineSchema.Apply((SqlConnection)conn);
        }

        if (writeHistory)
        {
            await ExecAsync(conn, null, engine == "postgresql" ? PostgreSqlHistoryDdl : SqlServerHistoryDdl, ct);
            await InsertHistoryAsync(engine, conn, 1, GovernanceBaseStep.LegacyBaseName, LegacyBaseChecksum(engine), ct);
        }

        foreach (var step in steps)
        {
            await using (var tx = await conn.BeginTransactionAsync(ct))
            {
                await step.ToMigrationStep().Apply(new MigrationContext(conn, tx, null, ct));
                if (writeHistory)
                {
                    await InsertHistoryAsync(engine, conn, step.Version, step.Name, step.Checksum, ct, tx);
                }

                await tx.CommitAsync(ct);
            }
        }
    }

    private static DbConnection OpenConnection(string engine, string connectionString) => engine switch
    {
        "postgresql" => new NpgsqlConnection(connectionString),
        "sqlserver" => new SqlConnection(connectionString),
        _ => throw new ArgumentOutOfRangeException(nameof(engine), engine, null)
    };

    private static async Task ExecAsync(DbConnection conn, DbTransaction? tx, string sql, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task InsertHistoryAsync(string engine, DbConnection conn, int version, string name, string checksum, CancellationToken ct, DbTransaction? tx = null)
    {
        var table = engine == "postgresql" ? "autheris_schema_migrations" : "dbo.autheris_schema_migrations";
        var appliedAt = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        var sql = $"INSERT INTO {table} (version, name, checksum, applied_at, applied_by) VALUES ({version.ToString(CultureInfo.InvariantCulture)}, '{name}', '{checksum}', '{appliedAt}', 'legacy-fixture')";
        await ExecAsync(conn, tx, sql, ct);
    }
}
