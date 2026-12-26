using System.Globalization;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Autheris.Infrastructure.Persistence.Migrations.Shape;

namespace Autheris.Infrastructure.Persistence.Migrations;

/// <summary>
/// A governance migration step from version 2 on (version 1 is the embedded base, <see cref="GovernanceBaseStep"/>): embedded SQL (<c>Steps/&lt;engine&gt;/NNNN_name.sql</c>) plus its shape delta
/// (<c>NNNN_name.shape.json</c>), plan D-2. The text is normalised once (BOM stripped, CRLF to LF); the checksum covers exactly that
/// string and the batches executed are cut from the same string, so hash and execution cannot diverge (I388-SC-01).
/// Header lines: <c>-- guard: SELECT ...</c> (1 = already applied, statements skipped), <c>-- phase3: ID</c> and
/// <c>-- online-index: name</c> (an online index step: one index build that runs without a transaction, see <see cref="StepSqlLint"/>).
/// <c>-- min-compatible-version: NNNN (reason)</c> states the oldest schema version whose build may keep serving next to the step. A step that
/// brings a rule older builds would not enforce, or that changes or removes something they use, names itself. Any other step (tables and columns
/// that older builds do not read) repeats the value of the step before it, not the number of that step: a replica compares its version with the
/// highest value of all steps it does not know, so the number of the previous step would refuse every replica that is two steps behind.
/// The header is mandatory after step <see cref="LastStepWithoutCompatibilityHeader"/>.
/// </summary>
internal sealed partial class SqlMigrationStep
{
    internal const string ResourcePrefix = "governance-step.";
    private const string BatchMarker = "-- batch";

    /// <summary>Steps up to this version were written before the header existed; their files are immutable.</summary>
    internal const int LastStepWithoutCompatibilityHeader = 12;

    /// <summary>
    /// What the header would say for the steps written before it existed. 0008 brings the origin of clear columns, which decides whether a later
    /// mask applies: an older build ignores it. 0009 to 0012 add tables and columns that a build without them does not read; data contracts (0009)
    /// affect no read. Earlier steps state nothing.
    /// </summary>
    private static readonly Dictionary<int, (int Version, string Reason)> StatedCompatibility = new()
    {
        [8] = (8, "older builds ignore the origin of a clear column and show a column that a later mask covers"),
        [9] = (8, AddsOnly), [10] = (8, AddsOnly), [11] = (8, AddsOnly), [12] = (8, AddsOnly)
    };

    private const string AddsOnly = "adds tables and columns that older builds do not read";

    /// <summary><see cref="Exception.Data"/> key that carries the 1-based number of the batch that failed.</summary>
    internal const string FailedBatchDataKey = "autheris.migration.failed-batch";

    /// <summary><see cref="Exception.Data"/> key that carries the first <see cref="StatementPrefixLength"/> characters of the failing statement.</summary>
    internal const string FailedStatementDataKey = "autheris.migration.failed-statement";

    /// <summary><see cref="Exception.Data"/> key that names the phase of the step that failed (for example <c>apply</c> or <c>shape-verify</c>).</summary>
    internal const string FailedPhaseDataKey = "autheris.migration.failed-phase";

    /// <summary>Length of the statement prefix reported on a failure; migration and catalog statements are static text with bound parameters, so no value can be in it.</summary>
    internal const int StatementPrefixLength = 200;

    /// <summary>Records the statement prefix on a provider failure (the first, innermost statement wins) so the failure report can name it.</summary>
    internal static void AnnotateStatement(Exception failure, string? sql)
    {
        if (sql is null || failure.Data.Contains(FailedStatementDataKey))
        {
            return;
        }

        var prefix = sql.AsSpan().Trim();
        failure.Data[FailedStatementDataKey] = SanitizeStatement(prefix.Length > StatementPrefixLength ? prefix[..StatementPrefixLength] : prefix);
    }

    private static string SanitizeStatement(ReadOnlySpan<char> text)
    {
        var buffer = text.ToArray();
        for (var i = 0; i < buffer.Length; i++)
        {
            if (char.IsControl(buffer[i]))
            {
                buffer[i] = ' ';
            }
        }

        return new string(buffer);
    }

    private SqlMigrationStep(
        string engine, int version, string name, string sql, string checksum, string? guardSql, string? phase3Marker, string? onlineIndex,
        IReadOnlyList<string> batches, GovernanceSchemaShapeDelta shapeDelta, (int Version, string Reason)? compatibility)
    {
        MinCompatibleVersion = compatibility?.Version;
        CompatibilityReason = compatibility?.Reason;
        Engine = engine;
        Version = version;
        Name = name;
        Sql = sql;
        Checksum = checksum;
        GuardSql = guardSql;
        Phase3Marker = phase3Marker;
        OnlineIndex = onlineIndex;
        Batches = batches;
        ShapeDelta = shapeDelta;
    }

    public string Engine { get; }

    public int Version { get; }

    public string Name { get; }

    /// <summary>The normalised text that is hashed and executed.</summary>
    public string Sql { get; }

    public string Checksum { get; }

    public string? GuardSql { get; }

    public string? Phase3Marker { get; }

    /// <summary>The index name of an online index step (header <c>-- online-index:</c>); such a step runs without a transaction.</summary>
    public string? OnlineIndex { get; }

    public IReadOnlyList<string> Batches { get; }

    /// <summary>See <see cref="MigrationStep.MinCompatibleVersion"/>.</summary>
    public int? MinCompatibleVersion { get; }

    /// <summary>See <see cref="MigrationStep.CompatibilityReason"/>.</summary>
    public string? CompatibilityReason { get; }

    public GovernanceSchemaShapeDelta ShapeDelta { get; }

    /// <summary>BOM stripped, CRLF and lone CR to LF; nothing else (I388-SC-01).</summary>
    public static string Normalize(string raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        return raw.TrimStart('﻿').Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
    }

    /// <summary><c>SHA-256("&lt;engine&gt;:&lt;NNNN&gt;:&lt;name&gt;:" + normalised text)</c>, lower-case hex.</summary>
    public static string ComputeChecksum(string engine, int version, string name, string normalizedSql) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
            string.Create(CultureInfo.InvariantCulture, $"{engine}:{version:D4}:{name}:") + normalizedSql)));

    /// <summary>Cuts normalised SQL at <c>-- batch</c> marker lines; each part is trimmed and empty parts are dropped.</summary>
    internal static string[] SplitBatches(string normalizedSql)
    {
        ArgumentNullException.ThrowIfNull(normalizedSql);
        return normalizedSql.Split('\n').Aggregate(
            new List<StringBuilder> { new() },
            (list, line) =>
            {
                if (line.Trim().Equals(BatchMarker, StringComparison.OrdinalIgnoreCase))
                {
                    list.Add(new StringBuilder());
                }
                else
                {
                    // '\n', not AppendLine: Environment.NewLine is CRLF on Windows and would change the executed text.
                    list[^1].Append(line).Append('\n');
                }

                return list;
            }).Select(b => b.ToString().Trim()).Where(b => b.Length > 0).ToArray();
    }

    public static SqlMigrationStep Parse(string engine, int version, string name, string rawSql, string shapeDeltaJson, bool requireCompatibility = true)
    {
        ArgumentException.ThrowIfNullOrEmpty(engine);
        ArgumentNullException.ThrowIfNull(rawSql);
        ArgumentNullException.ThrowIfNull(shapeDeltaJson);
        if (version < 2)
        {
            throw new InvalidOperationException("File-based governance migration steps start at version 2; the baseline is frozen (fail closed).");
        }

        var sql = Normalize(rawSql);
        string? guard = null;
        string? marker = null;
        string? onlineIndex = null;
        string? compatibility = null;
        foreach (var line in sql.Split('\n'))
        {
            var t = line.Trim();
            if (t.Length == 0)
            {
                continue;
            }

            if (!t.StartsWith("--", StringComparison.Ordinal))
            {
                break;
            }

            var header = t[2..].TrimStart();
            if (header.StartsWith("guard:", StringComparison.OrdinalIgnoreCase))
            {
                guard = header["guard:".Length..].Trim();
            }
            else if (header.StartsWith("phase3:", StringComparison.OrdinalIgnoreCase))
            {
                marker = header["phase3:".Length..].Trim();
            }
            else if (header.StartsWith("online-index:", StringComparison.OrdinalIgnoreCase))
            {
                onlineIndex = header["online-index:".Length..].Trim();
            }
            else if (header.StartsWith("min-compatible-version:", StringComparison.OrdinalIgnoreCase))
            {
                compatibility = header["min-compatible-version:".Length..].Trim();
            }
        }

        var minCompatible = StatedCompatibility.TryGetValue(version, out var stated) ? stated : ((int Version, string Reason)?)null;
        IReadOnlyList<string> violations =
        [
            .. StepSqlLint.Validate(sql, guard, marker, onlineIndex, engine),
            .. StepSqlLint.ValidateCompatibility(version, compatibility, required: requireCompatibility && version > LastStepWithoutCompatibilityHeader, ref minCompatible)
        ];
        if (violations.Count > 0)
        {
            throw new InvalidOperationException(
                $"Governance migration {version:D4} '{name}' ({engine}) violates the step lint (fail closed): {string.Join("; ", violations)}.");
        }

        // The SQL Server batch split and trim is a deterministic function of the checksummed, normalised text, so the executed batches are covered by the checksum.
        var batches = engine == "sqlserver" ? SplitBatches(sql) : [sql];

        return new SqlMigrationStep(
            engine, version, name, sql, ComputeChecksum(engine, version, name, sql), guard, marker, onlineIndex, batches,
            GovernanceSchemaShapeDelta.Parse(shapeDeltaJson, $"{version:D4}_{name}"), minCompatible);
    }

    /// <summary>Loads every step of an engine from the embedded resources (an empty list while no step beyond the baseline exists).</summary>
    public static IReadOnlyList<SqlMigrationStep> LoadEmbedded(string engine) => LoadEmbedded(engine, typeof(SqlMigrationStep).Assembly);

    internal static IReadOnlyList<SqlMigrationStep> LoadEmbedded(string engine, Assembly assembly)
    {
        var resources = MapEmbeddedResources(engine, assembly.GetManifestResourceNames());
        return Load(
            engine,
            resources.Keys.ToArray(),
            file =>
            {
                using var stream = assembly.GetManifestResourceStream(resources[file])
                    ?? throw new InvalidOperationException($"The governance migration resource '{file}' is missing (fail closed).");
                using var reader = new StreamReader(stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
                return reader.ReadToEnd();
            });
    }

    /// <summary>
    /// Maps the file names of an engine's step resources to their manifest names. The logical name comes from
    /// <c>%(RecursiveDir)</c>, which uses <c>\</c> when the assembly is built on Windows, so both separators are accepted.
    /// </summary>
    internal static IReadOnlyDictionary<string, string> MapEmbeddedResources(string engine, IEnumerable<string> manifestNames)
    {
        var folder = ResourcePrefix + engine + "/";
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in manifestNames)
        {
            var normalized = name.Replace('\\', '/');
            if (normalized.StartsWith(folder, StringComparison.Ordinal) && !map.TryAdd(normalized[folder.Length..], name))
            {
                throw new InvalidOperationException($"Duplicate governance migration resource '{normalized}' (fail closed).");
            }
        }

        return map;
    }

    /// <summary>Builds steps from file names and a reader; used by the embedded loader and by tests.</summary>
    internal static IReadOnlyList<SqlMigrationStep> Load(string engine, IReadOnlyCollection<string> files, Func<string, string> read, bool requireCompatibility = true)
    {
        var sqlFiles = files.Where(f => f.EndsWith(".sql", StringComparison.Ordinal)).ToArray();
        var deltaFiles = files.Where(f => f.EndsWith(".shape.json", StringComparison.Ordinal)).ToHashSet(StringComparer.Ordinal);
        foreach (var other in files.Except(sqlFiles).Where(f => !deltaFiles.Contains(f)))
        {
            throw new InvalidOperationException($"Unexpected governance migration resource '{other}' (fail closed).");
        }

        var steps = new List<SqlMigrationStep>();
        foreach (var file in sqlFiles.Order(StringComparer.Ordinal))
        {
            var match = StepFileName().Match(file);
            if (!match.Success)
            {
                throw new InvalidOperationException($"The governance migration file '{file}' does not match NNNN_snake_name.sql (fail closed).");
            }

            var deltaFile = file[..^".sql".Length] + ".shape.json";
            if (!deltaFiles.Remove(deltaFile))
            {
                throw new InvalidOperationException($"The governance migration '{file}' has no shape delta '{deltaFile}' (fail closed).");
            }

            steps.Add(Parse(engine, int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture), match.Groups[2].Value, read(file), read(deltaFile), requireCompatibility));
        }

        if (deltaFiles.Count > 0)
        {
            throw new InvalidOperationException($"The shape delta '{deltaFiles.First()}' has no migration SQL (fail closed).");
        }

        return steps;
    }

    /// <summary>
    /// The runtime step: runs the guard, then the batches on the step transaction. An online index step is not transactional (PostgreSQL
    /// cannot build an index CONCURRENTLY inside a transaction); its single statement is idempotent through IF NOT EXISTS or the guard, and
    /// the shape check after it reports a failed build (an invalid PostgreSQL index) as a missing index.
    /// </summary>
    public MigrationStep ToMigrationStep() =>
        new(Version, Name, Checksum, ApplyAsync, Transactional: OnlineIndex is null) { ShapeDelta = ShapeDelta, MinCompatibleVersion = MinCompatibleVersion, CompatibilityReason = CompatibilityReason };

    private async Task ApplyAsync(MigrationContext ctx)
    {
        if (GuardSql is not null)
        {
            await using var guard = ctx.CreateCommand();
            guard.CommandText = GuardSql;
            object? already;
            try
            {
                already = await guard.ExecuteScalarAsync(ctx.CancellationToken).ConfigureAwait(false);
            }
            catch (System.Data.Common.DbException ex)
            {
                AnnotateStatement(ex, GuardSql);
                throw;
            }

            if (already is not null and not DBNull && Convert.ToInt64(already, CultureInfo.InvariantCulture) != 0)
            {
                return;
            }
        }

        if (Version != TenantRemovalStepVersion || !string.Equals(Name, TenantRemovalStepName, StringComparison.Ordinal))
        {
            await ExecuteBatchesAsync(ctx, Batches).ConfigureAwait(false);
            return;
        }

        // Single governance domain (#1851): refuse before any statement when the data does not fit one domain or when a legacy audit or
        // grant-record chain does not verify (fail closed). The verified heads are stored by the same transaction after the statements.
        var postgreSql = string.Equals(Engine, "postgresql", StringComparison.Ordinal);
        await TenantRemovalPrecondition.CheckAsync(ctx, postgreSql).ConfigureAwait(false);
        var legacyHeads = await LegacyChainPrecondition.VerifyAsync(ctx, postgreSql).ConfigureAwait(false);
        await ExecuteBatchesAsync(ctx, Batches).ConfigureAwait(false);
        await LegacyChainPrecondition.PersistHeadsAsync(ctx, postgreSql, legacyHeads).ConfigureAwait(false);
    }

    /// <summary>The version of the step that removes the tenant dimension; its precondition runs before the statements.</summary>
    internal const int TenantRemovalStepVersion = 4;

    /// <summary>The name of that step. Version and name together identify it (a retired step family reused version 4 for another step).</summary>
    internal const string TenantRemovalStepName = "remove_tenant_dimension";

    /// <summary>Runs each batch on the step transaction; a provider failure is annotated with the 1-based batch number and the statement prefix.</summary>
    internal static async Task ExecuteBatchesAsync(MigrationContext ctx, IReadOnlyList<string> batches)
    {
        for (var index = 0; index < batches.Count; index++)
        {
            await using var cmd = ctx.CreateCommand();
            cmd.CommandText = batches[index];
            try
            {
                await cmd.ExecuteNonQueryAsync(ctx.CancellationToken).ConfigureAwait(false);
            }
            catch (System.Data.Common.DbException ex)
            {
                // The failure report names the batch and the statement prefix so an intermittent driver error is attributable.
                ex.Data[FailedBatchDataKey] = index + 1;
                AnnotateStatement(ex, batches[index]);
                throw;
            }
        }
    }

    [GeneratedRegex(@"^(\d{4})_([a-z0-9_]+)\.sql$", RegexOptions.CultureInvariant)]
    private static partial Regex StepFileName();
}
