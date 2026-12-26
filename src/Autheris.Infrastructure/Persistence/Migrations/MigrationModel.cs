using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Persistence.Migrations;

/// <summary>Runs the ordered governance schema migrations.</summary>
public interface IGovernanceMigrationRunner
{
    /// <summary>Applies, verifies or skips the pending migrations according to <c>GovernanceDb:Migrations:Mode</c>. Throws when they cannot be satisfied.</summary>
    Task RunAsync(CancellationToken ct = default);

    /// <summary>Always applies the pending migrations, whatever <c>Migrations:Mode</c> says (the <c>--migrate-governance</c> job; issue #388).</summary>
    Task ApplyAsync(CancellationToken ct = default) => RunAsync(ct);

    /// <summary>Verifies without any DDL or write, with the checks and codes of <c>Mode = Verify</c> (<c>--verify-governance</c>).</summary>
    Task VerifyAsync(CancellationToken ct = default) => RunAsync(ct);

    /// <summary>Emits audit events that could not be written during the migration because the audit store was not ready yet (best effort; never throws for audit failures).</summary>
    Task EmitPendingAuditAsync(CancellationToken ct = default) => Task.CompletedTask;
}

/// <summary>Governed error codes of the governance schema migrations (issue #388, plan D-7). They appear in logs and CLI output, never with connection details.</summary>
public static class GovernanceMigrationCodes
{
    public const string NewerThanBuild = "GOVERNANCE_SCHEMA_NEWER_THAN_BUILD";
    public const string ChecksumMismatch = "GOVERNANCE_SCHEMA_CHECKSUM_MISMATCH";
    public const string HistoryGap = "GOVERNANCE_SCHEMA_HISTORY_GAP";
    public const string HistoryDuplicate = "GOVERNANCE_SCHEMA_HISTORY_DUPLICATE";
    public const string HistoryRenamed = "GOVERNANCE_SCHEMA_HISTORY_RENAMED";
    public const string UnsupportedBase = "GOVERNANCE_SCHEMA_UNSUPPORTED_BASE";
    public const string Drift = "GOVERNANCE_SCHEMA_DRIFT";
    public const string Pending = "GOVERNANCE_SCHEMA_PENDING";
    public const string StepFailed = "GOVERNANCE_MIGRATION_STEP_FAILED";
    public const string LockTimeout = "GOVERNANCE_MIGRATION_LOCK_TIMEOUT";
    public const string LockFailed = "GOVERNANCE_MIGRATION_LOCK_FAILED";
    public const string NewerAllowedWarning = "GOVERNANCE_SCHEMA_NEWER_ALLOWED";
    public const string RuntimeDdl = "GOVERNANCE_MIGRATION_RUNTIME_DDL";
    public const string RuntimeLoginPrivileged = "GOVERNANCE_RUNTIME_LOGIN_PRIVILEGED";
    public const string UnsupportedCollation = "GOVERNANCE_UNSUPPORTED_COLLATION";
    public const string UnsupportedDefaultSchema = "GOVERNANCE_UNSUPPORTED_DEFAULT_SCHEMA";
    public const string DataIntegrity = "GOVERNANCE_DATA_INTEGRITY";
}

/// <summary>Post-migration initialization of a governance store (audit tail, chain anchor, optional demo seed, audit processor start).</summary>
public interface IGovernanceStoreInitializer
{
    Task InitializeAsync(CancellationToken ct = default);
}

/// <summary>Context handed to a migration step. <see cref="Transaction"/> is set when the step runs in its own transaction.</summary>
public sealed record MigrationContext(DbConnection Connection, DbTransaction? Transaction, ILogger? Logger, CancellationToken CancellationToken)
{
    /// <summary>
    /// The audit HMAC key of the governance store (the key the existing audit chain was written with). A step that must verify stored chains
    /// before it changes their layout uses it; null means the chain was written unkeyed (SHA-256).
    /// </summary>
    public byte[]? AuditHmacKey { get; init; }

    /// <summary>
    /// The client-side command timeout of every statement of the step in seconds (the step statement timeout of the migration options); null keeps
    /// the driver default (30 s), which would end a long index or key rebuild of a large table.
    /// </summary>
    public int? CommandTimeoutSeconds { get; init; }

    /// <summary>A command on the step connection and transaction with the step command timeout.</summary>
    public DbCommand CreateCommand()
    {
        var cmd = Connection.CreateCommand();
        cmd.Transaction = Transaction;
        if (CommandTimeoutSeconds is { } timeout)
        {
            cmd.CommandTimeout = timeout;
        }

        return cmd;
    }
}

/// <summary>
/// One ordered schema migration. The <see cref="Checksum"/> is a declared identity token of the step content; it is stored with the
/// applied version and a mismatch on a later start is treated as schema drift (startup fails).
/// The frozen base is step 0001 <c>governance_base_v3</c>, an embedded SQL file whose checksum is a content hash; any edit to it is a
/// checksum mismatch. Later steps start at 0002 and are forward-only: add a new, higher version instead of editing an applied one.
/// A database created by a retired base (<c>baseline_governance_schema</c> or <c>governance_base_v2</c>) is rejected with
/// <c>GOVERNANCE_SCHEMA_UNSUPPORTED_BASE</c> and must be recreated; the read-only schema shape verifier detects any other mismatch instead of altering the database.
/// </summary>
public sealed record MigrationStep(int Version, string Name, string Checksum, Func<MigrationContext, Task> Apply, bool Transactional = false)
{
    /// <summary>The shape change of the step (version 2 and higher; the frozen baseline has none). Folded onto the v0001 shape (plan D-5).</summary>
    internal GovernanceSchemaShapeDelta? ShapeDelta { get; init; }

    /// <summary>
    /// The lowest schema version a build must know to keep serving next to this step. It is stored with the applied step, where an older build
    /// reads it (<see cref="Autheris.Infrastructure.Health.GovernanceSchemaVersionReadinessCheck"/>). Null: not stated, so no older build may.
    /// </summary>
    internal int? MinCompatibleVersion { get; init; }

    /// <summary>Why <see cref="MinCompatibleVersion"/> has its value, in the words of the step; stored with it, because an older build cannot read the step.</summary>
    internal string? CompatibilityReason { get; init; }

    public static string ComputeChecksum(string identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)));
    }
}

/// <summary>
/// The applied schema differs from what this binary expects (checksum mismatch, newer database, pending steps in Verify mode, or a
/// schema shape that does not match the baseline). <see cref="Deviations"/> lists the shape differences (identifiers only).
/// </summary>
public sealed class GovernanceSchemaDriftException : InvalidOperationException
{
    private static readonly IReadOnlyList<SchemaDeviation> NoDeviations = [];

    public GovernanceSchemaDriftException(string message) : this(GovernanceMigrationCodes.Drift, message) { }

    public GovernanceSchemaDriftException(string message, Exception innerException) : base(WithCode(GovernanceMigrationCodes.Drift, message), innerException)
    {
        Code = GovernanceMigrationCodes.Drift;
        Deviations = NoDeviations;
    }

    public GovernanceSchemaDriftException(string code, string message) : base(WithCode(code, message))
    {
        Code = code;
        Deviations = NoDeviations;
    }

    public GovernanceSchemaDriftException(string message, IReadOnlyList<SchemaDeviation> deviations, Exception? innerException = null)
        : this(GovernanceMigrationCodes.Drift, message, deviations, innerException)
    {
    }

    public GovernanceSchemaDriftException(string code, string message, IReadOnlyList<SchemaDeviation> deviations, Exception? innerException = null)
        : base(WithCode(code, message), innerException)
    {
        ArgumentNullException.ThrowIfNull(deviations);
        Code = code;
        Deviations = deviations;
    }

    /// <summary>The governed code (<see cref="GovernanceMigrationCodes"/>); the message starts with it.</summary>
    public string Code { get; }

    private static string WithCode(string code, string message) => code + ": " + message;

    /// <summary>The differences between the expected and the actual schema shape; empty for checksum or version drift.</summary>
    public IReadOnlyList<SchemaDeviation> Deviations { get; }
}

/// <summary>
/// A governance store was used before schema migration and initialization completed. Fail closed: no read or write is served
/// from a store whose schema, audit chain tail and chain anchor have not been established.
/// </summary>
public sealed class GovernanceStoreNotReadyException(string store) : InvalidOperationException(
    $"The governance store '{store}' was used before schema migration and initialization completed (fail closed).")
{
}
