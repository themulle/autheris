using System.ComponentModel.DataAnnotations;

namespace Autheris.Domain.Options;

public sealed class GovernanceDbOptions
{
    public string Provider { get; init; } = "PostgreSql"; // "PostgreSql" or "SqlServer"; no other provider is supported for governance
    /// <summary>
    /// ADO.NET connection string. Required: an empty value fails startup in every environment.
    /// </summary>
    public string ConnectionString { get; init; } = string.Empty;
    [Range(1, 60)] public int CommandTimeoutSeconds { get; init; } = 15;
    public bool? SeedDemoData { get; init; } = null;
    public string? AuditHmacKeyVaultRef { get; init; }

    /// <summary>
    /// Key id stamped on every new audit entry hashed with the key of <c>AuditHmacKeyVaultRef</c> (1-64 characters of
    /// <c>A-Z a-z 0-9 . _ -</c>; <c>legacy</c> is reserved). Empty keeps the unversioned layout: entries carry no key id.
    /// </summary>
    public string? AuditHmacKeyId { get; init; }

    /// <summary>
    /// Retired audit HMAC keys that still verify older entries, as key id to secret reference. The id <c>legacy</c> names the key of
    /// entries written without a key id (default: the active key). An entry whose key id is neither active nor listed fails verification.
    /// </summary>
    public Dictionary<string, string> AuditHmacRetiredKeyVaultRefs { get; init; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Phase one of a two-phase audit HMAC key rotation: the id of the key that will succeed the active key. The key is verify-only:
    /// entries and anchors written with it verify, and a replica switches to it for its own writes once the chain tail carries this id.
    /// Requires <see cref="AuditHmacNextKeyVaultRef"/>; 1-64 characters of <c>A-Z a-z 0-9 . _ -</c>, not <c>legacy</c>.
    /// </summary>
    public string? AuditHmacNextKeyId { get; init; }

    /// <summary>Secret reference of the verify-only next audit HMAC key (<see cref="AuditHmacNextKeyId"/>).</summary>
    public string? AuditHmacNextKeyVaultRef { get; init; }

    /// <summary>
    /// Review PG-7: optional connection string of a separate role that applies the schema (DDL) at startup (PostgreSQL / SQL Server). When set,
    /// the runtime connection string only needs DML rights (INSERT/SELECT on AUDIT_LOG_ENTRIES, no DELETE) plus EXECUTE on the audit purge
    /// routine <c>autheris_audit_purge_batch</c>, so the runtime account cannot alter, truncate or delete from the audit table.
    /// </summary>
    public string? MigrationConnectionString { get; init; }

    /// <summary>versioned governance schema migrations (<c>GovernanceDb:Migrations</c>).</summary>
    public GovernanceMigrationOptions Migrations { get; init; } = new();
}

/// <summary>How the governance schema migrations are handled at startup.</summary>
public enum GovernanceMigrationMode
{
    /// <summary>Apply pending migrations under the schema lock (default). Startup fails when a migration fails.</summary>
    Apply = 0,

    /// <summary>Do not change the schema; startup fails when migrations are pending (a separate pipeline migrates).</summary>
    Verify = 1,

    /// <summary>Do not inspect or change the schema. Rejected outside Development/Test.</summary>
    Skip = 2
}

public sealed class GovernanceMigrationOptions
{
    public GovernanceMigrationMode Mode { get; init; } = GovernanceMigrationMode.Apply;

    /// <summary>
    /// When false (default) startup fails if the database contains migrations newer than this binary (database newer than code).
    /// </summary>
    public bool AllowNewerSchema { get; init; }

    /// <summary>
    /// When true (default false), <c>Mode = Verify</c> fails with <c>GOVERNANCE_RUNTIME_LOGIN_PRIVILEGED</c> if the runtime login can write the
    /// migration history or run DDL; when false that is only a warning.
    /// </summary>
    public bool RequireLeastPrivilege { get; init; }

    /// <summary>
    /// Upper bound in seconds for opening the migration connection and acquiring the cross-process schema lock (default 300, range 10-3600).
    /// Exceeding it fails closed with <c>GOVERNANCE_MIGRATION_LOCK_TIMEOUT</c>; the orchestrator restarts the process.
    /// </summary>
    [Range(10, 3600)]
    public int LockTimeoutSeconds { get; init; } = DefaultLockTimeoutSeconds;

    /// <summary>PostgreSQL <c>lock_timeout</c> and SQL Server <c>LOCK_TIMEOUT</c> of one migration step in seconds (default 30, range 1-3600).</summary>
    [Range(1, 3600)]
    public int StepLockTimeoutSeconds { get; init; } = DefaultStepLockTimeoutSeconds;

    /// <summary>Statement timeout of one migration step in seconds (default 900, range 10-86400): PostgreSQL <c>statement_timeout</c> and the client command timeout of every step statement on both engines.</summary>
    [Range(10, 86400)]
    public int StepStatementTimeoutSeconds { get; init; } = DefaultStepStatementTimeoutSeconds;

    public const int DefaultLockTimeoutSeconds = 300;
    public const int DefaultStepLockTimeoutSeconds = 30;
    public const int DefaultStepStatementTimeoutSeconds = 900;
}
