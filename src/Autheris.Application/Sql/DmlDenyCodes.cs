namespace Autheris.Application.Sql;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Security;
using Autheris.Application.Sql.Errors;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// The closed reason codes of a refused WebSQL DML statement. Every refusal writes one of them as <c>denyCode</c> into the
/// <c>WEBSQL_DML_REJECTED</c> audit record (or, when no gateway code applies, the stable error-mapper code). Audit only: the client
/// response keeps its fixed message. No code carries a value, a column name or statement text.
/// </summary>
public static class DmlDenyCodes
{
    /// <summary>The token is marked read-only or does not carry the <c>Sql.Write</c> scope.</summary>
    public const string ReadOnlyToken = "READ_ONLY_TOKEN";

    /// <summary><c>WebSql:AllowDml</c> is off.</summary>
    public const string DmlDisabled = "DML_DISABLED";

    /// <summary>DML on a transport other than WebSQL.</summary>
    public const string TransportNotWired = "DML_TRANSPORT_NOT_WIRED";

    /// <summary>The request carries no canonical user identity.</summary>
    public const string IdentityRequired = "IDENTITY_REQUIRED";

    /// <summary>The <c>Idempotency-Key</c> header is missing or malformed.</summary>
    public const string IdempotencyKeyRequired = "IDEMPOTENCY_KEY_REQUIRED";

    /// <summary>The idempotency key was already used.</summary>
    public const string IdempotencyConflict = "IDEMPOTENCY_CONFLICT";

    /// <summary>The idempotency store is not available.</summary>
    public const string IdempotencyUnavailable = "IDEMPOTENCY_UNAVAILABLE";

    /// <summary>The write decision denied the target; <c>policyReason</c> holds the decision code (for example <c>no_write_grant</c>).</summary>
    public const string WriteDenied = "WRITE_DENIED";

    /// <summary>A table the statement reads (not the target) is denied; <c>policyReason</c> holds the decision code.</summary>
    public const string ReadDenied = "READ_DENIED";

    /// <summary>The target has no tenant column and is not listed in <c>DataSources:TenantColumnExemptTables</c> (exact <c>schema.table</c>).</summary>
    public const string TenantColumnMissing = "TENANT_COLUMN_MISSING";

    /// <summary>A row policy reads the target table.</summary>
    public const string TargetReadByRowPolicy = "TARGET_READ_BY_ROW_POLICY";

    /// <summary>The row-policy dependency scan failed (fail-closed).</summary>
    public const string DependencyScanFailed = "DEPENDENCY_SCAN_FAILED";

    /// <summary>No catalog entry under the effective data source.</summary>
    public const string TableNotRegistered = "TABLE_NOT_REGISTERED";

    /// <summary>The catalog entry is inactive.</summary>
    public const string TableInactive = "TABLE_INACTIVE";

    /// <summary>The catalog entry declares no columns.</summary>
    public const string TableNoColumns = "TABLE_NO_COLUMNS";

    /// <summary>The catalog <c>source_name</c> of the table differs from the effective data source of the request.</summary>
    public const string TableSourceMismatch = "TABLE_SOURCE_MISMATCH";

    /// <summary>The catalog part of the table name differs from the effective data source.</summary>
    public const string CatalogMismatch = "CATALOG_MISMATCH";

    /// <summary>The table's catalog dialect differs from the dialect of the data source.</summary>
    public const string DialectMismatch = "DIALECT_MISMATCH";

    /// <summary>The table is referenced with differing spellings or is catalogued twice.</summary>
    public const string TableNameConflict = "TABLE_NAME_CONFLICT";

    /// <summary>The requested data source is not in the global or tenant WebSQL allowlist.</summary>
    public const string DataSourceNotAllowed = "DATA_SOURCE_NOT_ALLOWED";

    /// <summary>The effective data source does not resolve to a connection (<c>WebSql:DataSourceMappings</c>).</summary>
    public const string DataSourceNotMapped = "DATA_SOURCE_NOT_MAPPED";

    /// <summary>The data source or table type is not executable by WebSQL.</summary>
    public const string UnsupportedSource = "UNSUPPORTED_SOURCE";

    /// <summary>The governed compiler refused the statement; <c>policyReason</c> names the rule.</summary>
    public const string CompileRejected = "COMPILE_REJECTED";

    /// <summary>The data source has no <c>WriteConnectionString</c>.</summary>
    public const string WriteConnectionMissing = "WRITE_CONNECTION_MISSING";

    /// <summary>The data source has no transaction (Databricks), so governed DML is not admitted on it.</summary>
    public const string DmlNotSupportedForSource = "DML_NOT_SUPPORTED_FOR_SOURCE";

    /// <summary>A refusal that no rule above classifies.</summary>
    public const string Unclassified = "UNCLASSIFIED";

    /// <summary>The fixed messages of the governed compiler's DML refusals and their closed rule codes.</summary>
    private static readonly FrozenDictionary<string, string> CompileRules = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["A DML column is not a cataloged column of the target table."] = "column_not_catalogued",
        ["A DML column name is ambiguous in the catalog."] = "column_ambiguous",
        ["A DML target could not be resolved against the catalog."] = "target_unresolved",
        ["A DML target must be a catalog table, not a CTE."] = "target_is_cte",
        ["A column is assigned more than once."] = "column_repeated",
        ["A column is listed more than once."] = "column_repeated",
        ["A column is not covered by a write grant."] = "column_not_writable",
        ["A column referenced by the row policy must not be assigned."] = "row_policy_column_assigned",
        ["A governed INSERT must list its target columns."] = "insert_column_list_required",
        ["A masked column must not be written."] = "masked_column_written",
        ["A write permit is required for DML operations."] = "write_permit_missing",
        ["A write-protected column must not be written."] = "write_protected_column",
        ["An INSERT SELECT must project exactly its listed columns (no wildcard)."] = "insert_select_shape",
        ["An INSERT VALUES clause without rows cannot be verified."] = "insert_values_empty",
        ["An INSERT into a table with a row-level policy must supply every column the policy references."] = "row_policy_columns_missing",
        ["A bounded write into a table with a row-level policy must supply every column the policy references."] = "row_policy_columns_missing",
        ["Bounded single-table INSERT exceeds the configured maximum row count."] = "bounded_insert_too_many_rows",
        ["Bounded single-table INSERT requires an explicit VALUES clause."] = "bounded_insert_values_required",
        ["DELETE requires a delete write permit."] = "operation_not_permitted",
        ["INSERT requires an insert write permit."] = "operation_not_permitted",
        ["UPDATE requires an update write permit."] = "operation_not_permitted",
        ["DML statements are not permitted on a metric view."] = "target_is_metric_view",
        ["INSERT ... SELECT into a table with a row-level policy is not permitted; use VALUES (check option)."] = "insert_select_row_policy",
        ["INSERT into a table with a consent-based row policy is not permitted."] = "insert_consent_row_policy",
        ["MERGE INSERT into a table with a row-level policy is not permitted."] = "merge_not_supported",
        ["MERGE is not supported for governed writes."] = "merge_not_supported",
        ["MERGE is only supported by the governed compiler."] = "merge_not_supported",
        ["The INSERT source shape cannot be verified against the tenant check option."] = "insert_source_shape",
        ["The number of inserted values does not match the column list."] = "insert_value_count",
        ["The tenant column must be explicitly specified in an INSERT statement."] = "tenant_column_required",
        ["The tenant column must not be modified by an UPDATE statement."] = "tenant_column_assigned",
        ["A client parameter value could not be resolved for pre-execution row verification."] = "pre_execution_check",
        ["A policy column value could not be resolved for pre-execution row verification."] = "pre_execution_check",
        ["A policy parameter value could not be resolved for pre-execution row verification."] = "pre_execution_check",
        ["Unsupported expression in pre-execution row verification."] = "pre_execution_check",
        ["Unsupported negated value in pre-execution row verification."] = "pre_execution_check"
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>
    /// The audit classification of a refused DML statement: the closed <c>denyCode</c> and, when there is one, the policy or compiler
    /// rule behind it. Never a message, a value or statement text.
    /// </summary>
    public static (string DenyCode, string? PolicyReason) Classify(Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        switch (error)
        {
            case WebSqlPolicyException { AuditDenyCode: { Length: > 0 } code } policy:
                return (code, SafeReason(policy.AuditPolicyReason));
            case WebSqlPolicyException { Code: WebSqlPolicyException.ReadOnlyTokenCode }:
                return (ReadOnlyToken, null);
            case WebSqlPolicyException { Code: "dml_transport_not_wired" }:
                return (TransportNotWired, null);
            case WebSqlPolicyException { Code: GovernedSqlErrorCodes.DmlWriteConnectionMissing }:
                return (WriteConnectionMissing, null);
            case WebSqlPolicyException:
                break;
            case SecurityException security when security.GetType() == typeof(SecurityException):
                // the governed compiler's DML rules throw a plain SecurityException with a fixed text; only the rule code is kept
                return (CompileRejected, ClassifyCompileRule(security.Message));
        }

        return (SqlCompilerErrorMapper.TryMap(error, out var mapping) ? mapping.Code : Unclassified, null);
    }

    private static string ClassifyCompileRule(string message)
    {
        if (CompileRules.TryGetValue(message, out var rule))
        {
            return rule;
        }

        // the two tenant-literal rules name the operation (INSERT/UPDATE) only
        if (message.StartsWith("The tenant column in ", StringComparison.Ordinal) ||
            message.StartsWith("The tenant column value in ", StringComparison.Ordinal))
        {
            return "tenant_value_mismatch";
        }

        return "unclassified";
    }

    /// <summary>A policy reason code is kept only when it is a plain identifier (letters, digits, <c>_ . -</c>, at most 64 characters).</summary>
    public static string? SafeReason(string? reason)
    {
        if (string.IsNullOrEmpty(reason) || reason.Length > 64)
        {
            return reason is null ? null : "unclassified";
        }

        foreach (char c in reason)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
            {
                return "unclassified";
            }
        }

        return reason;
    }
}
