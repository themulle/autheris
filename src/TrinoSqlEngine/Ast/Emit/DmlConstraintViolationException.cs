namespace TrinoSqlEngine.Ast.Emit;

using System;
using System.Data.Common;
using System.Globalization;
using System.Reflection;

/// <summary>What kind of data constraint a DML statement violated (no names, no values).</summary>
public enum DmlConstraintKind
{
    Unique,
    ForeignKey,
    NotNull,
    Check,

    /// <summary>MERGE: more than one source row matched one target row (Delta, SQL Server, PostgreSQL, Oracle).</summary>
    MergeMultipleMatches
}

/// <summary>
/// A DML or MERGE statement violated a constraint. 08 d / R-12: a unique-key violation caused by a row outside the caller's row policy
/// is the one side channel that governed DML cannot remove (it reveals that the key exists), so the error that reaches the caller
/// is this typed exception with a fixed message: no driver text, no key value, no constraint, table or schema name, and no inner
/// exception (the inner exception would carry the driver message). The original error stays in the server-side log only.
/// </summary>
public sealed class DmlConstraintViolationException : GovernedSqlException
{
    public DmlConstraintKind Kind { get; }

    public DmlConstraintViolationException(DmlConstraintKind kind, TargetSqlDialect dialect)
        : base(GovernedSqlErrorCodes.ConstraintViolation, dialect)
    {
        Kind = kind;
    }
}

/// <summary>
/// Classifies the provider exception of an executed DML statement without referencing any provider package: the SQL Server
/// <c>Number</c>, the PostgreSQL SQLSTATE, the Oracle <c>Number</c>, the DuckDB message class and the Delta error class.
/// <see cref="TryMap"/> returns the constraint categories that are safe to expose; <see cref="Map"/> is total (CR-ADG-34): every
/// other provider error becomes a generic typed error with a fixed message, so no value or object name ever reaches the caller.
/// Wiring into the runtime executors is part of X1 (plan section 20.3).
/// </summary>
public static class DmlErrorSanitizer
{
    /// <summary>The typed, value-free error for <paramref name="error"/>, or null when it is not a constraint violation.</summary>
    public static DmlConstraintViolationException? TryMap(TargetSqlDialect dialect, Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        for (Exception? current = error; current is not null; current = current.InnerException)
        {
            if (Classify(dialect, current) is { } kind) return new DmlConstraintViolationException(kind, dialect);
        }

        return null;
    }

    /// <summary>
    /// The typed, value-free error for any provider exception of the governed path: a constraint category where that is safe, a
    /// fixed data error for conversion and truncation errors, and the generic provider error for everything else.
    /// </summary>
    public static GovernedSqlException Map(TargetSqlDialect dialect, Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        if (CompilerHooks.Current.LeakProviderError(error.Message, dialect) is { } leaked)
        {
            return leaked;   // test mutant only: the provider message reaches the caller
        }
        if (TryMap(dialect, error) is { } constraint) return constraint;
        for (Exception? current = error; current is not null; current = current.InnerException)
        {
            // the recursion bound of a recursive CTE (SQL Server 530, Oracle ORA-32044) is a resource limit with a fixed message.
            if (IsRecursionLimit(dialect, current)) return new GovernedSqlException(GovernedSqlErrorCodes.LimitExceeded, dialect);
        }

        // #312: an unknown identifier is answered like a denied column: no oracle for column names.
        for (Exception? current = error; current is not null; current = current.InnerException)
        {
            if (IsUnknownIdentifier(dialect, current)) return new GovernedSqlException(GovernedSqlErrorCodes.PolicyDenied, dialect);
        }

        // #321: a set-operation column-count mismatch is a caller mistake (a syntax-class error), not a provider outage.
        for (Exception? current = error; current is not null; current = current.InnerException)
        {
            if (IsSetOperationDegreeError(dialect, current)) return new GovernedSqlException(GovernedSqlErrorCodes.SyntaxError, dialect);
        }

        for (Exception? current = error; current is not null; current = current.InnerException)
        {
            if (IsDataError(dialect, current)) return new GovernedSqlException(GovernedSqlErrorCodes.DataError, dialect);
        }

        for (Exception? current = error; current is not null; current = current.InnerException)
        {
            if (IsTypeMismatch(dialect, current)) return new GovernedSqlException(GovernedSqlErrorCodes.TypeMismatch, dialect);
        }

        return new GovernedSqlException(GovernedSqlErrorCodes.ProviderError, dialect);
    }

    /// <summary>
    /// Provider codes of operands whose types the database does not relate: SQL Server 206 (operand type clash), 402 and 529, Oracle ORA-00932,
    /// PostgreSQL 42804, 42846 and 42883 of an operator, the DuckDB binder message and the Databricks DATATYPE_MISMATCH error class.
    /// </summary>
    private static bool IsTypeMismatch(TargetSqlDialect dialect, Exception error) => dialect switch
    {
        TargetSqlDialect.SqlServer => Number(error) is 206 or 402 or 529,
        TargetSqlDialect.Oracle => Number(error) == 932,
        // 42883 also reports a function that does not exist, which is a defect of the gateway or the source: only the operator routine counts.
        TargetSqlDialect.PostgreSql => (error is DbException db ? db.SqlState : StringProperty(error, "SqlState")) switch
        {
            "42804" or "42846" => true,
            "42883" => StringProperty(error, "Routine") == "op_error",
            _ => false
        },
        TargetSqlDialect.DuckDb => error.Message.Contains("Binder Error", StringComparison.Ordinal) &&
                                   (error.Message.Contains("Cannot compare values of type", StringComparison.Ordinal) ||
                                    error.Message.Contains("Cannot mix values of type", StringComparison.Ordinal)),
        TargetSqlDialect.Databricks => error.Message.Contains("DATATYPE_MISMATCH", StringComparison.Ordinal),
        _ => false
    };

    /// <summary>
    /// Provider error numbers and codes of an unknown column: SQL Server 207, Oracle ORA-00904, PostgreSQL 42703, a generic provider result code with
    /// the engine's own "no such column" token, DuckDB binder error and the Databricks UNRESOLVED_COLUMN error class (both have no number).
    /// </summary>
    private static bool IsUnknownIdentifier(TargetSqlDialect dialect, Exception error) => dialect switch
    {
        TargetSqlDialect.SqlServer => Number(error) == 207 || ErrorsContain(error, 207),
        TargetSqlDialect.Oracle => Number(error) == 904 || ErrorsContain(error, 904),
        TargetSqlDialect.PostgreSql => (error is DbException db ? db.SqlState : StringProperty(error, "SqlState")) == "42703",
        TargetSqlDialect.DuckDb => error.Message.Contains("Binder Error", StringComparison.Ordinal) &&
                                   (error.Message.Contains("Referenced column", StringComparison.Ordinal) ||
                                    error.Message.Contains("does not have a column named", StringComparison.Ordinal)),
        TargetSqlDialect.Databricks => error.Message.Contains("UNRESOLVED_COLUMN", StringComparison.Ordinal),
        _ => false
    };

    /// <summary>
    /// Provider codes of a set operation whose operands have a different column count: SQL Server 205, Oracle ORA-01789, PostgreSQL
    /// SQLSTATE 42601 (syntax_error), a generic provider result code with the engine's own token, DuckDB binder message and the Databricks
    /// NUM_COLUMNS_MISMATCH error class.
    /// </summary>
    private static bool IsSetOperationDegreeError(TargetSqlDialect dialect, Exception error) => dialect switch
    {
        TargetSqlDialect.SqlServer => Number(error) == 205 || ErrorsContain(error, 205),
        TargetSqlDialect.Oracle => Number(error) == 1789 || ErrorsContain(error, 1789),
        // 42601 is the generic syntax_error: only the parser routine of the set-operation check counts (a gateway emitter defect stays a 502).
        TargetSqlDialect.PostgreSql => (error is DbException db ? db.SqlState : StringProperty(error, "SqlState")) == "42601" &&
                                       StringProperty(error, "Routine") == "transformSetOperationTree",
        TargetSqlDialect.DuckDb => error.Message.Contains("Binder Error", StringComparison.Ordinal) &&
                                   error.Message.Contains("same number of result columns", StringComparison.Ordinal),
        TargetSqlDialect.Databricks => error.Message.Contains("NUM_COLUMNS_MISMATCH", StringComparison.Ordinal),
        _ => false
    };

    private static bool IsRecursionLimit(TargetSqlDialect dialect, Exception error) => dialect switch
    {
        // 530: the statement terminated, MAXRECURSION was exhausted; the first error and the Errors collection are both checked.
        TargetSqlDialect.SqlServer => Number(error) == 530 || ErrorsContain(error, 530),
        // ORA-32044: cycle detected while executing a recursive WITH query
        TargetSqlDialect.Oracle => Number(error) == 32044 || ErrorsContain(error, 32044),
        _ => false
    };

    private static bool ErrorsContain(Exception error, int number)
    {
        if (error.GetType().GetProperty("Errors", BindingFlags.Public | BindingFlags.Instance)?.GetValue(error) is not System.Collections.IEnumerable errors)
        {
            return false;
        }

        foreach (object? item in errors)
        {
            if (item?.GetType().GetProperty("Number", BindingFlags.Public | BindingFlags.Instance)?.GetValue(item) is int n && n == number)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDataError(TargetSqlDialect dialect, Exception error) =>
        // a driver value that does not fit its CLR type (an unbounded numeric result such as exp(numeric)) is a data error on every dialect.
        error is OverflowException || IsDialectDataError(dialect, error);

    private static bool IsDialectDataError(TargetSqlDialect dialect, Exception error) => dialect switch
    {
        // truncation, conversion, overflow
        TargetSqlDialect.SqlServer => Number(error) is 2628 or 8152 or 245 or 8114 or 8115 or 242 or 241 or 220 or 232 or 295 or 9803,
        TargetSqlDialect.Oracle => Number(error) is 12899 or 1722 or 1858 or 1861 or 1840 or 1843 or 1438 or 1401 or 1476 or 6502 or 1830,
        // SQLSTATE class 22: data exception
        TargetSqlDialect.PostgreSql => (error is DbException db ? db.SqlState : StringProperty(error, "SqlState")) is { Length: 5 } state &&
                                       state.StartsWith("22", StringComparison.Ordinal),
        TargetSqlDialect.DuckDb => error.Message.Contains("Conversion Error", StringComparison.OrdinalIgnoreCase) ||
                                   error.Message.Contains("Out of Range", StringComparison.OrdinalIgnoreCase) ||
                                   error.Message.Contains("Could not convert", StringComparison.OrdinalIgnoreCase),
        TargetSqlDialect.Databricks => error.Message.Contains("CAST_INVALID_INPUT", StringComparison.Ordinal) ||
                                       error.Message.Contains("CAST_OVERFLOW", StringComparison.Ordinal) ||
                                       error.Message.Contains("ARITHMETIC_OVERFLOW", StringComparison.Ordinal) ||
                                       error.Message.Contains("NUMERIC_VALUE_OUT_OF_RANGE", StringComparison.Ordinal) ||
                                       error.Message.Contains("INVALID_ARRAY_INDEX", StringComparison.Ordinal) ||
                                       error.Message.Contains("DELTA_EXCEED_CHAR_VARCHAR_LIMIT", StringComparison.Ordinal),
        _ => false
    };

    private static DmlConstraintKind? Classify(TargetSqlDialect dialect, Exception error) => dialect switch
    {
        TargetSqlDialect.SqlServer => Number(error) switch
        {
            2627 or 2601 => DmlConstraintKind.Unique,
            547 => ClassifySqlServer547(error.Message),
            515 => DmlConstraintKind.NotNull,
            8672 => DmlConstraintKind.MergeMultipleMatches,
            _ => null
        },
        TargetSqlDialect.PostgreSql => (error is DbException db ? db.SqlState : StringProperty(error, "SqlState")) switch
        {
            "23505" => DmlConstraintKind.Unique,
            "23503" => DmlConstraintKind.ForeignKey,
            "23502" => DmlConstraintKind.NotNull,
            "23514" => DmlConstraintKind.Check,
            "21000" => DmlConstraintKind.MergeMultipleMatches,
            _ => null
        },
        TargetSqlDialect.Oracle => Number(error) switch
        {
            1 => DmlConstraintKind.Unique,
            2291 or 2292 => DmlConstraintKind.ForeignKey,
            1400 or 1407 => DmlConstraintKind.NotNull,
            2290 => DmlConstraintKind.Check,
            30926 => DmlConstraintKind.MergeMultipleMatches,
            _ => null
        },
        TargetSqlDialect.DuckDb => ClassifyMessage(error.Message),
        TargetSqlDialect.Databricks => ClassifyDelta(error.Message),
        _ => null
    };

    /// <summary>547 covers FOREIGN KEY, REFERENCE and CHECK; the message class (never echoed) splits them, an unknown class is not guessed.</summary>
    private static DmlConstraintKind? ClassifySqlServer547(string message)
    {
        if (message.Contains("CHECK constraint", StringComparison.OrdinalIgnoreCase)) return DmlConstraintKind.Check;
        if (message.Contains("FOREIGN KEY constraint", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("REFERENCE constraint", StringComparison.OrdinalIgnoreCase)) return DmlConstraintKind.ForeignKey;
        return null;
    }

    private static DmlConstraintKind? ClassifyMessage(string message)
    {
        if (message.Contains("Duplicate key", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("violates primary key constraint", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("violates unique constraint", StringComparison.OrdinalIgnoreCase))
        {
            return DmlConstraintKind.Unique;
        }

        if (message.Contains("NOT NULL constraint failed", StringComparison.OrdinalIgnoreCase)) return DmlConstraintKind.NotNull;
        if (message.Contains("violates foreign key", StringComparison.OrdinalIgnoreCase)) return DmlConstraintKind.ForeignKey;
        if (message.Contains("CHECK constraint failed", StringComparison.OrdinalIgnoreCase)) return DmlConstraintKind.Check;
        if (message.Contains("MERGE INTO", StringComparison.OrdinalIgnoreCase) &&
            message.Contains("multiple", StringComparison.OrdinalIgnoreCase)) return DmlConstraintKind.MergeMultipleMatches;
        return null;
    }

    private static DmlConstraintKind? ClassifyDelta(string message)
    {
        if (message.Contains("DELTA_MULTIPLE_SOURCE_ROW_MATCHING_TARGET_ROW_IN_MERGE", StringComparison.Ordinal)) return DmlConstraintKind.MergeMultipleMatches;
        if (message.Contains("DELTA_NOT_NULL_CONSTRAINT_VIOLATED", StringComparison.Ordinal) ||
            message.Contains("DELTA_NON_NULLABLE_COLUMN_OMITTED", StringComparison.Ordinal)) return DmlConstraintKind.NotNull;
        if (message.Contains("DELTA_VIOLATE_CONSTRAINT_WITH_VALUES", StringComparison.Ordinal) ||
            message.Contains("DELTA_CONSTRAINT_ALREADY_EXISTS", StringComparison.Ordinal)) return DmlConstraintKind.Check;
        return null;
    }

    private static int? Number(Exception error) =>
        error.GetType().GetProperty("Number", BindingFlags.Public | BindingFlags.Instance)?.GetValue(error) is int n ? n : null;

    private static int? IntProperty(Exception error, string name) =>
        error.GetType().GetProperty(name, BindingFlags.Public | BindingFlags.Instance)?.GetValue(error) is int n ? n : null;

    private static string? StringProperty(Exception error, string name) =>
        error.GetType().GetProperty(name, BindingFlags.Public | BindingFlags.Instance)?.GetValue(error) as string;

    /// <summary>For logs only: the kind without any driver text.</summary>
    public static string Describe(DmlConstraintViolationException error) =>
        string.Create(CultureInfo.InvariantCulture, $"{error.Dialect}:{error.Kind}");
}
