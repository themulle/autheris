namespace TrinoSqlEngine.Ast.Emit;

using TrinoSqlEngine.Numerics;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Security;

/// <summary>Binds <see cref="CompiledSql"/> to a provider command. One implementation per ADO.NET provider family.</summary>
public interface ICompiledSqlBinder
{
    bool CanBind(TargetSqlDialect dialect);

    /// <summary>
    /// Sets <see cref="DbCommand.CommandText"/> from <see cref="CompiledSql.Sql"/> (the only text that may reach the
    /// command) and adds one typed parameter per <see cref="BoundParameter"/>, by name (INV-13). CR-ADG-43: a statement with
    /// <see cref="CompiledSql.RequiresRowCountCheck"/> is refused with <see cref="CheckedExecutionRequiredException"/>; it runs
    /// only through <see cref="CheckedDmlExecutor"/> (transaction, row-count comparison, rollback), so an unchecked execution
    /// cannot happen by construction. Every implementation must refuse such a statement.
    /// </summary>
    void Bind(DbCommand command, CompiledSql compiled, IReadOnlyDictionary<string, object?> clientParameterValues);
}

/// <summary>A client named parameter referenced by the SQL has no value in the request.</summary>
public sealed class MissingClientParameterException : SecurityException
{
    public MissingClientParameterException(string name)
        : base($"No value was supplied for client parameter '{name}'.")
    {
    }
}

/// <summary>
/// Shared binder logic for ADO.NET providers that bind by parameter name. Written against <see cref="DbCommand"/> so the
/// engine needs no provider reference. Only client named parameters read client values, and only by their own source name
/// every other parameter carries the gateway-bound value of the compiled SQL.
/// </summary>
public abstract class DbCommandCompiledSqlBinder : ICompiledSqlBinder
{
    private const int DefaultStringSize = 4000;

    /// <summary><c>private protected</c>, so no binder can be derived outside the engine (a subclass could drop the refusals).</summary>
    private protected DbCommandCompiledSqlBinder()
    {
    }

    protected abstract TargetSqlDialect Dialect { get; }

    /// <summary>Fixed string and binary sizes keep one cached plan per statement (SQL Server).</summary>
    protected virtual bool SetsSizesAndPrecision => false;

    protected virtual DbType TimestampDbType => DbType.DateTime;

    /// <summary>The provider has no decimal type and would store a decimal parameter as text: bind a REAL instead.</summary>
    protected virtual bool DecimalAsDouble => false;

    /// <summary>The provider passes strings as C strings and would truncate at an embedded NUL (fail closed instead).</summary>
    protected virtual bool RejectsEmbeddedNul => false;

    /// <summary>The provider-side parameter name. Positional providers (Npgsql with <c>$n</c>) use an empty name.</summary>
    protected virtual string ParameterNameFor(BoundParameter parameter) => parameter.Name;

    /// <summary>Provider-specific command setup before any parameter is added (for example Oracle <c>BindByName</c>).</summary>
    protected virtual void PrepareCommand(DbCommand command)
    {
    }

    /// <summary>Provider-specific rejection of a value that would be bound (fail closed).</summary>
    protected virtual void ValidateValue(BoundParameter parameter, object? value)
    {
    }

    /// <summary>The provider has no boolean parameter type (Oracle before 23ai): booleans are bound as 0/1.</summary>
    protected virtual bool BooleanAsInteger => false;

    /// <summary>The database has a uuid type; without one a uuid is bound as text.</summary>
    protected virtual bool HasUuidType => true;

    /// <summary>Provider enum name (for example Oracle <c>OracleDbType.TimeStamp</c>) that keeps sub-second precision of timestamps.</summary>
    protected virtual string? ProviderTimestampTypeName => null;

    public bool CanBind(TargetSqlDialect dialect) => dialect == Dialect;

    /// <summary>Provider enum name (for example Npgsql <c>NpgsqlDbType.Unknown</c>) that leaves the type of a text-valued parameter to the server.</summary>
    protected virtual string? ServerInferredTypeName => null;

    private void ConfigureServerInferredType(DbParameter parameter)
    {
        // Fail closed to the plain text bind when the provider has no such type: the database then rejects the comparison.
        string? enumName = ServerInferredTypeName;
        var property = enumName is null ? null : parameter.GetType().GetProperty("NpgsqlDbType");
        if (property is null || !property.PropertyType.IsEnum || !Enum.TryParse(property.PropertyType, enumName, out var value)) return;
        property.SetValue(parameter, value);
    }

    /// <summary>How policy binds follow the catalog type of the compared column (CR-ADG-09).</summary>
    protected virtual ColumnBindStyle ColumnStyle => ColumnBindStyle.None;

    /// <summary>
    /// A string bound as a non-Unicode type (<c>varchar</c>). Only pure ASCII values may be sent as <c>DbType.AnsiString</c>
    /// (any non-ASCII value fails closed here so providers never replace unrepresentable characters with <c>?</c> or best-fit mappings).
    /// The declared size is never smaller than the value: a provider truncates a longer string to the parameter size, which could
    /// turn a long policy value into a prefix match.
    /// </summary>
    private void ConfigureAnsiString(DbParameter parameter, AdaptedBind adapted)
    {
        string text = Convert.ToString(adapted.Value, CultureInfo.InvariantCulture) ?? string.Empty;
        if (!System.Text.Ascii.IsValid(text))
        {
            throw new SecurityException("An AnsiString parameter value contains non-ASCII characters.");
        }

        parameter.DbType = DbType.AnsiString;
        int length = text.Length;
        int declared = adapted.DeclaredLength > 0 ? adapted.DeclaredLength : 8000;
        if (SetsSizesAndPrecision) parameter.Size = length <= declared ? declared : length <= 8000 ? 8000 : -1;
    }

    public void Bind(DbCommand command, CompiledSql compiled, IReadOnlyDictionary<string, object?> clientParameterValues)
    {
        ArgumentNullException.ThrowIfNull(compiled);
        if (RefusesUncheckedBinding(compiled))
        {
            // CR-ADG-45: the reserved alias marks a check-option INSERT even when the flag was lost.
            // CR-ADG-43: fail closed by construction; the checked path is the only way to bind (and so to run) this statement.
            throw new CheckedExecutionRequiredException(compiled.Dialect);
        }

        BindCore(command, compiled, clientParameterValues);
    }

    private bool RefusesUncheckedBinding(CompiledSql compiled)
    {
        if (CompilerHooks.IsDisabled(SecurityControl.BinderRefusal) || CompilerHooks.IsDisabled(SecurityControl.BinderFactoryRefusal))
        {
            return false;
        }

        if (CompilerHooks.IsDisabled(SecurityControl.BinderAliasMarker))
        {
            return compiled.RequiresRowCountCheck;
        }
        return compiled.RequiresRowCountCheck || ContainsCheckAlias(compiled.Sql);
    }

    /// <summary>
    /// Phase 5 L3: the reserved alias is recognised as a whole identifier, in any quoting style. A longer identifier that merely
    /// contains the text (for example <c>autheris_insights</c>) is not the alias; the compiler rejects such user identifiers anyway.
    /// </summary>
    private static bool ContainsCheckAlias(string sql)
    {
        int from = 0;
        while (from < sql.Length)
        {
            int index = sql.IndexOf(CheckAliasText, from, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
            {
                return false;
            }

            int end = index + CheckAliasText.Length;
            bool startsIdentifier = index == 0 || !IsIdentifierPart(sql[index - 1]);
            bool endsIdentifier = end >= sql.Length || !IsIdentifierPart(sql[end]);
            if (startsIdentifier && endsIdentifier)
            {
                return true;
            }

            from = index + 1;
        }

        return false;
    }

    /// <summary>True when the provider only accepts a constant in <c>OFFSET</c>; the page offset slot is then rendered into the text instead of bound.</summary>
    protected virtual bool InlinesPageOffset => false;

    private static void InlinePageOffset(DbCommand command, BoundParameter bound, object? value)
    {
        long offset = value switch
        {
            long l when l >= 0 => l,
            int i when i >= 0 => i,
            _ => throw new SecurityException("A PageOffset slot requires a non-negative integer value."),
        };

        string text = command.CommandText;
        ReadOnlySpan<char> span = text;
        ReadOnlySpan<char> marker = bound.Marker;
        if (marker.IsEmpty)
        {
            throw new SecurityException("The PageOffset marker is empty.");
        }

        int found = -1;
        int from = 0;
        while (from <= span.Length - marker.Length)
        {
            int rel = span[from..].IndexOf(marker, StringComparison.Ordinal);
            if (rel < 0)
            {
                break;
            }

            int at = from + rel;
            int end = at + marker.Length;
            if (end == span.Length || !(char.IsAsciiLetterOrDigit(span[end]) || span[end] == '_'))
            {
                if (found >= 0)
                {
                    throw new SecurityException("The PageOffset marker is ambiguous in the SQL text.");
                }

                found = at;
            }

            from = at + 1;
        }

        if (found < 0)
        {
            throw new SecurityException("The PageOffset marker was not found in the SQL text.");
        }

        command.CommandText = string.Concat(span[..found], offset.ToString(CultureInfo.InvariantCulture), span[(found + marker.Length)..]);
    }

    private static bool IsIdentifierPart(char c) => char.IsAsciiLetterOrDigit(c) || c is '_' or '$' or '#';

    private const string CheckAliasText = "autheris_ins";

    /// <summary>The binding of <see cref="CheckedDmlExecutor"/>, the only caller that may bind a statement with a row-count check.</summary>
    internal void BindForCheckedExecution(DbCommand command, CompiledSql compiled, IReadOnlyDictionary<string, object?> clientParameterValues) =>
        BindCore(command, compiled, clientParameterValues);

    private void BindCore(DbCommand command, CompiledSql compiled, IReadOnlyDictionary<string, object?> clientParameterValues)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(compiled);
        ArgumentNullException.ThrowIfNull(clientParameterValues);

        if (compiled.Dialect != Dialect)
        {
            throw new InvalidOperationException("The compiled SQL was generated for another dialect.");
        }

        if (command.Parameters.Count > 0)
        {
            throw new InvalidOperationException("The command already has parameters; the binder owns all parameters of a governed command.");
        }

        // 130 (BC-130-5a): every time zone slot is checked and mapped before the command is touched; a refusal leaves it as it was.
        string?[]? zones = ResolveZoneSlots(compiled, clientParameterValues);

        PrepareCommand(command);
        command.CommandText = compiled.Sql;
        command.CommandType = CommandType.Text;

        for (int index = 0; index < compiled.Parameters.Length; index++)
        {
            var bound = compiled.Parameters[index];
            object? value = bound.Value;
            var type = bound.Type;

            if (zones?[index] is { } mappedZone)
            {
                // A zone is always a string and always the registry-owned dialect value, never typed through InferType (BC-130-5b).
                value = mappedZone;
                type = SqlParameterType.String;
            }
            else if (bound.Origin == ParameterOrigin.ClientNamed)   // Only client named parameters read client values, and only by their own source name.
            {
                if (bound.SourceName is null || !clientParameterValues.TryGetValue(bound.SourceName, out value))
                {
                    throw new MissingClientParameterException(bound.SourceName ?? "?");
                }

                if (bound.ListIndex is { } listIndex)
                {
                    // List element slot: the value must be a list of exactly the compiled count (a longer list is refused, never
                    // cut), and the element type comes from the list, never from one value.
                    if (value is not ClientListValue list || bound.ListCount is not { } expectedCount
                        || (list.Count != expectedCount && !CompilerHooks.IsDisabled(SecurityControl.ClientListCount))
                        || (uint)listIndex >= (uint)list.Count)
                    {
                        throw new ClientListException(GovernedSqlErrorCodes.ListParamType);
                    }

                    value = list[listIndex];
                    type = list.ElementType;
                }
                else
                {
                    // A list in a scalar slot is refused before InferType can fail by accident (10 b).
                    if (value is ClientListValue)
                    {
                        throw new ClientListException(GovernedSqlErrorCodes.ListParamType);
                    }

                    type = InferType(value);
                }
            }
            else if (bound.Origin == ParameterOrigin.ClientPositional)
            {
                throw new SecurityException("Positional client parameters are not supported.");
            }
            else if (bound.Origin == ParameterOrigin.PageOffset && value is null)
            {
                throw new SecurityException("A PageOffset slot requires a server-issued bound value.");
            }
            else if (bound.Origin == ParameterOrigin.KeysetSeek && value is null)
            {
                throw new SecurityException("A KeysetSeek slot requires a server-issued bound value.");
            }

            if (bound.Origin == ParameterOrigin.ClientNamed)
            {
                (value, type) = ColumnBindAdapter.ClientValue(value, type, Dialect, bound.ColumnType);
            }

            if (bound.Origin == ParameterOrigin.PageOffset && InlinesPageOffset)
            {
                InlinePageOffset(command, bound, value);
                continue;
            }

            if (bound.RequiredFamily is { } family && bound.Origin == ParameterOrigin.ClientNamed
                && !CompilerHooks.IsDisabled(SecurityControl.RowPolicyExpressionAllowlist))
            {
                // The statement compares this client value with a typed column under a row policy; a value that does not convert would raise on
                // whichever row is evaluated. Fixed message, no value. A temporal text is bound typed, never as text.
                if (!ClientBindFamilyCheck.TryConform(family, value, ColumnBindAdapter.TemporalKind(Dialect, bound.ColumnType), out var conformed))
                {
                    throw new GovernedSqlException(GovernedSqlErrorCodes.DataError, Dialect);
                }

                if (!ReferenceEquals(conformed, value))
                {
                    value = conformed;
                    type = InferType(conformed);
                }
            }

            ValidateValue(bound, value);
            if (RejectsEmbeddedNul && value is string text && text.Contains('\0', StringComparison.Ordinal))
            {
                if (bound.ListIndex is not null)
                {
                    throw new ClientListException(GovernedSqlErrorCodes.ListParamNull);
                }

                throw new SecurityException("A string parameter contains an embedded NUL character, which the provider would truncate.");
            }

            var parameter = command.CreateParameter();
            parameter.ParameterName = ParameterNameFor(bound);

            // CR-ADG-09: policy values follow the catalog type of the column they are compared with.
            // The PostgreSQL style (server-inferred type) is for user literals and client values only, and client values follow the column only there:
            // the other databases convert a text or a null by themselves.
            var style = bound.Origin switch
            {
                ParameterOrigin.QueryLiteral or ParameterOrigin.KeysetSeek => ColumnStyle,
                ParameterOrigin.ClientNamed => ColumnStyle == ColumnBindStyle.PostgreSql ? ColumnStyle : ColumnBindStyle.None,
                _ => ColumnStyle == ColumnBindStyle.PostgreSql ? ColumnBindStyle.None : ColumnStyle,
            };
            var adapted = ColumnBindAdapter.Adapt(style, type, value, bound.ColumnType);
            Configure(parameter, adapted.Type, adapted.Value);
            if (adapted.AnsiString)
            {
                ConfigureAnsiString(parameter, adapted);
            }

            // A null, and a UUID whose column is not known (then it is bound as text), take the type that the server infers: PostgreSQL has no comparison
            // of a uuid, date or number column with a text value.
            bool inferClientType = bound.Origin == ParameterOrigin.ClientNamed && ColumnStyle == ColumnBindStyle.PostgreSql
                && (value is null or DBNull ? ColumnBindAdapter.NullFollowsColumn(bound.ColumnType) : value is Guid && type != SqlParameterType.Uuid);
            if (adapted.ServerInferredType || inferClientType)
            {
                ConfigureServerInferredType(parameter);
            }

            command.Parameters.Add(parameter);
        }
    }

    /// <summary>
    /// The mapped dialect value of every zone slot, by slot index (null when the statement has none). The client value must be a string of at most 64
    /// characters that is a member of the closed zone set (exact ordinal match, never trimmed or normalized); anything else, <c>null</c> and lists
    /// included, is <c>SQL_TIMEZONE_INVALID</c>. The refusal carries no value.
    /// </summary>
    private string?[]? ResolveZoneSlots(CompiledSql compiled, IReadOnlyDictionary<string, object?> clientParameterValues)
    {
        string?[]? zones = null;
        for (int i = 0; i < compiled.Parameters.Length; i++)
        {
            var bound = compiled.Parameters[i];
            if (!bound.ZoneArgument) continue;

            if (bound.Origin != ParameterOrigin.ClientNamed || bound.SourceName is null || bound.ListIndex is not null)
            {
                throw new SqlTimeZoneException(GovernedSqlErrorCodes.TimeZoneArgument);
            }

            if (!clientParameterValues.TryGetValue(bound.SourceName, out var value))
            {
                throw new MissingClientParameterException(bound.SourceName);
            }

            if (value is not string text || !TimeZoneRegistry.TryResolve(Dialect, text, out string mapped))
            {
                throw new SqlTimeZoneException(GovernedSqlErrorCodes.TimeZoneInvalid);
            }

            (zones ??= new string?[compiled.Parameters.Length])[i] = mapped;
        }

        return zones;
    }

    internal static SqlParameterType InferType(object? value) => value switch
    {
        null or DBNull => SqlParameterType.Null,
        string => SqlParameterType.String,
        int or short or byte or sbyte or ushort => SqlParameterType.Int32,
        long or uint => SqlParameterType.Int64,
        decimal => SqlParameterType.Decimal,
        double or float => SqlParameterType.Double,
        bool => SqlParameterType.Boolean,
        DateOnly => SqlParameterType.Date,
        TimeOnly or TimeSpan => SqlParameterType.Time,
        DateTime => SqlParameterType.Timestamp,
        DateTimeOffset => SqlParameterType.TimestampTz,
        byte[] => SqlParameterType.Binary,
        Guid => SqlParameterType.String,
        _ => throw new SecurityException($"Unsupported client parameter value type '{value.GetType().Name}'.")
    };

    private static bool TrySetProviderType(DbParameter parameter, string? enumName)
    {
        if (enumName is null) return false;
        var property = parameter.GetType().GetProperty("OracleDbType");
        if (property is null || !property.PropertyType.IsEnum || !Enum.TryParse(property.PropertyType, enumName, out var value)) return false;
        property.SetValue(parameter, value);
        return true;
    }

    private void Configure(DbParameter parameter, SqlParameterType type, object? value)
    {
        if (value is null or DBNull || type == SqlParameterType.Null)
        {
            parameter.DbType = DbType.String;
            parameter.Value = DBNull.Value;
            return;
        }

        switch (type)
        {
            case SqlParameterType.String:
                string text = Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty;
                parameter.DbType = DbType.String; // nvarchar
                // A fixed size keeps one cached plan per statement instead of one per value length.
                if (SetsSizesAndPrecision) parameter.Size = text.Length <= DefaultStringSize ? DefaultStringSize : -1;
                parameter.Value = text;
                break;
            case SqlParameterType.Int32:
                parameter.DbType = DbType.Int32;
                parameter.Value = Convert.ToInt32(value, CultureInfo.InvariantCulture);
                break;
            case SqlParameterType.Int64:
                parameter.DbType = DbType.Int64;
                parameter.Value = Convert.ToInt64(value, CultureInfo.InvariantCulture);
                break;
            case SqlParameterType.Decimal:
                decimal d = BinaryFloatingPointDecimal.ToDecimal(value);
                if (DecimalAsDouble)
                {
                    parameter.DbType = DbType.Double;
                    parameter.Value = (double)d;
                    break;
                }

                parameter.DbType = DbType.Decimal;
                if (SetsSizesAndPrecision && parameter is IDbDataParameter dbData)
                {
                    dbData.Precision = 38;
                    dbData.Scale = (byte)((decimal.GetBits(d)[3] >> 16) & 0xFF);
                }

                parameter.Value = d;
                break;
            case SqlParameterType.Double:
                parameter.DbType = DbType.Double;
                parameter.Value = Convert.ToDouble(value, CultureInfo.InvariantCulture);
                break;
            case SqlParameterType.Boolean:
                if (BooleanAsInteger)
                {
                    parameter.DbType = DbType.Int32;
                    parameter.Value = Convert.ToBoolean(value, CultureInfo.InvariantCulture) ? 1 : 0;
                    break;
                }

                parameter.DbType = DbType.Boolean;
                parameter.Value = Convert.ToBoolean(value, CultureInfo.InvariantCulture);
                break;
            case SqlParameterType.Date:
                parameter.DbType = DbType.Date;
                parameter.Value = value is DateOnly dateOnly ? dateOnly.ToDateTime(TimeOnly.MinValue) : Convert.ToDateTime(value, CultureInfo.InvariantCulture);
                break;
            case SqlParameterType.Timestamp:
                if (!TrySetProviderType(parameter, ProviderTimestampTypeName))
                {
                    parameter.DbType = TimestampDbType;
                }

                parameter.Value = Convert.ToDateTime(value, CultureInfo.InvariantCulture);
                break;
            case SqlParameterType.TimestampTz:
                parameter.DbType = DbType.DateTimeOffset;
                parameter.Value = ProviderInstant.ForBinding(
                    value is DateTimeOffset dto ? dto : new DateTimeOffset(Convert.ToDateTime(value, CultureInfo.InvariantCulture)), Dialect);
                break;
            case SqlParameterType.Time:
                parameter.DbType = DbType.Time;
                parameter.Value = value is TimeOnly timeOnly ? timeOnly.ToTimeSpan() : (TimeSpan)value;
                break;
            case SqlParameterType.Uuid:
                var uuid = value is Guid guid ? guid : Guid.Parse(Convert.ToString(value, CultureInfo.InvariantCulture)!);
                parameter.DbType = HasUuidType ? DbType.Guid : DbType.String;
                parameter.Value = HasUuidType ? uuid : uuid.ToString("D");
                break;
            case SqlParameterType.Binary:
                var bytes = (byte[])value;
                parameter.DbType = DbType.Binary;
                if (SetsSizesAndPrecision) parameter.Size = bytes.Length <= 8000 ? 8000 : -1;
                parameter.Value = bytes;
                break;
            default:
                throw new SecurityException($"Unsupported parameter type '{type}'.");
        }
    }
}

/// <summary>SQL Server binder (<c>Microsoft.Data.SqlClient</c> binds by name: <c>@p0</c>, <c>@p1</c> ...).</summary>
public sealed class SqlServerCompiledSqlBinder : DbCommandCompiledSqlBinder
{
    protected override TargetSqlDialect Dialect => TargetSqlDialect.SqlServer;
    protected override bool SetsSizesAndPrecision => true;
    protected override DbType TimestampDbType => DbType.DateTime2;
    protected override ColumnBindStyle ColumnStyle => ColumnBindStyle.SqlServer;
}

/// <summary>
/// DuckDB binder (<c>DuckDB.NET</c>): markers are <c>$1</c>, <c>$2</c> ... and the parameters are named <c>1</c>, <c>2</c> ...
/// </summary>
public sealed class DuckDbCompiledSqlBinder : DbCommandCompiledSqlBinder
{
    protected override TargetSqlDialect Dialect => TargetSqlDialect.DuckDb;
    protected override bool RejectsEmbeddedNul => true;
}

/// <summary>
/// PostgreSQL binder (<c>Npgsql</c>): markers are <c>$1</c>, <c>$2</c> ... and the parameters are positional (unnamed, added in
/// ordinal order). PostgreSQL text cannot hold NUL, so a string with an embedded NUL is rejected instead of failing late.
/// </summary>
public sealed class PostgreSqlCompiledSqlBinder : DbCommandCompiledSqlBinder
{
    protected override TargetSqlDialect Dialect => TargetSqlDialect.PostgreSql;
    protected override bool RejectsEmbeddedNul => true;
    protected override DbType TimestampDbType => DbType.DateTime2;   // Npgsql: timestamp without time zone (DbType.DateTime is timestamptz)
    protected override string ParameterNameFor(BoundParameter parameter) => string.Empty;
    protected override ColumnBindStyle ColumnStyle => ColumnBindStyle.PostgreSql;
    protected override string? ServerInferredTypeName => "Unknown";
}

/// <summary>
/// Oracle binder (<c>Oracle.ManagedDataAccess</c>). ODP.NET binds by POSITION unless <c>BindByName</c> is true; with reused
/// markers and out-of-order parameters positional binding would bind a policy value to a user slot. The binder sets
/// <c>BindByName = true</c> and verifies it; a command without that property is rejected. An empty policy string is
/// rejected because Oracle treats it as NULL. Markers are<c>:p1..:pN</c>, parameter names <c>p1..pN</c>.
/// </summary>
public sealed class OracleCompiledSqlBinder : DbCommandCompiledSqlBinder
{
    protected override TargetSqlDialect Dialect => TargetSqlDialect.Oracle;
    protected override DbType TimestampDbType => DbType.DateTime;
    protected override string? ProviderTimestampTypeName => "TimeStamp";
    protected override bool BooleanAsInteger => true;
    protected override bool HasUuidType => false;
    protected override ColumnBindStyle ColumnStyle => ColumnBindStyle.Oracle;

    protected override void PrepareCommand(DbCommand command)
    {
        if (CompilerHooks.IsDisabled(SecurityControl.OracleBindByName))
        {
            return;
        }
        var property = command.GetType().GetProperty("BindByName");
        if (property is null || property.PropertyType != typeof(bool) || !property.CanWrite || !property.CanRead)
        {
            throw new SecurityException("The Oracle command does not expose BindByName; positional binding is not permitted.");
        }

        property.SetValue(command, true);
        if (!(bool)property.GetValue(command)!)
        {
            throw new SecurityException("BindByName could not be enabled on the Oracle command.");
        }
    }

    protected override void ValidateValue(BoundParameter parameter, object? value)
    {
        if (parameter.Origin is ParameterOrigin.Policy && value is string { Length: 0 })
        {
            throw new SecurityException("An empty policy string is rejected on Oracle (it would be NULL).");
        }

        // Oracle stores '' as NULL, which would turn NOT IN (.., '') into a predicate that matches nothing.
        if (parameter.ListIndex is not null && value is string { Length: 0 })
        {
            throw new ClientListException(GovernedSqlErrorCodes.ListParamNull);
        }
    }
}

/// <summary>
/// Databricks binder: markers are <c>:p1</c>, <c>:p2</c> ... and the parameters are named <c>p1</c>, <c>p2</c> ... (named typed
/// parameters of the Statement Execution API). The page offset is the exception: Databricks expects a constant in <c>OFFSET</c>, so it
/// is inlined as an integer literal (its value comes from the server-signed page token). The REST connector adapter is a separate work package (C3).
/// </summary>
public sealed class DatabricksCompiledSqlBinder : DbCommandCompiledSqlBinder
{
    protected override bool InlinesPageOffset => true;

    protected override TargetSqlDialect Dialect => TargetSqlDialect.Databricks;
    protected override bool HasUuidType => false;
}
