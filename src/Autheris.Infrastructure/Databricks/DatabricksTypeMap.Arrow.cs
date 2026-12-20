namespace Autheris.Infrastructure.Databricks;

using System.Globalization;
using Apache.Arrow;

/// <summary>
/// <c>ARROW_STREAM</c> cells (#2006): the manifest <c>type_name</c> decides the CLR value exactly as for <c>JSON_ARRAY</c> cells
/// (<see cref="ResolveClrType"/>), so INLINE and EXTERNAL_LINKS results are interchangeable. The Arrow array must have the matching
/// physical type; any other combination is a protocol violation (fail closed, no silent conversion).
/// </summary>
internal static partial class DatabricksTypeMap
{
    public static object ReadArrowCell(IArrowArray array, int index, string? typeName, int? precision = null)
    {
        ArgumentNullException.ThrowIfNull(array);
        if (array.IsNull(index))
        {
            return DBNull.Value;
        }

        return (Normalize(typeName), array) switch
        {
            ("BOOLEAN", BooleanArray a) => a.GetValue(index)!.Value,
            ("BYTE", Int8Array a) => a.GetValue(index)!.Value,
            ("SHORT", Int16Array a) => a.GetValue(index)!.Value,
            ("INT", Int32Array a) => a.GetValue(index)!.Value,
            ("LONG", Int64Array a) => a.GetValue(index)!.Value,
            ("FLOAT", FloatArray a) => a.GetValue(index)!.Value,
            ("DOUBLE", DoubleArray a) => a.GetValue(index)!.Value,
            ("DECIMAL", Decimal128Array a) when precision is > 28 => a.GetSqlDecimal(index)!.Value.ToString(),
            ("DECIMAL", Decimal128Array a) => a.GetValue(index)!.Value,
            ("DATE", Date32Array a) => DateTime.SpecifyKind(a.GetDateTime(index)!.Value.Date, DateTimeKind.Unspecified),
            ("TIMESTAMP", TimestampArray a) => a.GetTimestamp(index)!.Value.ToUniversalTime(),
            ("TIMESTAMP_NTZ", TimestampArray a) => DateTime.SpecifyKind(a.GetTimestamp(index)!.Value.DateTime, DateTimeKind.Unspecified),
            (_, StringArray a) when ResolveClrType(typeName, precision) == typeof(string) => a.GetString(index),
            (_, LargeStringArray a) when ResolveClrType(typeName, precision) == typeof(string) => a.GetString(index),
            (_, BinaryArray a) when ResolveClrType(typeName, precision) == typeof(string) => Convert.ToBase64String(a.GetBytes(index)),
            _ => throw new DatabricksProviderException(
                DatabricksErrorCodes.ProtocolViolation,
                string.Create(CultureInfo.InvariantCulture, $"Databricks Arrow column of type '{array.Data.DataType.Name}' does not match '{typeName ?? "UNKNOWN"}'."))
        };
    }
}
