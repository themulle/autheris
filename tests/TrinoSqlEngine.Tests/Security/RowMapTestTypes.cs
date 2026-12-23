namespace TrinoSqlEngine.Tests.Security;

/// <summary>Catalog types for the columns of a test row map, taken from the CLR type of each value (a null is an integer, so that it never makes the column a string column).</summary>
internal static class RowMapTestTypes
{
    public static IReadOnlyDictionary<string, string> Of(params (string Column, string Type)[] columns) =>
        columns.ToDictionary(c => c.Column, c => c.Type, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyDictionary<string, string> For(IReadOnlyDictionary<string, object?>? row)
    {
        var types = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (row is null) return types;
        foreach (var (name, value) in row)
        {
            types[name] = value switch
            {
                sbyte or byte or short or ushort or int or uint or long or ulong => "bigint",
                decimal => "decimal(38,10)",
                double or float => "double precision",
                bool => "boolean",
                Guid => "uuid",
                DateTime => "timestamp",
                DateTimeOffset => "timestamp with time zone",
                DateOnly => "date",
                null => "bigint",
                _ => "varchar(100)"
            };
        }

        return types;
    }
}
