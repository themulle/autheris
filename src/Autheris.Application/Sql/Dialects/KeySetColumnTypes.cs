namespace Autheris.Application.Sql.Dialects;

using System;
using System.Collections.Generic;
using Autheris.Domain.Common;

/// <summary>What the keys of a join are. <see cref="None"/>: they are never sent to the source, the table is read whole.</summary>
internal enum KeySetKind
{
    None,
    Number,
    Text,
    UniqueIdentifier
}

/// <summary>The declared column types whose values a database accepts as parameters of an IN list and compares like the engine or more tolerantly.</summary>
internal static class KeySetColumnTypes
{
    private static readonly HashSet<string> Numbers = new(StringComparer.Ordinal)
    {
        "tinyint", "smallint", "integer", "int", "bigint", "int2", "int4", "int8", "decimal", "numeric", "number"
    };

    private static readonly HashSet<string> Texts = new(StringComparer.Ordinal)
    {
        "varchar", "nvarchar", "varchar2", "nvarchar2", "string", "character varying"
    };

    public static KeySetKind KindOf(DatabaseDialect dialect, string? type)
    {
        var name = BaseName(type);
        if (Numbers.Contains(name) || (name == "long" && dialect == DatabaseDialect.Databricks))
        {
            return KeySetKind.Number;
        }

        // SQL Server cannot compare its text type with a value.
        if (Texts.Contains(name) || (name == "text" && dialect != DatabaseDialect.SqlServer))
        {
            return KeySetKind.Text;
        }

        return name == "uniqueidentifier" && dialect == DatabaseDialect.SqlServer ? KeySetKind.UniqueIdentifier : KeySetKind.None;
    }

    private static string BaseName(string? type)
    {
        var name = (type ?? string.Empty).Trim().ToLowerInvariant();
        var arguments = name.IndexOf('(', StringComparison.Ordinal);
        return arguments < 0 ? name : (name[..arguments] + name[(name.IndexOf(')', StringComparison.Ordinal) + 1)..]).Trim();
    }
}
