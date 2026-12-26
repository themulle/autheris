namespace Autheris.Application.Sql.Federation.KeySet;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Dialects;
using Autheris.Application.Sql.Federation.Pushdown;
using Autheris.Domain.Model;

/// <summary>
/// Which join columns may be compared at the source instead of in the engine. The source must accept the key as a parameter and return at least
/// every row whose key equals it. That holds for exact numbers with exact numbers, for variable-length text with such text, and for
/// <c>uniqueidentifier</c> inside SQL Server, which converts the text of the key. Every other type, and a type the catalog does not know, is
/// read whole: a staged date, time or binary value is a text that its source does not compare with the column.
/// </summary>
internal static class KeySetTypes
{
    /// <summary>The common kind of the two join columns, or <see cref="KeySetKind.None"/>.</summary>
    public static KeySetKind Common(TableMetadata driving, string drivingColumn, TableMetadata driven, string drivenColumn)
    {
        var kind = KeySetColumnTypes.KindOf(driven.Dialect, driven.GetColumn(drivenColumn)?.DataType);
        return kind == KeySetColumnTypes.KindOf(driving.Dialect, driving.GetColumn(drivingColumn)?.DataType) ? kind : KeySetKind.None;
    }

    /// <summary>True when the values that were read are of the kind the catalog declares: a wrongly declared column is read whole.</summary>
    public static bool AreOfKind(KeySetKind kind, IReadOnlyList<object> keys) => kind switch
    {
        KeySetKind.Number => keys.All(static k => k is int or long or decimal or short or byte or sbyte or ushort or uint),
        KeySetKind.Text => keys.All(static k => k is string),
        KeySetKind.UniqueIdentifier => keys.All(static k => k is Guid),
        _ => false
    };

    /// <summary>
    /// Whether keys of different batches never select the same row. A collation may treat different texts as equal (case, accents, width, trailing
    /// spaces), so text needs a single batch unless the column is declared to compare exactly.
    /// </summary>
    public static bool MayBeSplit(KeySetKind kind, TableColumn? drivenColumn) =>
        kind != KeySetKind.Text || PushabilityMatrix.HasExactCompareHint(drivenColumn);
}
