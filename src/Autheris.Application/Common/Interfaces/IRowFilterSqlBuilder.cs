using System.Collections.Generic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Application.Common.Interfaces;

public sealed record ParameterizedRowFilter(string? Sql, IReadOnlyDictionary<string, object?> Parameters);

public interface IRowFilterSqlBuilder
{
    string FormatCondition(ConsentRowFilter filter, DatabaseDialect dialect, bool isDeny = false);

    string? BuildCombinedRowFilter(
        IReadOnlyList<Consent> aConsents,
        IReadOnlyList<Consent> dConsents,
        DatabaseDialect dialect);

    ParameterizedRowFilter BuildCombinedRowFilterParameterized(
        IReadOnlyList<Consent> aConsents,
        IReadOnlyList<Consent> dConsents,
        DatabaseDialect dialect);
}
