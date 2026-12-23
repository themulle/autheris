namespace Autheris.Application.Sql.Interfaces;

using System;
using System.Collections.Generic;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;

/// <summary>Table-level facts a calling channel records itself, so the governed executors do not record them a second time.</summary>
[Flags]
public enum CallerRecordedFacts
{
    None = 0,

    /// <summary>The caller writes its own table-level audit entry for the tables it reads.</summary>
    Audit = 1,

    /// <summary>The caller records its own usage fact for the tables it reads.</summary>
    Usage = 2,

    Both = Audit | Usage
}

/// <summary>One table a statement read: the catalog identifier, the data source it was read from and the grants behind the access decision.</summary>
internal readonly record struct StatementTable(TableIdentifier Table, string DataSource, IReadOnlyList<DecisionGrantRef>? Grants);

/// <summary>What a completed read statement consumed: the rows it delivered (when measured), its admitted cost and the source statistics.</summary>
internal sealed record StatementReadOutcome(
    IReadOnlyList<StatementTable> Tables,
    long Rows,
    bool RowsMeasured,
    long AnalysisCost,
    SourceExecutionStats Source);
