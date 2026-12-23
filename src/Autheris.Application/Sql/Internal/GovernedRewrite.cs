namespace Autheris.Application.Sql.Internal;

using System.Collections.Generic;
using Autheris.Domain.Common;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;

/// <param name="Compiled">The only SQL text that may reach a command: the output of <c>ISqlEngine.Compile</c>, every value bound.</param>
/// <param name="DeliveredRowLimit">Rows handed to the caller; the statement reads one more as probe (0 = no probe).</param>
/// <param name="VirtualFilters">Virtual filters applied per referenced table (audit).</param>
/// <param name="KeysetPage">The page continues a keyset token: its statement carries seek slots and no page offset slot.</param>
/// <param name="CallerAttributes">129 (BC-129-15): the caller attributes resolved per referenced table (audit only: ids, outcomes, reason codes).</param>
internal sealed record GovernedRewrite(
    CompiledSql Compiled,
    IReadOnlyList<TableIdentifier> AccessedTables,
    string DataSourceName,
    long DeliveredRowLimit = 0,
    IReadOnlyDictionary<string, IReadOnlyList<string>>? VirtualFilters = null,
    IReadOnlyDictionary<string, IReadOnlyList<Autheris.Domain.Model.CallerAttributeAuditEntry>>? CallerAttributes = null,
    SqlQueryMetadata? Metadata = null,
    string? PagingUnavailable = null,
    bool BindPageOffset = false,
    IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>? IndexHints = null,
    long? WriteMaxRowsPerStatement = null,
    IReadOnlyList<Autheris.Domain.Interfaces.MaskedColumnAuditEntry>? MaskedColumnsAudit = null,
    string? MetricViewHiddenCountAlias = null,
    int MetricViewMinGroupSize = 0,
    IReadOnlyList<Autheris.Application.Sql.Tree.DatasetAccessFacts>? DatasetFacts = null,
    UnknownColumnProbe? ColumnProbe = null,
    bool KeysetPage = false,
    bool InDbColumnMaskingExecuted = true)
{
    /// <summary>The grants that contributed to the decision of each accessed table, keyed by schema and table (audit and usage only).</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<Autheris.Domain.Interfaces.DecisionGrantRef>>? AccessedTableGrants { get; init; }

    /// <summary>Builds the policy snapshot of each accessed table from the decisions this rewrite used; evaluated only when a caller asks for it.</summary>
    public Func<IReadOnlyDictionary<TableIdentifier, Autheris.Domain.Model.AsyncJobTablePolicySnapshot>>? PolicySnapshots { get; init; }
}

/// <summary>
/// What the executor needs to name an unknown column after the provider rejected the statement: the original client text and the catalog
/// columns (every one, hidden included) of the referenced tables. Present only when every table of the statement is fully visible to the caller.
/// </summary>
internal sealed record UnknownColumnProbe(string ClientSql, IReadOnlySet<string> CatalogColumns);

/// <summary>
/// Collects the DML classification during governance so that executed AND rejected DML can be audited.
/// </summary>
internal sealed class DmlAuditContext
{
    public SqlStatementType? StatementType { get; set; }

    public IReadOnlyList<string> Tables { get; set; } = [];

    /// <summary>the analysis found a<c>WITH RECURSIVE</c>; known before any compile, so rejection audits can carry the flag.</summary>
    public bool HasRecursiveCte { get; set; }

    /// <summary>The Stage-1 analysis of the statement once it succeeded; rejection audits take the cost estimate from it instead of parsing again.</summary>
    public SqlQueryMetadata? Analysis { get; set; }

    public bool IsDml => StatementType is SqlStatementType.Insert or SqlStatementType.Update or SqlStatementType.Delete;
}
