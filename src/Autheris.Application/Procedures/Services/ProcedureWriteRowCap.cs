namespace Autheris.Application.Procedures.Services;

using System.Collections.Generic;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// The affected-row cap (<c>MaxRowsPerStatement</c>) of the execute-write grants of a write procedure: the strictest cap applies, SQL Server
/// rolls a call over it back, and a data source that cannot roll the call back (Databricks) refuses a capped call before any database access.
/// </summary>
public static class ProcedureWriteRowCap
{
    /// <summary>Audit reason of a write refused because its execute-write grant carries a row cap the data source cannot enforce.</summary>
    public const string UnenforceableReason = "write-row-cap-unenforceable";

    /// <summary>Error code of that refusal (the HTTP answer stays the generic access denial).</summary>
    public const string UnenforceableCode = "WRITE_ROW_CAP_UNENFORCEABLE";

    /// <summary>Audit reason of a write rolled back because it affected more rows than its execute-write grant allows (or reported no count).</summary>
    public const string ExceededReason = "write-row-cap-exceeded";

    /// <summary>Error code of that refusal (the HTTP answer stays the generic access denial).</summary>
    public const string ExceededCode = "WRITE_ROW_CAP_EXCEEDED";

    private const string UnenforceableMessage = "The execute-write grant limits the affected rows, which cannot be enforced for a Databricks procedure.";

    /// <summary>The strictest row cap of the execute-write grants; null when none carries one.</summary>
    public static long? Strictest(IEnumerable<TableWriteDecision?> grants)
    {
        long? cap = null;
        foreach (var grant in grants)
        {
            if (grant?.MaxRowsPerStatement is { } grantCap && (cap is null || grantCap < cap))
            {
                cap = grantCap;
            }
        }

        return cap;
    }

    /// <summary>The refusal of a capped call on a data source that cannot roll it back.</summary>
    public static GatewayForbiddenException Unenforceable() => new(UnenforceableMessage, UnenforceableCode);

    /// <summary>The refusal of a call that was rolled back over the cap.</summary>
    public static GatewayForbiddenException Exceeded() => new(ProcedureWriteRowCapExceededException.FixedMessage, ExceededCode);

    /// <summary>The audit details of a call rolled back over the cap (counts only, never a value).</summary>
    public static object ExceededDetails(DataProduct product, ProcedureWriteRowCapExceededException ex) => new
    {
        productId = product.Id,
        definitionHash = product.DefinitionHash,
        outcome = "rolled-back",
        reason = ExceededReason,
        rowsAffected = ex.RowsAffected,
        maxRowsPerStatement = ex.MaxAffectedRows
    };
}
