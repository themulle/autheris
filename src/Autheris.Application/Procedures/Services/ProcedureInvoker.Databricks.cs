namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

public sealed partial class ProcedureInvoker
{
    /// <summary>
    /// Databricks has no stored procedure command type: the call is the text <c>CALL `catalog`.`schema`.`procedure`(arg =&gt; :arg, ...)</c>.
    /// The catalog comes from the data source configuration and schema, procedure and argument names from the registered definition; every
    /// segment is validated as a plain identifier and quoted, so caller input never reaches the statement text. Every value (client and
    /// context) is a bound parameter named like its argument.
    /// </summary>
    private static void ConfigureDatabricksCall(
        DbCommand cmd,
        ProcedureDefinition definition,
        IReadOnlyDictionary<string, object?> clientValues,
        ProcedureSecurityContext security,
        DataSourceConnectionOptions connOptions)
    {
        if (definition.Kind != ProcedureKind.Procedure)
        {
            throw new InvalidOperationException(ProcedureConnectionProvider.DatabricksProcedureOnlyMessage);
        }

        string catalog = connOptions.Databricks?.Catalog ?? string.Empty;
        string callPrefix = BuildDatabricksCallTarget(catalog, definition.ProcedureName);
        var arguments = BuildArguments(cmd, definition, clientValues, security, DatabaseDialect.Databricks, string.Empty, ":");
        cmd.CommandType = CommandType.Text;
        cmd.CommandText = "CALL " + callPrefix + "(" + string.Join(", ", arguments) + ")";
    }

    /// <summary>The quoted three-part name <c>`catalog`.`schema`.`procedure`</c>; throws when a segment is not a plain identifier.</summary>
    internal static string BuildDatabricksCallTarget(string catalog, string procedureName)
    {
        if (!SqlIdentifierGuard.IsValidIdentifier(catalog) || string.Equals(catalog, "system", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(ProcedureConnectionProvider.DatabricksCatalogInvalidMessage);
        }

        EnsureIdentifier(procedureName, allowSchema: true);
        int dot = procedureName.IndexOf('.', StringComparison.Ordinal);
        return DatabaseDialect.Databricks.QuoteIdentifier(catalog) + "." +
               DatabaseDialect.Databricks.QuoteIdentifier(procedureName[..dot]) + "." +
               DatabaseDialect.Databricks.QuoteIdentifier(procedureName[(dot + 1)..]);
    }
}
