namespace Autheris.GraphQL.Catalog;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using Autheris.GraphQL.Interceptors;
using Autheris.GraphQL.Security;
using HotChocolate;
using HotChocolate.Language;
using HotChocolate.Resolvers;
using HotChocolate.Types;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

internal sealed record ProcedureGraphQlArgument(
    string GraphQlName,
    string ParameterName,
    string ScalarName,
    bool IsRequired,
    string? Description);

internal sealed record ProcedureGraphQlColumn(
    string FieldName,
    string ColumnName,
    CatalogFieldType FieldType);

internal sealed record ProcedureGraphQlDescriptor(
    string ProcedureName,
    string QueryFieldName,
    string RowTypeName,
    string ResultTypeName,
    string LogicalSource,
    string Description,
    IReadOnlyList<ProcedureGraphQlArgument> Arguments,
    IReadOnlyList<ProcedureGraphQlColumn> Columns);

/// <summary>
/// Builds typed GraphQL query fields and result types for active read-only governed stored procedures,
/// delegating execution 1:1 to <see cref="IProcedureExecutionService"/>. Write-mode procedures are excluded.
/// </summary>
internal static class ProcedureGraphQlTypes
{
    private const string NotFoundMessage = "Procedure endpoint not found.";
    private const string UnavailableMessage = "Procedure endpoint is currently unavailable.";
    private const string InvalidArgumentsMessage = "The procedure arguments are invalid.";
    private const string TransportDeniedMessage = "Access to the data source is not allowed over this transport.";
    private const string ThrottledMessage = "Too many concurrent requests. Retry later.";
    private const string InternalErrorMessage = "An internal error occurred.";

    public static IReadOnlyList<ProcedureGraphQlDescriptor> BuildDescriptors(
        IReadOnlyList<RegisteredProcedure> activeReadOnly,
        ISet<string>? reservedNames = null,
        ILogger? logger = null)
    {
        if (activeReadOnly.Count == 0)
        {
            return [];
        }

        var descriptors = new List<ProcedureGraphQlDescriptor>(activeReadOnly.Count);
        var usedTypeNames = reservedNames is null
            ? new HashSet<string>(StringComparer.Ordinal)
            : new HashSet<string>(reservedNames, StringComparer.Ordinal);
        var usedQueryFields = new HashSet<string>(StringComparer.Ordinal);

        foreach (var registered in activeReadOnly)
        {
            if (registered.State != ProcedureState.Active || registered.Definition.Mode != ProcedureMode.Read)
            {
                continue;
            }

            var def = registered.Definition;
            var columns = BuildColumns(registered);
            if (columns.Count == 0)
            {
                logger?.LogDebug(
                    "GraphQL catalog schema: procedure '{Procedure}' has no declared output columns and is omitted from GraphQL.",
                    def.Name);
                continue;
            }

            var sanitized = CatalogSchemaModel.SanitizeGraphQlName(def.Name);
            var queryFieldName = "procedure_" + sanitized;
            var rowTypeName = "Procedure_" + sanitized + "_Row";
            var resultTypeName = "Procedure_" + sanitized + "_Result";

            if (!usedQueryFields.Add(queryFieldName) ||
                usedTypeNames.Contains(rowTypeName) ||
                usedTypeNames.Contains(resultTypeName))
            {
                logger?.LogWarning(
                    "GraphQL catalog schema: procedure '{Procedure}' collides with an existing GraphQL name and is omitted.",
                    def.Name);
                continue;
            }

            usedTypeNames.Add(rowTypeName);
            usedTypeNames.Add(resultTypeName);

            var arguments = BuildArguments(def);
            var logicalSource = string.IsNullOrWhiteSpace(def.DataSource) ? def.CatalogDomain : def.DataSource;
            var description = !string.IsNullOrWhiteSpace(def.Summary)
                ? def.Summary
                : $"Execute governed read-only stored procedure '{def.Name}'.";

            descriptors.Add(new ProcedureGraphQlDescriptor(
                def.Name,
                queryFieldName,
                rowTypeName,
                resultTypeName,
                logicalSource,
                description,
                arguments,
                columns));
        }

        return descriptors;
    }

    public static void RegisterTypes(
        List<ITypeSystemMember> types,
        IReadOnlyList<ProcedureGraphQlDescriptor> procedures)
    {
        foreach (var proc in procedures)
        {
            types.Add(new ObjectType(d =>
            {
                d.Name(proc.RowTypeName);
                d.Description($"Governed output row of stored procedure '{proc.ProcedureName}'.");

                foreach (var col in proc.Columns)
                {
                    var scalarName = CatalogGraphQlTypeModule.GetScalarName(col.FieldType);
                    d.Field(col.FieldName)
                        .Type(new NamedTypeNode(scalarName))
                        .Resolve(ctx => ResolveColumnValue(ctx, col));
                }
            }));

            types.Add(new ObjectType(d =>
            {
                d.Name(proc.ResultTypeName);
                d.Description($"Governed execution result of stored procedure '{proc.ProcedureName}'.");

                d.Field("rows")
                    .Type(new NonNullTypeNode(new ListTypeNode(new NonNullTypeNode(new NamedTypeNode(proc.RowTypeName)))))
                    .Resolve(ctx => ctx.Parent<GovernedProcedureResult>().Rows);

                d.Field("rowCount")
                    .Type(new NonNullTypeNode(new NamedTypeNode("Int")))
                    .Resolve(ctx => ctx.Parent<GovernedProcedureResult>().RowCount);

                d.Field("truncated")
                    .Type(new NonNullTypeNode(new NamedTypeNode("Boolean")))
                    .Resolve(ctx => ctx.Parent<GovernedProcedureResult>().Truncated);
            }));
        }
    }

    public static void AddQueryFields(
        IObjectTypeDescriptor query,
        IReadOnlyList<ProcedureGraphQlDescriptor> procedures)
    {
        foreach (var proc in procedures)
        {
            var field = query.Field(proc.QueryFieldName)
                .Description(proc.Description)
                .Type(new NonNullTypeNode(new NamedTypeNode(proc.ResultTypeName)));

            bool hasLimitArg = false;
            foreach (var arg in proc.Arguments)
            {
                if (string.Equals(arg.GraphQlName, "limit", StringComparison.OrdinalIgnoreCase))
                {
                    hasLimitArg = true;
                }

                ITypeNode argType = arg.IsRequired
                    ? new NonNullTypeNode(new NamedTypeNode(arg.ScalarName))
                    : new NamedTypeNode(arg.ScalarName);

                field.Argument(arg.GraphQlName, a =>
                {
                    a.Type(argType);
                    if (!string.IsNullOrWhiteSpace(arg.Description))
                    {
                        a.Description(arg.Description);
                    }
                });
            }

            if (!hasLimitArg)
            {
                field.Argument("limit", a => a
                    .Type(new NamedTypeNode("Int"))
                    .Description("Maximum number of rows to return (clamped to the configured maximum)."));
            }

            var captured = proc;
            field.Resolve(async ctx => await ResolveProcedureAsync(ctx, captured).ConfigureAwait(false));
            field.Extend().OnBeforeCreate(definition =>
            {
                definition.Features.Set(new TransportSourceFeature(captured.LogicalSource));
                definition.Features.Set(new ProcedureRootFieldFeature(captured.ProcedureName));
            });
        }
    }

    public static string ComputeFingerprint(IReadOnlyList<RegisteredProcedure> activeReadOnly)
    {
        if (activeReadOnly.Count == 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder();
        foreach (var reg in activeReadOnly)
        {
            if (reg.State != ProcedureState.Active || reg.Definition.Mode != ProcedureMode.Read)
            {
                continue;
            }

            var def = reg.Definition;
            sb.Append(def.Name).Append('|').Append(def.CatalogDomain).Append('|');
            foreach (var p in def.Parameters)
            {
                sb.Append(p.Name).Append(':').Append(p.SqlType).Append(':').Append(p.IsRequired ? '1' : '0').Append(',');
            }

            sb.Append("->");
            foreach (var col in BuildColumns(reg))
            {
                sb.Append(col.FieldName).Append(':').Append(col.FieldType).Append(',');
            }

            sb.Append(';');
        }

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
    }

    private static List<ProcedureGraphQlColumn> BuildColumns(RegisteredProcedure registered)
    {
        var def = registered.Definition;
        var rawColumns = registered.Validation?.ResultColumns is { Count: > 0 } validated
            ? validated
            : def.DeclaredOutputs;

        var columns = new List<ProcedureGraphQlColumn>();
        var usedNames = new HashSet<string>(StringComparer.Ordinal);
        bool requireCleared = def.ResultTable is null && string.IsNullOrWhiteSpace(def.ProductSchema);

        foreach (var colName in rawColumns)
        {
            if (string.IsNullOrWhiteSpace(colName))
            {
                continue;
            }

            if (requireCleared && !def.ClearedResultColumns.Contains(colName, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            var fieldName = CatalogSchemaModel.SanitizeGraphQlName(colName);
            int suffix = 2;
            while (!usedNames.Add(fieldName))
            {
                fieldName = $"{CatalogSchemaModel.SanitizeGraphQlName(colName)}_{suffix++}";
            }

            var fieldType = def.DeclaredOutputTypes.TryGetValue(colName, out var sqlType)
                ? CatalogSchemaModel.MapDataType(sqlType)
                : CatalogFieldType.String;

            columns.Add(new ProcedureGraphQlColumn(fieldName, colName, fieldType));
        }

        return columns;
    }

    private static List<ProcedureGraphQlArgument> BuildArguments(ProcedureDefinition def)
    {
        var args = new List<ProcedureGraphQlArgument>(def.Parameters.Count);
        var usedNames = new HashSet<string>(StringComparer.Ordinal);

        foreach (var p in def.Parameters)
        {
            var argName = CatalogSchemaModel.SanitizeGraphQlName(p.Name);
            int suffix = 2;
            while (!usedNames.Add(argName))
            {
                argName = $"{CatalogSchemaModel.SanitizeGraphQlName(p.Name)}_{suffix++}";
            }

            args.Add(new ProcedureGraphQlArgument(
                argName,
                p.Name,
                MapParameterScalar(p),
                p.IsRequired,
                p.Description));
        }

        return args;
    }

    private static string MapParameterScalar(ProcedureParameter p)
    {
        if (p.ClrType == typeof(int) || p.ClrType == typeof(short) || p.ClrType == typeof(byte))
        {
            return "Int";
        }

        if (p.ClrType == typeof(long))
        {
            return "Long";
        }

        if (p.ClrType == typeof(double) || p.ClrType == typeof(float))
        {
            return "Float";
        }

        if (p.ClrType == typeof(decimal))
        {
            return "Decimal";
        }

        if (p.ClrType == typeof(bool))
        {
            return "Boolean";
        }

        return "String";
    }

    private static async Task<GovernedProcedureResult> ResolveProcedureAsync(
        IResolverContext ctx,
        ProcedureGraphQlDescriptor proc)
    {
        var executionService = ctx.Services.GetService<IProcedureExecutionService>();
        if (executionService is null)
        {
            throw CreateGraphQlError("SERVICE_UNAVAILABLE", UnavailableMessage);
        }

        var accessor = ctx.Services.GetService<IHttpContextAccessor>();
        var principal = GraphQlCallerPrincipal.Resolve(ctx, accessor);
        var tenantId = ResolveTenantId(ctx, accessor, principal);

        var inputs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var arg in proc.Arguments)
        {
            var val = ctx.ArgumentValue<object?>(arg.GraphQlName);
            if (val is not null)
            {
                inputs[arg.ParameterName] = val;
            }
        }

        if (ctx.Selection.Arguments.ContainsName("limit"))
        {
            var limit = ctx.ArgumentValue<int?>("limit");
            if (limit.HasValue)
            {
                inputs["limit"] = limit.Value;
            }
        }

        try
        {
            // GraphQL queries never enter a write ProcedureCallScope (stays Unspecified), so write procedures are always refused.
            return await executionService.ExecuteAsync(
                proc.ProcedureName,
                inputs,
                principal,
                tenantId,
                ctx.RequestAborted).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.HitLStepUpRequiredException ex)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetMessage(Autheris.Domain.Exceptions.HitLStepUpRequiredException.FixedMessage)
                .SetCode(Autheris.Domain.Exceptions.HitLStepUpRequiredException.Code)
                .SetExtension("ticketId", ex.TicketId)
                .Build());
        }
        catch (Autheris.Domain.Exceptions.GatewayForbiddenException)
        {
            throw CreateGraphQlError("ACCESS_DENIED", "Access denied.");
        }
        catch (KeyNotFoundException)
        {
            throw CreateGraphQlError("NOT_FOUND", NotFoundMessage);
        }
        catch (ProcedureUnavailableException)
        {
            throw CreateGraphQlError("SERVICE_UNAVAILABLE", UnavailableMessage);
        }
        catch (TransportNotAllowedException)
        {
            throw CreateGraphQlError("TRANSPORT_NOT_ALLOWED", TransportDeniedMessage);
        }
        catch (GatewayThrottledException)
        {
            throw CreateGraphQlError("TOO_MANY_REQUESTS", ThrottledMessage);
        }
        catch (ArgumentException)
        {
            throw CreateGraphQlError("PROCEDURE_ARGUMENT_INVALID", InvalidArgumentsMessage);
        }
        catch (ProcedureBusinessException ex)
        {
            var code = ex.MappedCode is { } mapped && mapped.StartsWith("PROCEDURE_", StringComparison.Ordinal)
                ? mapped
                : "PROCEDURE_REJECTED";
            var message = string.IsNullOrWhiteSpace(ex.MappedMessage)
                ? ProcedureBusinessException.FixedMessage
                : ex.MappedMessage;
            throw CreateGraphQlError(code, message);
        }
        catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested)
        {
            throw;
        }
        catch (DbException)
        {
            throw CreateGraphQlError("INTERNAL_ERROR", InternalErrorMessage);
        }
        catch (Exception ex) when (ex is not GraphQLException)
        {
            throw CreateGraphQlError("INTERNAL_ERROR", InternalErrorMessage);
        }
    }

    private static TenantId ResolveTenantId(
        IResolverContext ctx,
        IHttpContextAccessor? accessor,
        System.Security.Claims.ClaimsPrincipal principal)
    {
        if (ctx.ContextData.TryGetValue(nameof(CallerSecurityContext), out var secObj) && secObj is CallerSecurityContext secCtx)
        {
            return secCtx.TenantId;
        }

        var contextTenant = GraphQlCallerPrincipal.ResolveContextTenantId(ctx, accessor);
        if (contextTenant != default)
        {
            return contextTenant;
        }

        var claimTenant = TenantClaimReader.Read(principal);
        if (claimTenant.Kind == ClaimTenantKind.Valid)
        {
            return claimTenant.Tenant;
        }

        if (claimTenant.Kind == ClaimTenantKind.Invalid)
        {
            throw CreateGraphQlError("TENANT_INVALID", "Tenant claim is invalid.");
        }

        return default;
    }

    private static object? ResolveColumnValue(IResolverContext ctx, ProcedureGraphQlColumn col)
    {
        var row = ctx.Parent<IReadOnlyDictionary<string, object?>>();
        if (!row.TryGetValue(col.ColumnName, out var value) || value is null || value is DBNull)
        {
            return null;
        }

        var inv = CultureInfo.InvariantCulture;
        return col.FieldType switch
        {
            CatalogFieldType.Int => value switch
            {
                int n => n,
                short s => (int)s,
                byte b => (int)b,
                long l when l is >= int.MinValue and <= int.MaxValue => (int)l,
                string text => int.TryParse(text, NumberStyles.Integer, inv, out var parsed) ? parsed : null,
                _ => int.TryParse(Convert.ToString(value, inv), NumberStyles.Integer, inv, out var parsed) ? parsed : null
            },
            CatalogFieldType.Long => value switch
            {
                long l => l,
                int n => (long)n,
                short s => (long)s,
                byte b => (long)b,
                string text => long.TryParse(text, NumberStyles.Integer, inv, out var parsed) ? parsed : null,
                _ => long.TryParse(Convert.ToString(value, inv), NumberStyles.Integer, inv, out var parsed) ? parsed : null
            },
            CatalogFieldType.Float => value switch
            {
                double d => d,
                float f => (double)f,
                decimal m => (double)m,
                int n => (double)n,
                long l => (double)l,
                string text => double.TryParse(text, NumberStyles.Float | NumberStyles.AllowThousands, inv, out var parsed) ? parsed : null,
                _ => double.TryParse(Convert.ToString(value, inv), NumberStyles.Float | NumberStyles.AllowThousands, inv, out var parsed) ? parsed : null
            },
            CatalogFieldType.Decimal => value switch
            {
                decimal m => m,
                int n => (decimal)n,
                long l => (decimal)l,
                double d => Convert.ToDecimal(d, inv),
                float f => Convert.ToDecimal(f, inv),
                string text => decimal.TryParse(text, NumberStyles.Number, inv, out var parsed) ? parsed : null,
                _ => decimal.TryParse(Convert.ToString(value, inv), NumberStyles.Number, inv, out var parsed) ? parsed : null
            },
            CatalogFieldType.Boolean => value switch
            {
                bool b => b,
                int n => n != 0,
                long l => l != 0,
                string text => string.Equals(text, "true", StringComparison.OrdinalIgnoreCase) || text == "1"
                    ? true
                    : (string.Equals(text, "false", StringComparison.OrdinalIgnoreCase) || text == "0" ? false : null),
                _ => null
            },
            CatalogFieldType.DateTime => value switch
            {
                DateTime dt => dt.ToString("O", inv),
                DateTimeOffset dto => dto.ToString("O", inv),
                DateOnly d => d.ToString("yyyy-MM-dd", inv),
                string text => text,
                _ => Convert.ToString(value, inv)
            },
            _ => value is string sVal ? sVal : Convert.ToString(value, inv)
        };
    }

    private static GraphQLException CreateGraphQlError(string code, string message) =>
        new(ErrorBuilder.New().SetMessage(message).SetCode(code).Build());
}
