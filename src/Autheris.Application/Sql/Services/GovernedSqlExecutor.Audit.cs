namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine.Ast.Emit;

public sealed partial class GovernedSqlExecutor
{
    private Task RecordDmlAuditAsync(
        ClaimsPrincipal user,
        string dsName,
        DmlAuditContext dmlContext,
        string eventType,
        string decision,
        CompiledSql? compiled,
        int? affectedRows,
        string? reason,
        bool synthetic,
        string? originalSql = null,
        IReadOnlyDictionary<string, object?>? clientValues = null,
        (string DenyCode, string? PolicyReason)? denial = null) =>
        RecordDmlAuditCoreAsync(user, dsName, dmlContext, eventType, decision, compiled, affectedRows, reason, synthetic,
            originalSql, clientValues, denial, CancellationToken.None);

    private async Task RecordDmlAuditCoreAsync(
        ClaimsPrincipal user,
        string dsName,
        DmlAuditContext dmlContext,
        string eventType,
        string decision,
        CompiledSql? compiled,
        int? affectedRows,
        string? reason,
        bool synthetic,
        string? originalSql,
        IReadOnlyDictionary<string, object?>? clientValues,
        (string DenyCode, string? PolicyReason)? denial,
        CancellationToken ct)
    {
        var fields = new Dictionary<string, object?>
        {
            ["statementType"] = dmlContext.StatementType?.ToString(),
            ["tables"] = dmlContext.Tables,
            ["dataSource"] = dsName,
            ["affectedRows"] = affectedRows,
            ["maxAffectedRows"] = _options.Value.WebSql.MaxAffectedRows,
            ["reason"] = reason,
            ["synthetic"] = synthetic
        };
        if (denial is { } d)
        {
            // the closed refusal code (and the policy rule behind it) next to the reason, so an operator can tell refusals apart
            fields["denyCode"] = d.DenyCode;
            if (d.PolicyReason is not null)
            {
                fields["policyReason"] = d.PolicyReason;
            }
        }

        if (compiled is null && dmlContext.HasRecursiveCte)
        {
            fields["recursiveCte"] = true;   // a rejection before the compile still carries the flag
        }

        if (compiled is not null)
        {
            AddCompiledAuditFields(fields, compiled);
            if (dmlContext.IsDml)
            {
                // The keyed digest of the new values: it ties the record to the exact values written without storing any of them.
                fields["sql.bound_values_digest"] = _digester.ComputeBoundValues(compiled, clientValues);
            }
        }
        else if (originalSql is not null)
        {
            // A statement rejected before it compiled has no digest; the hash of its (literal-free) original text identifies it.
            fields["originalSqlHash"] = _digester.Anonymize(originalSql).OriginalSqlHash;
        }

        await _auditWriter.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = eventType,
            ActorSid = user.GetUserSid() ?? new Sid("anonymous"),
            TargetTable = string.Join(",", dmlContext.Tables),
            Decision = decision,
            TraceId = TraceContextResolver.GetCurrentTraceId(),
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(fields)
            // M-1: a DML audit never takes the request token. The statement may already be committed; a client that disconnects must not
            // leave it without its audit record. Only the pre-commit outcome audit passes a timeout-only token (an expiry rolls back).
        }, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// The record of a DML statement that stopped in the executor without a DML audit record: <c>WEBSQL_DML_REJECTED</c> with the closed
    /// deny code before the write-ahead intent record, <c>WEBSQL_DML_FAILED</c> after it. A failing audit store does not replace the
    /// statement's own error (logged and counted, as for the other DML failure records).
    /// </summary>
    private async Task RecordUnauditedDmlStopAsync(
        ClaimsPrincipal user,
        string dsName,
        DmlAuditContext dmlContext,
        CompiledSql compiled,
        Exception error,
        Exception reported,
        bool intentRecorded)
    {
        try
        {
            if (intentRecorded)
            {
                await RecordDmlAuditAsync(user, dsName, dmlContext, AuditEventTypes.WebSqlDmlFailed, "DENY", compiled,
                    affectedRows: null, reason: error.GetType().Name, synthetic: false).ConfigureAwait(false);
            }
            else
            {
                var denial = DmlDenyCodes.Classify(reported);
                await RecordDmlAuditAsync(user, dsName, dmlContext, AuditEventTypes.WebSqlDmlRejected, "DENY", compiled,
                    affectedRows: null, reason: denial.DenyCode, synthetic: false, denial: denial).ConfigureAwait(false);
            }

            DmlRejectionAudit.MarkAudited(error);
        }
        catch (Exception auditEx)
        {
            GatewayDiagnostics.DmlAuditFailedCounter.Add(1);
            _logger?.LogCritical(auditEx, "WebSQL DML refusal audit could not be written on data source {DataSource}.", dsName);
        }
    }

    private void AddDeniedRequestFields(AuditDetailsBuilder details, GovernedSqlQueryRequest request, DmlAuditContext dmlContext)
    {
        if (request.MaskedAggregates == TrinoSqlEngine.MaskedAggregateMode.Null)
        {
            details.WithField(MaskedAggregatesOption.PropertyName, MaskedAggregatesOption.NullValue);
        }

        var session = new Dictionary<string, object?>();
        GovernedQueryAuditFields.AddClientSession(session, request);
        foreach (var (name, value) in session)
        {
            details.WithField(name, value);
        }

        // never parsed again on the deny path: the estimate exists only when Stage 1 of this request produced an analysis
        if (dmlContext.Analysis is { } stage1)
        {
            details.WithField("estimatedCost", CalculateEstimatedCost(request, stage1, page: null));
        }

        if (dmlContext.HasRecursiveCte)
        {
            details.WithField("recursiveCte", true);   // 09
        }
    }

    private static void AddListAuditField(Dictionary<string, object?> fields, CompiledSql compiled, IReadOnlyDictionary<string, object?>? clientValues)
    {
        SortedDictionary<string, int>? lists = null;
        foreach (var slot in compiled.Parameters)
        {
            if (slot is { Origin: ParameterOrigin.ClientNamed, ListCount: { } count, SourceName: { } name })
            {
                (lists ??= new SortedDictionary<string, int>(StringComparer.Ordinal))[name] = count;
            }
        }

        if (lists is not null)
        {
            fields["list_params"] = lists;
        }

        if (clientValues is not null)
        {
            SortedSet<string>? empty = null;
            foreach (var (name, value) in clientValues)
            {
                if (value is ClientListValue { Count: 0 } && SqlIdentifierGuard.IsValidIdentifier(name, maxLength: 64))
                {
                    (empty ??= new SortedSet<string>(StringComparer.Ordinal)).Add(name.ToLowerInvariant());
                }
            }

            if (empty is not null)
            {
                fields["list_params_empty"] = empty.ToArray();
            }
        }
    }

    private void AddCompiledAuditFields(Dictionary<string, object?> fields, CompiledSql compiled, IReadOnlyDictionary<string, object?>? clientValues = null)
    {
        fields["compiler_version"] = compiled.CompilerVersion;
        fields["dialect"] = compiled.Dialect.ToString();
        fields["bind_count"] = compiled.Parameters.Length;
        if (compiled.HasRecursiveCte)
        {
            fields["recursiveCte"] = true;
        }

        AddListAuditField(fields, compiled, clientValues);
        fields["sql.compiled_digest"] = _digester.Compute(compiled);
        if (_options.Value.Audit.StoreCompiledSql)
        {
            fields["compiledSql"] = compiled.Sql;
        }
    }

    internal static void AddDatabricksAuditFields(
        Dictionary<string, object?> fields,
        Autheris.Domain.Options.DatabricksDataSourceOptions db,
        IKeyVaultSecretProvider? secrets = null,
        IHostEnvironment? environment = null,
        ILogger? logger = null)
    {
        fields["auth.mode"] = db.Auth.Mode.ToString();
        if (db.Auth.Mode == Autheris.Domain.Options.DatabricksAuthMode.OAuthM2M)
        {
            var clientId = db.Auth.ClientId;
            if (!string.IsNullOrWhiteSpace(clientId))
            {
                fields["auth.clientId"] = clientId;
            }
        }
        else if (db.Auth.Mode == Autheris.Domain.Options.DatabricksAuthMode.Pat)
        {
            var patRef = db.Auth.PatRef;
            if (!string.IsNullOrWhiteSpace(patRef))
            {
                var pat = Autheris.Application.Security.SecretReferenceResolver.Resolve(secrets, patRef, environment, allowPlaintextInDevelopment: false, logger, "Databricks PAT");
                if (!string.IsNullOrWhiteSpace(pat))
                {
                    var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(pat)));
                    fields["auth.tokenFingerprint"] = hash[..16].ToLowerInvariant();
                }
            }
        }
    }
}
