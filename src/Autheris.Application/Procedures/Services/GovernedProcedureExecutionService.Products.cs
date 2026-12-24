namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;
using TableDecision = (Autheris.Domain.Interfaces.TableAccessDecision Decision, Autheris.Domain.Model.TableMetadata Meta, System.Collections.Generic.IReadOnlySet<string>? SensitivityOnlyMasked);

/// <summary>
/// A read procedure exposed as a data product: the execute decision on the product object (grants, denies and hard row policies of the
/// product only) replaces the consent lookup on the governed table set. The result columns are the declared outputs, masked unless the
/// procedure declares a column clear-eligible and the product grant carries a clear rule. Autheris adds no transaction or connection limit.
/// </summary>
public sealed partial class GovernedProcedureExecutionService
{
    private readonly Autheris.Application.Products.IDataProductRepository? _products;

    private static bool IsProduct(ProcedureDefinition definition) => !string.IsNullOrWhiteSpace(definition.ProductSchema);

    /// <summary>
    /// The product decision of the caller. Any failure (no store, no product of kind procedure, retired product, a read procedure without
    /// declared output, no grant, a row policy on the product result) is "not visible". A write procedure returns no rows and needs no output. A row policy cannot be pushed into a procedure and the result rows are
    /// not staged yet, so a product with one is not served instead of being served unfiltered.
    /// </summary>
    private async Task<ProcedureVisibility> EvaluateProductVisibilityAsync(
        ProcedureDefinition definition,
        ClaimsPrincipal user,
        Sid userSid,
        bool consentBypassed,
        CancellationToken ct,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables = null)
    {
        if (_products == null || (_tableRepository == null && knownTables == null) || (definition.Mode == ProcedureMode.Read && definition.DeclaredOutputs.Count == 0))
        {
            return ProcedureVisibility.Hidden("product");
        }

        var schema = definition.ProductSchema!.Trim().ToLowerInvariant();
        var name = definition.Name.ToLowerInvariant();
        var product = await _products.GetProductAsync(schema, name, ct).ConfigureAwait(false);
        if (product is null || product.Kind != DataProductKind.Procedure || product.Status != DataProductStatus.Active)
        {
            return ProcedureVisibility.Hidden("product");
        }

        var objectId = ProductSource.ObjectOf(schema, name);
        var stored = knownTables is not null && knownTables.TryGetValue(objectId, out var known)
            ? known
            : _tableRepository is not null
                ? await _tableRepository.GetTableMetadataAsync(objectId, ct).ConfigureAwait(false)
                : null;
        if (stored is null || !stored.Table.IsActive)
        {
            return ProcedureVisibility.Hidden("product");
        }

        var classes = ProductColumnClasses(definition);
        var columns = classes.Keys.Select(c => new TableColumn { TableId = stored.Table.Id, ColumnName = c }).ToList();
        var meta = stored with
        {
            Identifier = objectId,
            Columns = columns,
            ColumnClassifications = ClassificationMetadata.AssignPii(
                columns.Where(c => classes[c.ColumnName] != ProductColumnClass.NonPii), Autheris.Domain.Model.ClassificationSource.Product)
        };

        var secContext = Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(user, clientIp: ResolveClientIp(user));
        var request = new AccessRequest(secContext, meta, definition.Mode == ProcedureMode.Write ? AccessOperation.ExecuteWrite : AccessOperation.Execute, AccessTransport.Procedure);
        var decision = await _accessDecisionPoint!.DecideAsync(request, ct).ConfigureAwait(false);
        if (!decision.IsAllowed || !string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql))
        {
            return ProcedureVisibility.Hidden("product");
        }

        var decisions = new Dictionary<string, TableDecision>(StringComparer.OrdinalIgnoreCase) { [objectId.ToQualifiedName()] = (decision, meta, null) };
        return new ProcedureVisibility(true, string.Empty, decisions, product);
    }

    /// <summary>Product column classes: every declared output is <c>PiiMasked</c> unless the procedure declares it clear-eligible.</summary>
    private static Dictionary<string, ProductColumnClass> ProductColumnClasses(ProcedureDefinition definition)
    {
        var clearEligible = new HashSet<string>(definition.ClearedResultColumns, StringComparer.OrdinalIgnoreCase);
        var classes = new Dictionary<string, ProductColumnClass>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in definition.DeclaredOutputs)
        {
            classes[column] = clearEligible.Contains(column) ? ProductColumnClass.PiiClearEligible : ProductColumnClass.PiiMasked;
        }

        return classes;
    }

    /// <summary>Result governance of a product: only declared output columns leave, each in the state its class and the product grant allow.</summary>
    private GovernedProcedureOutput GovernProductResult(
        ProcedureDefinition definition,
        RawProcedureResult raw,
        Dictionary<string, TableDecision> decisions)
    {
        var (decision, meta, _) = decisions.Values.Single();
        var hasOwnerGrant = decision.Grants.Any(static g => g.Source == GrantSourceKind.Owner);
        var classes = ProductColumnClasses(definition);
        var plan = new List<(int Index, string Name, ColumnAccessLevel Level, MaskingRule? Rule)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < raw.Columns.Count; i++)
        {
            var column = raw.Columns[i];
            if (string.IsNullOrWhiteSpace(column))
            {
                continue;
            }

            if (!seen.Add(column))
            {
                throw new InvalidOperationException("The procedure returned duplicate column names; the result cannot be governed.");
            }

            if (!classes.TryGetValue(column, out var columnClass))
            {
                continue; // undeclared column: never exposed
            }

            var effectiveLevel = decision.GetEffectiveColumnAccess(column, meta);
            var level = hasOwnerGrant
                ? effectiveLevel
                : ProductColumnAccess.Resolve(columnClass, effectiveLevel);
            if (level == ColumnAccessLevel.Deny)
            {
                continue;
            }

            MaskingRule? rule = null;
            if (level == ColumnAccessLevel.Mask)
            {
                rule = Autheris.Application.Policy.Enforcement.InMemoryColumnMask.EffectiveRule(
                    decision, meta, column, _options.Value.DataMasking?.HmacKeyId);
            }

            plan.Add((i, column, level, rule));
        }

        var rows = new List<IReadOnlyDictionary<string, object?>>(raw.Rows.Count);
        foreach (var row in raw.Rows)
        {
            var output = new Dictionary<string, object?>(plan.Count, StringComparer.Ordinal);
            foreach (var (index, columnName, level, rule) in plan)
            {
                object? value = row[index];
                output[columnName] = level == ColumnAccessLevel.Mask
                    ? (_masking != null && rule != null ? _masking.MaskValue(columnName, value, rule) : null)
                    : value;
            }

            rows.Add(output);
        }

        return BuildGovernedOutput(
            definition,
            raw,
            plan.Select(p => (p.Index, p.Name, p.Level)).ToList(),
            rows);
    }

    /// <summary>A write procedure runs only as a product, on REST, MCP or WebSQL, for a caller whose token permits writes.</summary>
    private static bool WriteCallAllowed(ProcedureDefinition definition, ClaimsPrincipal user) =>
        definition.Mode == ProcedureMode.Write &&
        IsProduct(definition) &&
        ProcedureCallScope.Transport is ProcedureCallTransport.Rest or ProcedureCallTransport.Mcp or ProcedureCallTransport.WebSql &&
        !Autheris.Domain.Security.TokenAccessScope.IsReadOnly(user);

    private const int MaxWriteStringLength = 4096;

    private static readonly TimeSpan OutcomeAuditTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Records the outcome of a write that already ran. The call has left the database, so the record is written under its own short bound,
    /// not under the caller's token (which may be cancelled), and a failing audit store is logged instead of turning a completed write into an
    /// error the caller would retry.
    /// </summary>
    private async Task AuditOutcomeAfterCallAsync(string decision, ProcedureDefinition definition, Sid userSid, object details, string traceId)
    {
        using var bound = new CancellationTokenSource(OutcomeAuditTimeout);
        try
        {
            await AuditAsync("PROCEDURE_WRITE_OUTCOME", decision, definition, userSid, details, traceId, bound.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger?.LogError("The outcome audit of write procedure '{Procedure}' failed with {ExceptionType} (trace {TraceId}).", definition.ProcedureName, ex.GetType().Name, traceId);
        }
    }

    /// <summary>
    /// Runs the write procedure of a product after the execute-write decision. The intent is on record before the call and the outcome after
    /// it (parameter names and counts only, never a value); an audit failure before the call aborts it. A write procedure returns no rows.
    /// </summary>
    private async Task<GovernedProcedureResult> ExecuteWriteProductAsync(
        ProcedureDefinition definition,
        Dictionary<string, object?> values,
        ProcedureVisibility visibility,
        ProcedureSecurityContext context,
        Sid userSid,
        string traceId,
        System.Diagnostics.Stopwatch sw,
        CancellationToken ct)
    {
        var product = visibility.Product ?? throw new InvalidOperationException("A write procedure is decided on its product.");

        // SQL Server rolls a call over the strictest cap back; Autheris cannot roll back a Databricks procedure, so a capped call is refused
        // there before any database access instead of running uncapped.
        var rowCap = ProcedureWriteRowCap.Strictest(visibility.Decisions.Values.Select(static d => d.Decision.WriteGrant));
        if (rowCap is not null &&
            ProcedureConnectionProvider.TryResolveDialect(_options.Value, definition, out var dialect) &&
            dialect == DatabaseDialect.Databricks)
        {
            RecordProcedureUsage(definition, userSid, Autheris.Application.Usage.UsageOutcome.DenyAccess, 0, false);
            await AuditAsync("PROCEDURE_DENIED", "DENY", definition, userSid,
                new { reason = ProcedureWriteRowCap.UnenforceableReason, productId = product.Id }, traceId, ct).ConfigureAwait(false);
            throw ProcedureWriteRowCap.Unenforceable();
        }
        if (values.Count > definition.Parameters.Count ||
            values.Values.Any(static v => v is string text && text.Length > MaxWriteStringLength))
        {
            throw new ArgumentException("Invalid parameter.");
        }

        var acquired = await ProductWriteRateLimiter.TryAcquireAsync(_clusterState, product.Id, TimeProvider.System.GetUtcNow(), ct).ConfigureAwait(false);
        if (acquired is null)
        {
            // fail closed: without a shared counter no write runs
            RecordProcedureUsage(definition, userSid, Autheris.Application.Usage.UsageOutcome.DenyOther, 0, false);
            await AuditAsync("PROCEDURE_THROTTLED", "DENY", definition, userSid, new { reason = "write-rate-unavailable", productId = product.Id }, traceId, ct).ConfigureAwait(false);
            throw new ProcedureUnavailableException(UnavailableMessage);
        }

        if (!acquired.Value)
        {
            RecordProcedureUsage(definition, userSid, Autheris.Application.Usage.UsageOutcome.DenyRateLimit, 0, false);
            await AuditAsync("PROCEDURE_THROTTLED", "DENY", definition, userSid, new { reason = "write-rate", productId = product.Id }, traceId, ct).ConfigureAwait(false);
            throw new Autheris.Domain.Exceptions.GatewayThrottledException(ProductWriteRateLimiter.WindowSeconds);
        }

        var names = values.Keys.Order(StringComparer.OrdinalIgnoreCase).ToArray();
        await AuditAsync("PROCEDURE_WRITE_INTENT", "ALLOW", definition, userSid,
            new { productId = product.Id, definitionHash = product.DefinitionHash, parameterNames = names, parameterCount = names.Length }, traceId, ct).ConfigureAwait(false);

        ProcedureWriteOutcome outcome;
        try
        {
            outcome = await _invoker.ExecuteWriteAsync(definition, values, context, rowCap, ct).ConfigureAwait(false);
        }
        catch (ProcedureWriteRowCapExceededException cex)
        {
            RecordProcedureUsage(definition, userSid, Autheris.Application.Usage.UsageOutcome.DenyAccess, 0, false);
            await AuditAsync("PROCEDURE_WRITE_OUTCOME", "DENY", definition, userSid, ProcedureWriteRowCap.ExceededDetails(product, cex), traceId, ct).ConfigureAwait(false);
            throw ProcedureWriteRowCap.Exceeded();
        }
        catch (ProcedureBusinessException bex)
        {
            var mapped = definition.ErrorCodes.FirstOrDefault(e =>
                (e.Number is not null && e.Number == bex.ErrorNumber) || (e.SqlState is not null && e.SqlState == bex.SqlState));
            RecordProcedureUsage(definition, userSid, Autheris.Application.Usage.UsageOutcome.DenyOther, 0, false);
            await AuditAsync("PROCEDURE_WRITE_OUTCOME", "DENY", definition, userSid,
                new { productId = product.Id, definitionHash = product.DefinitionHash, outcome = "rejected", mappedCode = mapped?.Code }, traceId, ct).ConfigureAwait(false);
            throw new ProcedureBusinessException(bex.ErrorNumber, bex.SqlState, traceId, mapped?.Code, mapped?.Message);
        }
        catch (OperationCanceledException)
        {
            // the call may have committed before the token fired: the outcome is on record as unknown, written under its own bound
            await AuditOutcomeAfterCallAsync("DENY", definition, userSid,
                new { productId = product.Id, definitionHash = product.DefinitionHash, outcome = "unknown", parameterCount = names.Length }, traceId).ConfigureAwait(false);
            throw;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger?.LogError("Write procedure '{Procedure}' failed with {ExceptionType} (trace {TraceId}).", definition.ProcedureName, ex.GetType().Name, traceId);
            RecordProcedureUsage(definition, userSid, Autheris.Application.Usage.UsageOutcome.Error, 0, false);
            await AuditAsync("PROCEDURE_WRITE_OUTCOME", "DENY", definition, userSid,
                new { productId = product.Id, definitionHash = product.DefinitionHash, outcome = "failed", reason = ex.GetType().Name }, traceId, ct).ConfigureAwait(false);
            throw;
        }

        var affected = (int)Math.Clamp(outcome.RowsAffected ?? 0, 0, int.MaxValue);
        await AuditOutcomeAfterCallAsync("ALLOW", definition, userSid,
            new
            {
                productId = product.Id,
                definitionHash = product.DefinitionHash,
                outcome = "completed",
                rowsAffected = outcome.RowsAffected,
                durationMs = sw.ElapsedMilliseconds,
                parameterCount = names.Length
            }, traceId).ConfigureAwait(false);
        RecordProcedureUsage(definition, userSid, Autheris.Application.Usage.UsageOutcome.Allow, affected, true,
            ExtractDecisionGrants(visibility.Decisions.Values.Select(d => d.Decision)));
        return new GovernedProcedureResult(
            [],
            [],
            affected,
            false,
            sw.ElapsedMilliseconds,
            DatasetFacts: BuildDatasetFacts(visibility.Decisions));
    }
}
