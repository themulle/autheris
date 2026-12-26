namespace Autheris.Application.Federation.Services;

using System;
using System.Collections.Concurrent;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Federation.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Authorizes leaf values of governed subgraph types through <see cref="IAccessDecisionPoint"/> (transport <see cref="AccessTransport.Federation"/>).
/// A mapped type is read like its catalog table: the caller's decision for that table decides every field, no role is exempt, and
/// anything that cannot be decided (unknown table, failed decision, row-level restriction, field without column) never returns a clear value.
/// Registered per request scope; the decision of a type is made once per request.
/// </summary>
public sealed class SubgraphResultAuthorizer : ISubgraphResultAuthorizer
{
    private static readonly MaskingRule RedactRule = new() { RuleType = "REDACT", Replacement = "[REDACTED]" };

    private readonly IAccessDecisionPoint _decisionPoint;
    private readonly GovernedReadAuthorizer _readAuthorizer;
    private readonly ITableMetadataRepository _tables;
    private readonly ISubgraphResultMasker _masker;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<SubgraphResultAuthorizer> _logger;
    private readonly ConcurrentDictionary<string, Task<TypeAccess>> _decisions = new(StringComparer.Ordinal);
    private ClaimsPrincipal? _decidedFor;

    public SubgraphResultAuthorizer(
        IAccessDecisionPoint decisionPoint,
        ITableMetadataRepository tables,
        ISubgraphResultMasker masker,
        IOptions<GatewayOptions> options,
        ILogger<SubgraphResultAuthorizer> logger)
    {
        _decisionPoint = decisionPoint ?? throw new ArgumentNullException(nameof(decisionPoint));
        _tables = tables ?? throw new ArgumentNullException(nameof(tables));
        _masker = masker ?? throw new ArgumentNullException(nameof(masker));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _readAuthorizer = new GovernedReadAuthorizer(_decisionPoint, _options.Value);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public bool IsMappedType(string? typeName) =>
        !string.IsNullOrEmpty(typeName) && _options.Value.Federation.TypeMappings.ContainsKey(typeName);

    public async ValueTask<SubgraphLeafResult> AuthorizeLeafAsync(
        ClaimsPrincipal? principal,
        string typeName,
        string fieldName,
        string responseName,
        object? value,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(typeName);
        if (!_options.Value.Federation.TypeMappings.TryGetValue(typeName, out var mapping) || mapping is null)
        {
            return new SubgraphLeafResult(SubgraphLeafOutcome.AccessDenied, null);
        }

        var access = await GetTypeAccessAsync(principal, typeName, mapping, ct).ConfigureAwait(false);
        if (!access.Allowed || access.Decision is null || access.Metadata is null)
        {
            return new SubgraphLeafResult(SubgraphLeafOutcome.AccessDenied, null);
        }

        if (value is null)
        {
            return new SubgraphLeafResult(SubgraphLeafOutcome.Clear, null);
        }

        var column = ResolveColumn(mapping, fieldName, access.Metadata);
        if (column is null)
        {
            // A field of a governed type that maps to no column cannot be decided: it is never returned clear.
            return new SubgraphLeafResult(SubgraphLeafOutcome.Masked, _masker.ApplyMask(responseName, value, RedactRule));
        }

        switch (access.Decision.GetEffectiveColumnAccess(column.ColumnName, access.Metadata))
        {
            case ColumnAccessLevel.Clear:
                return new SubgraphLeafResult(SubgraphLeafOutcome.Clear, value);
            case ColumnAccessLevel.Mask:
            case ColumnAccessLevel.RowDependent:
                if (access.Decision.MaskingDisabled)
                {
                    return new SubgraphLeafResult(SubgraphLeafOutcome.Clear, value);
                }

                var rule = (access.Decision.ColumnPolicy?.MaskingRules ?? access.Metadata.ColumnMaskingRules).TryGetValue(column.ColumnName, out var configured) && configured != null
                    ? configured
                    : RedactRule;
                rule = Autheris.Application.Services.GatewayExecutionService.WithEffectiveHmacKeyId(rule, _options.Value.DataMasking?.HmacKeyId);

                return new SubgraphLeafResult(SubgraphLeafOutcome.Masked, _masker.ApplyMask(responseName, value, rule));
            default:
                return new SubgraphLeafResult(SubgraphLeafOutcome.ColumnDenied, null);
        }
    }

    private static TableColumn? ResolveColumn(FederatedTypeMapping mapping, string fieldName, TableMetadata metadata)
    {
        if (mapping.Fields is { Count: > 0 } fields && fields.TryGetValue(fieldName, out var mappedColumn))
        {
            return string.IsNullOrWhiteSpace(mappedColumn) ? null : metadata.GetColumn(mappedColumn.Trim());
        }

        return metadata.GetColumn(fieldName);
    }

    private Task<TypeAccess> GetTypeAccessAsync(ClaimsPrincipal? principal, string typeName, FederatedTypeMapping mapping, CancellationToken ct)
    {
        // The instance lives in one request scope; a second principal (never expected) is decided without the cache.
        var first = Interlocked.CompareExchange(ref _decidedFor, principal, null);
        if (principal is null || (first is not null && !ReferenceEquals(first, principal)))
        {
            return DecideTypeAsync(principal, typeName, mapping, ct);
        }

        return _decisions.GetOrAdd(typeName, _ => DecideTypeAsync(principal, typeName, mapping, ct));
    }

    private async Task<TypeAccess> DecideTypeAsync(ClaimsPrincipal? principal, string typeName, FederatedTypeMapping mapping, CancellationToken ct)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return TypeAccess.Denied;
        }

        if (!TryParseTable(mapping.Table, out var table))
        {
            _logger.LogWarning("Federated type {TypeName} has no valid catalog table mapping; its fields are denied.", typeName);
            return TypeAccess.Denied;
        }

        try
        {
            var metadata = await _tables.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
            if (metadata is null || !metadata.Table.IsActive)
            {
                return TypeAccess.Denied;
            }

            var subject = SecurityPrincipalContext.FromPrincipal(principal);
            var decision = await _readAuthorizer.DecideReadAsync(
                subject, metadata, AccessTransport.Federation, columns: null, ct).ConfigureAwait(false);

            // A row-level restriction cannot be enforced on rows a subgraph returned: the table is not readable through federation.
            if (!decision.IsAllowed ||
                decision.HasRowFilter ||
                decision.MandatoryRowPolicy is not null ||
                !string.IsNullOrWhiteSpace(decision.MandatoryRowPredicateSql))
            {
                return TypeAccess.Denied;
            }

            Autheris.Application.Policy.Protection.ProtectionClassReads.CountRead(decision);
            return new TypeAccess(true, decision, metadata);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Access decision for federated type {TypeName} failed; its fields are denied.", typeName);
            return TypeAccess.Denied;
        }
    }

    /// <summary>Parses <c>domain.schema.table</c>.</summary>
    public static bool TryParseTable(string? value, out TableIdentifier table)
    {
        table = default;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var parts = value.Trim().Split('.');
        return parts.Length == 3 && TableIdentifier.TryCreate(parts[0], parts[1], parts[2], out table);
    }

    private sealed record TypeAccess(bool Allowed, TableAccessDecision? Decision, TableMetadata? Metadata)
    {
        public static readonly TypeAccess Denied = new(false, null, null);
    }
}
