namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Constant-cost answer for a procedure name the caller may not learn about (unknown, foreign tenant, refused write): the visibility
/// stage runs against a placeholder that can never be visible, so such a name does the same identity, metadata, consent and grant
/// work as an existing procedure the caller holds no grant on (no existence timing oracle).
/// </summary>
public sealed partial class GovernedProcedureExecutionService
{
    private const string PlaceholderDomain = "autheris-placeholder";
    private const string PlaceholderSchema = "autheris";
    private const string PlaceholderTableName = "unknown_procedure";

    /// <summary>The reserved table identifier the placeholder governs; never answered from the catalog.</summary>
    internal static readonly TableIdentifier PlaceholderTable = new(PlaceholderDomain, PlaceholderSchema, PlaceholderTableName);

    /// <summary>
    /// Never registered, <see cref="ProcedureState.Disabled"/>, without validation, roles or product: even if it reached the executor
    /// it would be refused, and its visibility is forced to "not visible" in <see cref="EvaluateTableAsync(TableIdentifier, ClaimsPrincipal, Sid, TenantId, bool, bool, CancellationToken, IReadOnlyDictionary{TableIdentifier, TableMetadata}?)"/>.
    /// </summary>
    internal static readonly RegisteredProcedure UnknownProcedurePlaceholder = new(
        new ProcedureDefinition(
            Name: "<unknown>",
            Summary: string.Empty,
            ProcedureName: "<unknown>",
            Mode: ProcedureMode.Read,
            DataSource: PlaceholderDomain,
            Parameters: [],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: PlaceholderSchema + "." + PlaceholderTableName,
            ClearedResultColumns: [],
            RequiredRoles: [],
            TimeoutSeconds: 1),
        ProcedureState.Disabled,
        Validation: null,
        ValidatedAt: null,
        DisabledReason: "placeholder");

    private static readonly Guid PlaceholderTableId = new("6b1f3c2e-0d5a-4f7e-9a41-2c8e5d7b9f10");

    /// <summary>Fixed descriptor the decision point evaluates for the placeholder (one stable key for every cache it touches).</summary>
    private static readonly TableMetadata PlaceholderMetadata = new()
    {
        Identifier = PlaceholderTable,
        Table = new Table
        {
            Id = PlaceholderTableId,
            SourceName = PlaceholderDomain,
            SchemaName = PlaceholderSchema,
            TableName = PlaceholderTableName,
            DisplayName = PlaceholderTableName,
            IsActive = true,
        },
        Columns = [new TableColumn { TableId = PlaceholderTableId, ColumnName = "value" }],
    };

    /// <inheritdoc />
    public Task EvaluateUnknownAsync(ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
        EvaluateUnknownAsync(user, tenantId, knownTables: null, ct);

    /// <inheritdoc />
    public async Task EvaluateUnknownAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(user);

        // The result is discarded: the placeholder is never visible, and every caller answers "not found" regardless.
        _ = await EvaluateVisibilityAsync(UnknownProcedurePlaceholder, user, tenantId, traceId: null, ct, knownTables).ConfigureAwait(false);
    }

    private static bool IsPlaceholder(TableIdentifier tableId) => tableId.Equals(PlaceholderTable);
}
