namespace Autheris.Application.Procedures.Interfaces;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>
/// Governance-store persistence for Git-synchronized <c>*.proc.yaml</c> procedure declarations.
/// </summary>
public interface IProcedureDefinitionRepository
{
    Task<SyncedProcedureDefinition?> GetAsync(TenantId tenantId, string name, CancellationToken ct = default);

    Task<IReadOnlyList<SyncedProcedureDefinition>> ListActiveAsync(CancellationToken ct = default);

    Task UpsertAsync(SyncedProcedureDefinition definition, CancellationToken ct = default);

    Task DeactivateByProductAsync(
        TenantId tenantId,
        string productSchema,
        string productName,
        string commitSha,
        DateTimeOffset updatedAt,
        CancellationToken ct = default);

    /// <summary>Compensating rollback for a failed sync apply: removes a newly inserted procedure declaration.</summary>
    Task DeleteAsync(TenantId tenantId, string name, CancellationToken ct = default) => Task.CompletedTask;
}

/// <summary>No-op fallback used when no SQL governance store is configured.</summary>
public sealed class EmptyProcedureDefinitionRepository : IProcedureDefinitionRepository
{
    public static readonly EmptyProcedureDefinitionRepository Instance = new();

    private EmptyProcedureDefinitionRepository()
    {
    }

    public Task<SyncedProcedureDefinition?> GetAsync(TenantId tenantId, string name, CancellationToken ct = default) =>
        Task.FromResult<SyncedProcedureDefinition?>(null);

    public Task<IReadOnlyList<SyncedProcedureDefinition>> ListActiveAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<SyncedProcedureDefinition>>([]);

    public Task UpsertAsync(SyncedProcedureDefinition definition, CancellationToken ct = default) =>
        Task.CompletedTask;

    public Task DeactivateByProductAsync(
        TenantId tenantId,
        string productSchema,
        string productName,
        string commitSha,
        DateTimeOffset updatedAt,
        CancellationToken ct = default) =>
        Task.CompletedTask;
}
