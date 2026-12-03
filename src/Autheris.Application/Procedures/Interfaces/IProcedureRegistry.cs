namespace Autheris.Application.Procedures.Interfaces;

using System.Collections.Generic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>F-SQL-02: Registry of declared stored procedure endpoints and their validation state.</summary>
public interface IProcedureRegistry
{
    void Register(ProcedureDefinition definition);
    void Register(TenantId tenant, ProcedureDefinition definition) => Register(definition with { TenantId = tenant.Value });
    bool TryGet(string name, out RegisteredProcedure? procedure);
    bool TryGet(TenantId tenant, string name, out RegisteredProcedure? procedure) => TryGet(name, out procedure);
    IReadOnlyList<RegisteredProcedure> GetAll();

    /// <summary>Returns global procedures and procedures scoped to <paramref name="tenant"/>.</summary>
    IReadOnlyList<RegisteredProcedure> GetForTenant(TenantId tenant) => GetAll();

    bool Unregister(string name);
    bool Unregister(TenantId tenant, string name) => Unregister(name);
    void MarkActive(string name, ProcedureValidationResult validation);
    void MarkDisabled(string name, string reason);

    /// <summary>
    /// Review P-7: Activates the entry only if it still holds <paramref name="expected"/> (compare-and-swap). A definition
    /// that was replaced by hot reload during validation stays Pending and is validated in the next round.
    /// </summary>
    bool TryMarkActive(ProcedureDefinition expected, ProcedureValidationResult validation);

    /// <summary>Review P-7: Disables the entry only if it still holds <paramref name="expected"/>.</summary>
    bool TryMarkDisabled(ProcedureDefinition expected, string reason);

    /// <summary>Keeps or returns the entry to Pending with a reason if it still holds <paramref name="expected"/>.</summary>
    bool TryMarkPending(ProcedureDefinition expected, string reason) => false;
}
