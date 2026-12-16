namespace Autheris.Application.Procedures.Interfaces;

using System.Collections.Generic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>F-SQL-02: Registry of declared stored procedure endpoints and their validation state.</summary>
public interface IProcedureRegistry
{
    void Register(ProcedureDefinition definition);
    bool TryGet(string name, out RegisteredProcedure? procedure);
    IReadOnlyList<RegisteredProcedure> GetAll();

    /// <summary>Returns every registered procedure.</summary>
    IReadOnlyList<RegisteredProcedure> GetForTenant() => GetAll();

    bool Unregister(string name);
    void MarkActive(string name, ProcedureValidationResult validation);
    void MarkDisabled(string name, string reason);

    /// <summary>
    /// Review P-7: Activates the entry only if it still holds <paramref name="expected"/> (compare-and-swap). A definition
    /// that was replaced by hot reload during validation stays Pending and is validated in the next round.
    /// </summary>
    bool TryMarkActive(ProcedureDefinition expected, ProcedureValidationResult validation);

    /// <summary>
    /// Activates <paramref name="replacement"/> (the validated copy of <paramref name="expected"/>, same name) only if the entry still holds
    /// <paramref name="expected"/> (compare-and-swap).
    /// </summary>
    bool TryMarkActive(ProcedureDefinition expected, ProcedureDefinition replacement, ProcedureValidationResult validation) =>
        ReferenceEquals(expected, replacement) && TryMarkActive(expected, validation);

    /// <summary>Review P-7: Disables the entry only if it still holds <paramref name="expected"/>.</summary>
    bool TryMarkDisabled(ProcedureDefinition expected, string reason);

    /// <summary>Keeps or returns the entry to Pending with a reason if it still holds <paramref name="expected"/>.</summary>
    bool TryMarkPending(ProcedureDefinition expected, string reason) => false;
}
