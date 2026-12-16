namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Model;

public sealed class InMemoryProcedureRegistry : IProcedureRegistry
{
    private readonly ConcurrentDictionary<string, RegisteredProcedure> _items = new(StringComparer.OrdinalIgnoreCase);

    public void Register(ProcedureDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        // A (re)registered declaration is always Pending until the validator confirms it (fail-closed).
        _items[definition.Name] = new RegisteredProcedure(definition, ProcedureState.Pending, null, null, null);
    }

    public bool TryGet(string name, out RegisteredProcedure? procedure)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            procedure = null;
            return false;
        }

        return _items.TryGetValue(name, out procedure);
    }

    public IReadOnlyList<RegisteredProcedure> GetAll() => [.. _items.Values];

    public bool Unregister(string name) =>
        !string.IsNullOrWhiteSpace(name) && _items.TryRemove(name, out _);

    private static DateTimeOffset UtcNow() => DateTimeOffset.UtcNow;

    private static RegisteredProcedure Activate(RegisteredProcedure current, ProcedureValidationResult validation) =>
        current with
        {
            State = ProcedureState.Active,
            Validation = validation,
            ValidatedAt = UtcNow(),
            DisabledReason = null
        };

    private static RegisteredProcedure Disable(RegisteredProcedure current, string reason) =>
        current with
        {
            State = ProcedureState.Disabled,
            ValidatedAt = UtcNow(),
            DisabledReason = reason
        };

    public void MarkActive(string name, ProcedureValidationResult validation)
    {
        ArgumentNullException.ThrowIfNull(validation);
        _items.AddOrUpdate(
            name,
            _ => throw new KeyNotFoundException(name),
            (_, current) => Activate(current, validation));
    }

    public void MarkDisabled(string name, string reason) =>
        _items.AddOrUpdate(
            name,
            _ => throw new KeyNotFoundException(name),
            (_, current) => Disable(current, reason));

    public bool TryMarkActive(ProcedureDefinition expected, ProcedureValidationResult validation)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(validation);
        return TryUpdate(expected, current => Activate(current, validation));
    }

    public bool TryMarkActive(ProcedureDefinition expected, ProcedureDefinition replacement, ProcedureValidationResult validation)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(replacement);
        ArgumentNullException.ThrowIfNull(validation);
        if (!string.Equals(expected.Name, replacement.Name, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return TryUpdate(expected, current => Activate(current with { Definition = replacement }, validation));
    }

    public bool TryMarkDisabled(ProcedureDefinition expected, string reason)
    {
        ArgumentNullException.ThrowIfNull(expected);
        return TryUpdate(expected, current => Disable(current, reason));
    }

    public bool TryMarkPending(ProcedureDefinition expected, string reason)
    {
        ArgumentNullException.ThrowIfNull(expected);
        return TryUpdate(expected, current => current with
        {
            State = ProcedureState.Pending,
            ValidatedAt = null,
            DisabledReason = reason
        });
    }

    private bool TryUpdate(ProcedureDefinition expected, Func<RegisteredProcedure, RegisteredProcedure> update)
    {
        while (_items.TryGetValue(expected.Name, out var current))
        {
            if (!ReferenceEquals(current.Definition, expected))
            {
                return false; // replaced (hot reload) or a different declaration with the same name
            }

            if (_items.TryUpdate(expected.Name, update(current), current))
            {
                return true;
            }
        }

        return false;
    }
}
