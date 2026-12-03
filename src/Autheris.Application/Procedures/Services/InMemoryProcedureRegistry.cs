namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed class InMemoryProcedureRegistry : IProcedureRegistry
{
    private readonly record struct RegistryKey(string TenantKey, string Name)
    {
        public bool Equals(RegistryKey other) =>
            string.Equals(TenantKey, other.TenantKey, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Name, other.Name, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode()
        {
            var h = new HashCode();
            h.Add(TenantKey, StringComparer.OrdinalIgnoreCase);
            h.Add(Name, StringComparer.OrdinalIgnoreCase);
            return h.ToHashCode();
        }
    }

    private readonly ConcurrentDictionary<string, RegisteredProcedure> _items = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<RegistryKey, RegisteredProcedure> _tenantItems = new();

    private static RegistryKey KeyFor(string tenantId, string name) =>
        new(tenantId.Trim(), name);

    public void Register(ProcedureDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        // A (re)registered declaration is always Pending until the validator confirms it (fail-closed).
        var entry = new RegisteredProcedure(definition, ProcedureState.Pending, null, null, null);
        if (string.IsNullOrWhiteSpace(definition.TenantId))
        {
            _items[definition.Name] = entry;
        }
        else
        {
            _tenantItems[KeyFor(definition.TenantId, definition.Name)] = entry;
        }
    }

    public void Register(TenantId tenant, ProcedureDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        var scoped = string.Equals(definition.TenantId, tenant.Value, StringComparison.Ordinal)
            ? definition
            : definition with { TenantId = tenant.Value };
        Register(scoped);
    }

    public bool TryGet(string name, out RegisteredProcedure? procedure)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            procedure = null;
            return false;
        }

        if (_items.TryGetValue(name, out procedure))
        {
            return true;
        }

        RegisteredProcedure? single = null;
        foreach (var kv in _tenantItems)
        {
            if (!string.Equals(kv.Key.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (single is not null)
            {
                // Fail closed when multiple tenants declare the same procedure name and no tenant scope was given.
                procedure = null;
                return false;
            }

            single = kv.Value;
        }

        procedure = single;
        return single is not null;
    }

    public bool TryGet(TenantId tenant, string name, out RegisteredProcedure? procedure)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            procedure = null;
            return false;
        }

        if (_items.TryGetValue(name, out procedure))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(tenant.Value) &&
            _tenantItems.TryGetValue(KeyFor(tenant.Value, name), out procedure))
        {
            return true;
        }

        procedure = null;
        return false;
    }

    public IReadOnlyList<RegisteredProcedure> GetAll() =>
        [.. _items.Values, .. _tenantItems.Values];

    public IReadOnlyList<RegisteredProcedure> GetForTenant(TenantId tenant)
    {
        if (string.IsNullOrWhiteSpace(tenant.Value))
        {
            return [.. _items.Values];
        }

        var trimmedTenant = tenant.Value.Trim();
        var result = new List<RegisteredProcedure>(_items.Count);
        result.AddRange(_items.Values);
        foreach (var kv in _tenantItems)
        {
            if (string.Equals(kv.Key.TenantKey, trimmedTenant, StringComparison.OrdinalIgnoreCase))
            {
                result.Add(kv.Value);
            }
        }

        return result;
    }

    public bool Unregister(string name) =>
        !string.IsNullOrWhiteSpace(name) && _items.TryRemove(name, out _);

    public bool Unregister(TenantId tenant, string name) =>
        !string.IsNullOrWhiteSpace(name) &&
        !string.IsNullOrWhiteSpace(tenant.Value) &&
        _tenantItems.TryRemove(KeyFor(tenant.Value, name), out _);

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
        if (_items.ContainsKey(name))
        {
            _items.AddOrUpdate(
                name,
                _ => throw new KeyNotFoundException(name),
                (_, current) => Activate(current, validation));
            return;
        }

        var key = ResolveUniqueTenantKeyOrThrow(name);
        _tenantItems.AddOrUpdate(
            key,
            _ => throw new KeyNotFoundException(name),
            (_, current) => Activate(current, validation));
    }

    public void MarkDisabled(string name, string reason)
    {
        if (_items.ContainsKey(name))
        {
            _items.AddOrUpdate(
                name,
                _ => throw new KeyNotFoundException(name),
                (_, current) => Disable(current, reason));
            return;
        }

        var key = ResolveUniqueTenantKeyOrThrow(name);
        _tenantItems.AddOrUpdate(
            key,
            _ => throw new KeyNotFoundException(name),
            (_, current) => Disable(current, reason));
    }

    private RegistryKey ResolveUniqueTenantKeyOrThrow(string name)
    {
        RegistryKey? found = null;
        foreach (var kv in _tenantItems)
        {
            if (!string.Equals(kv.Key.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (found.HasValue)
            {
                throw new KeyNotFoundException(name);
            }

            found = kv.Key;
        }

        return found ?? throw new KeyNotFoundException(name);
    }

    public bool TryMarkActive(ProcedureDefinition expected, ProcedureValidationResult validation)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(validation);
        return TryUpdate(expected, current => Activate(current, validation));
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
        if (string.IsNullOrWhiteSpace(expected.TenantId))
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

        var key = KeyFor(expected.TenantId, expected.Name);
        while (_tenantItems.TryGetValue(key, out var current))
        {
            if (!ReferenceEquals(current.Definition, expected))
            {
                return false;
            }

            if (_tenantItems.TryUpdate(key, update(current), current))
            {
                return true;
            }
        }

        return false;
    }
}
