namespace Autheris.Domain.Model;

using System;

/// <summary>Stable origin values for persisted procedure declarations.</summary>
public static class SyncedProcedureOrigins
{
    public const string Git = "Git";
}

/// <summary>Stable lifecycle states for persisted procedure declarations.</summary>
public static class SyncedProcedureStates
{
    public const string Active = "Active";
    public const string Retired = "Retired";
}

/// <summary>
/// Persisted procedure declaration synchronized from Git so that every replica and every restart
/// can load and validate the declaration without a second copy in the local procedure directory.
/// </summary>
public sealed record SyncedProcedureDefinition(
    TenantId TenantId,
    string Name,
    string YamlContent,
    string YamlHash,
    string? DdlHash,
    string ProductSchema,
    string ProductName,
    string ProcedureName,
    string DataSource,
    string Origin,
    string State,
    string CommitSha,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);
