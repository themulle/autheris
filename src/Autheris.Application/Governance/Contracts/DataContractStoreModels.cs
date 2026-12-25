namespace Autheris.Application.Governance.Contracts;

using System;
using System.Collections.Generic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>How a contract acts on reads. <see cref="Block"/> is chosen per contract; the default of a new contract is <see cref="Warn"/>.</summary>
public enum ContractEnforcement
{
    Off = 0,
    Warn = 1,
    Block = 2
}

/// <summary>How much an assertion weighs. Only <see cref="Critical"/> assertions decide enforcement.</summary>
public enum AssertionSeverity
{
    Info = 0,
    Warning = 1,
    Critical = 2
}

/// <summary>The latest known result of an assertion. <see cref="Unknown"/> means no result was ever reported for the current definition.</summary>
public enum AssertionState
{
    Unknown = 0,
    Pass = 1,
    Fail = 2
}

/// <summary>One assertion with the definition and the latest result as the store keeps them.</summary>
/// <param name="AssertionId">Unique in its contract. Letter case does not distinguish ids; the store keeps the spelling of the first write.</param>
/// <param name="RuleJson">The rule as documentation (description, expression, threshold). The gateway never executes it.</param>
/// <param name="ReasonCode">A short code or text of the reporting system. It is never shown to readers of a table.</param>
/// <param name="ExpiresAt">The instant after which a passing result no longer counts.</param>
public sealed record StoredAssertion(
    string AssertionId,
    AssertionType Type,
    string? Column,
    string? RuleJson,
    AssertionSeverity Severity,
    AssertionState State = AssertionState.Unknown,
    string? ReasonCode = null,
    DateTimeOffset? EvaluatedAt = null,
    DateTimeOffset? ExpiresAt = null)
{
    /// <summary>True when the definition (not the result) equals the one of <paramref name="other"/>.</summary>
    public bool SameDefinition(StoredAssertion other) =>
        Type == other.Type
        && Severity == other.Severity
        && string.Equals(Column, other.Column, StringComparison.Ordinal)
        && string.Equals(RuleJson, other.RuleJson, StringComparison.Ordinal);

    /// <summary>
    /// The definition alone. A write that carries a stored contract forward states definitions and no results, so the store keeps the result it has, also one
    /// that was reported after the contract was read.
    /// </summary>
    public StoredAssertion WithoutResult() => this with { State = AssertionState.Unknown, ReasonCode = null, EvaluatedAt = null, ExpiresAt = null };
}

/// <summary>A data contract of one table as persisted: identity, enforcement, assertions with their latest results.</summary>
/// <param name="TableKey">The lower-case qualified name (<see cref="DataContractKeys.TableKey"/>); at most 512 characters.</param>
/// <param name="Status">The lifecycle written by the last apply. A contract with a failing assertion is reported as broken by the engine.</param>
/// <param name="ResultMaxAgeMinutes">How long a passing result counts; null uses <see cref="DataContractKeys.DefaultResultMaxAge"/>.</param>
/// <param name="RowVersion">Incremented by every write of the contract row; 0 on a contract that was not stored yet.</param>
public sealed record StoredContract(
    string Id,
    string TableKey,
    string DataSource,
    string SchemaName,
    string TableName,
    string Version,
    DataContractStatus Status,
    ContractEnforcement Enforcement,
    IReadOnlyList<StoredAssertion> Assertions,
    string UpdatedBy,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    string? SourceContractId = null,
    string? SourceObject = null,
    int? ResultMaxAgeMinutes = null,
    string? SlaJson = null,
    string? MetadataJson = null,
    string ContentHash = "",
    long RowVersion = 0);

/// <summary>One reported evaluation of one assertion (the unit of idempotency is contract, assertion, source and run).</summary>
public sealed record ContractAssertionResult(
    string ContractId,
    string AssertionId,
    bool Passed,
    string? ReasonCode,
    string Source,
    string RunId,
    string ReportedBy,
    DateTimeOffset EvaluatedAt,
    DateTimeOffset ExpiresAt);

/// <summary>A history row of a reported evaluation.</summary>
public sealed record ContractEvaluation(
    string Id,
    string ContractId,
    string AssertionId,
    bool Passed,
    string? ReasonCode,
    string Source,
    string RunId,
    string ReportedBy,
    DateTimeOffset EvaluatedAt);

/// <summary>All contracts at one generation of the contract state.</summary>
public sealed record ContractStoreSnapshot(long Generation, IReadOnlyList<StoredContract> Contracts);

public enum ContractWriteStatus
{
    Created,
    Updated,

    /// <summary>The expected row version did not match, or the table has a contract with another id. Nothing was written.</summary>
    Conflict
}

public sealed record ContractWriteResult(ContractWriteStatus Status, long Generation, long RowVersion);

public enum ContractResultStatus
{
    /// <summary>The result is now the latest one of the assertion.</summary>
    Applied,

    /// <summary>The result was kept as history only, because a newer result is stored.</summary>
    HistoryOnly,

    /// <summary>The same run was reported before; nothing changed.</summary>
    Duplicate,

    /// <summary>The contract or the assertion does not exist.</summary>
    NotFound
}

public sealed record ContractResultOutcome(ContractResultStatus Status, long Generation);

/// <summary>Identity and size rules of the contract store, shared by the engine and the store.</summary>
public static class DataContractKeys
{
    public const int MaxIdLength = 128;
    public const int MaxTableKeyLength = 512;
    public const int MaxSchemaLength = 256;
    public const int MaxDataSourceLength = 256;
    public const int MaxVersionLength = 64;
    public const int MaxAssertionIdLength = 128;
    public const int MaxColumnLength = 256;
    public const int MaxReasonLength = 256;
    public const int MaxSourceLength = 64;
    public const int MaxRunIdLength = 128;
    public const int MaxActorLength = 256;

    /// <summary>How long a passing result counts when the contract names no age.</summary>
    public static readonly TimeSpan DefaultResultMaxAge = TimeSpan.FromHours(24);

    /// <summary>The lower-case qualified name that identifies the contract of a table.</summary>
    public static string TableKey(TableIdentifier table) => table.ToString().ToLowerInvariant();

    /// <summary>Throws <see cref="ArgumentException"/> when a field is empty or longer than its column.</summary>
    public static void Validate(StoredContract contract)
    {
        ArgumentNullException.ThrowIfNull(contract);
        Require(contract.Id, MaxIdLength, "Id");
        Require(contract.TableKey, MaxTableKeyLength, "TableKey");
        if (!string.Equals(contract.TableKey, contract.TableKey.ToLowerInvariant(), StringComparison.Ordinal))
        {
            throw new ArgumentException("The table key must be lower case.", nameof(contract));
        }

        Require(contract.DataSource, MaxDataSourceLength, "DataSource");
        Require(contract.SchemaName, MaxSchemaLength, "SchemaName");
        Require(contract.TableName, MaxSchemaLength, "TableName");
        Require(contract.Version, MaxVersionLength, "Version");
        Require(contract.UpdatedBy, MaxActorLength, "UpdatedBy");
        Optional(contract.SourceContractId, 256, "SourceContractId");
        Optional(contract.SourceObject, 256, "SourceObject");
        if (contract.ResultMaxAgeMinutes is <= 0)
        {
            throw new ArgumentException("The result age must be positive.", nameof(contract));
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var assertion in contract.Assertions)
        {
            Require(assertion.AssertionId, MaxAssertionIdLength, "AssertionId");
            Optional(assertion.Column, MaxColumnLength, "Column");
            Optional(assertion.ReasonCode, MaxReasonLength, "ReasonCode");
            if (!seen.Add(assertion.AssertionId))
            {
                throw new ArgumentException("An assertion id occurs twice in one contract.", nameof(contract));
            }
        }
    }

    public static void Validate(ContractAssertionResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        Require(result.ContractId, MaxIdLength, "ContractId");
        Require(result.AssertionId, MaxAssertionIdLength, "AssertionId");
        Require(result.Source, MaxSourceLength, "Source");
        Require(result.RunId, MaxRunIdLength, "RunId");
        Require(result.ReportedBy, MaxActorLength, "ReportedBy");
        Optional(result.ReasonCode, MaxReasonLength, "ReasonCode");
    }

    private static void Require(string? value, int max, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > max)
        {
            throw new ArgumentException($"{name} is required and at most {max} characters.");
        }
    }

    private static void Optional(string? value, int max, string name)
    {
        if (value is { Length: > 0 } && value.Length > max)
        {
            throw new ArgumentException($"{name} is at most {max} characters.");
        }
    }
}
