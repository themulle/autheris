namespace Autheris.Application.Governance.Contracts;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The data contract engine over the persistent store. Contracts keep the enforcement mode they have: applying a contract never changes it
/// (a new contract starts in <see cref="ContractEnforcement.Warn"/>). Reads come from the snapshot of this replica; writes invalidate it at once.
/// The legacy response shape (<see cref="DataContract"/>) is derived from the stored contract: an assertion passes unless its latest result failed,
/// and an active contract with a failed assertion is reported as broken.
/// </summary>
public sealed class PersistentDataContractEngine(IDataContractStore store, IDataContractSnapshotProvider snapshots, TimeProvider? timeProvider = null) : IDataContractEngine
{
    private const string UnknownActor = "unknown";
    private const string LegacySource = "api";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly IDataContractStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly IDataContractSnapshotProvider _snapshots = snapshots ?? throw new ArgumentNullException(nameof(snapshots));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public Task RegisterContractAsync(DataContract contract, CancellationToken cancellationToken = default) =>
        RegisterContractAsync(contract, UnknownActor, cancellationToken);

    public async Task RegisterContractAsync(DataContract contract, string actor, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(contract);
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        var key = DataContractKeys.TableKey(contract.Table);
        var now = _time.GetUtcNow();

        for (var attempt = 0; attempt < 2; attempt++)
        {
            // A contract that is applied again keeps the enforcement mode it has.
            var existing = await _store.FindByTableKeyAsync(key, cancellationToken).ConfigureAwait(false)
                ?? await _store.FindByIdAsync(contract.Id, cancellationToken).ConfigureAwait(false);
            var stored = ToStored(contract, key, existing?.Enforcement ?? ContractEnforcement.Warn, existing?.ResultMaxAgeMinutes, actor, now);
            DataContractKeys.Validate(stored);

            var result = await _store.UpsertAsync(stored, expectedRowVersion: null, cancellationToken).ConfigureAwait(false);
            if (result.Status != ContractWriteStatus.Conflict)
            {
                _snapshots.Invalidate();
                return;
            }
        }

        throw new InvalidOperationException("The data contract was changed concurrently; apply it again.");
    }

    public async Task<DataContract?> GetContractAsync(TableIdentifier table, CancellationToken cancellationToken = default)
    {
        var snapshot = (await _snapshots.GetAsync(cancellationToken).ConfigureAwait(false)).RequireSnapshot();
        return snapshot.ByTableKey.TryGetValue(DataContractKeys.TableKey(table), out var stored) ? ToLegacy(stored) : null;
    }

    public async Task<IReadOnlyList<DataContract>> ListContractsAsync(CancellationToken cancellationToken = default)
    {
        var snapshot = (await _snapshots.GetAsync(cancellationToken).ConfigureAwait(false)).RequireSnapshot();
        return [.. snapshot.Contracts.OrderBy(c => c.TableKey, StringComparer.Ordinal).Select(ToLegacy)];
    }

    public async Task<bool> UpdateAssertionResultAsync(
        string contractId,
        string assertionId,
        bool isPassing,
        string? failureReason = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(contractId);
        ArgumentException.ThrowIfNullOrWhiteSpace(assertionId);

        var contract = await _store.FindByIdAsync(contractId, cancellationToken).ConfigureAwait(false);
        var assertion = contract?.Assertions.FirstOrDefault(a => string.Equals(a.AssertionId, assertionId, StringComparison.OrdinalIgnoreCase));
        if (contract is null || assertion is null)
        {
            return false;
        }

        var now = _time.GetUtcNow();
        var maxAge = TimeSpan.FromMinutes(contract.ResultMaxAgeMinutes ?? DataContractKeys.DefaultResultMaxAge.TotalMinutes);
        var reason = failureReason is { Length: > DataContractKeys.MaxReasonLength } ? failureReason[..DataContractKeys.MaxReasonLength] : failureReason;
        var outcome = await _store.RecordResultAsync(
            new ContractAssertionResult(contract.Id, assertion.AssertionId, isPassing, reason, LegacySource, Guid.NewGuid().ToString("D"), UnknownActor, now, now + maxAge),
            cancellationToken).ConfigureAwait(false);
        _snapshots.Invalidate();
        return outcome.Status != ContractResultStatus.NotFound;
    }

    public async Task<bool> IsTableHealthyAsync(TableIdentifier table, CancellationToken cancellationToken = default)
    {
        var view = await _snapshots.GetAsync(cancellationToken).ConfigureAwait(false);
        if (view.Snapshot is null)
        {
            return false; // the state cannot be read: a table is not reported healthy on a guess
        }

        // Tables without a contract are considered healthy.
        return !view.Snapshot.ByTableKey.TryGetValue(DataContractKeys.TableKey(table), out var stored) || ToLegacy(stored).IsHealthy;
    }

    private StoredContract ToStored(DataContract c, string key, ContractEnforcement enforcement, int? maxAgeMinutes, string actor, DateTimeOffset now)
    {
        var maxAge = TimeSpan.FromMinutes(maxAgeMinutes ?? DataContractKeys.DefaultResultMaxAge.TotalMinutes);
        var assertions = c.Assertions.Select(a => ToStoredAssertion(a, now, maxAge)).ToList();
        var sla = c.Sla is null ? null : JsonSerializer.Serialize(c.Sla, Json);
        var metadata = JsonSerializer.Serialize(new LegacyMetadata([.. c.SchemaColumns], c.OwnerTeam), Json);
        return new StoredContract(
            c.Id,
            key,
            c.Table.Domain,
            c.Table.Schema,
            c.Table.TableName,
            c.Version,
            c.Status,
            enforcement,
            assertions,
            actor,
            c.CreatedAt,
            now,
            ResultMaxAgeMinutes: maxAgeMinutes,
            SlaJson: sla,
            MetadataJson: metadata,
            ContentHash: Hash(c, assertions, sla, metadata));
    }

    private static StoredAssertion ToStoredAssertion(DataContractAssertion a, DateTimeOffset now, TimeSpan maxAge)
    {
        var rule = JsonSerializer.Serialize(new LegacyRule(a.Description, a.Expression, a.Threshold), Json);
        var reason = a.FailureReason is { Length: > DataContractKeys.MaxReasonLength } ? a.FailureReason[..DataContractKeys.MaxReasonLength] : a.FailureReason;

        // A payload that says nothing about a result leaves it unknown (the store keeps the result of an unchanged assertion).
        if (a.IsPassing && a.LastEvaluated is null)
        {
            return new StoredAssertion(a.Id, a.Type, a.Column, rule, AssertionSeverity.Critical);
        }

        var evaluated = a.LastEvaluated ?? now;
        return new StoredAssertion(
            a.Id, a.Type, a.Column, rule, AssertionSeverity.Critical,
            a.IsPassing ? AssertionState.Pass : AssertionState.Fail, a.IsPassing ? null : reason, evaluated, evaluated + maxAge);
    }

    private static string Hash(DataContract c, IReadOnlyList<StoredAssertion> assertions, string? sla, string metadata)
    {
        var canonical = JsonSerializer.Serialize(
            new
            {
                c.Version,
                Status = c.Status.ToString(),
                Table = DataContractKeys.TableKey(c.Table),
                Assertions = assertions.Select(a => new { a.AssertionId, Type = a.Type.ToString(), a.Column, a.RuleJson, Severity = a.Severity.ToString() }),
                Sla = sla,
                Metadata = metadata
            },
            Json);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    /// <summary>The legacy contract shape of a stored contract.</summary>
    public static DataContract ToLegacy(StoredContract s)
    {
        var assertions = s.Assertions.Select(a =>
        {
            var rule = ReadRule(a.RuleJson);
            return new DataContractAssertion(
                a.AssertionId,
                a.Type,
                rule.Description ?? rule.Name ?? string.Empty,
                a.Column,
                rule.Expression,
                rule.Threshold,
                IsPassing: a.State != AssertionState.Fail,
                FailureReason: a.State == AssertionState.Fail ? a.ReasonCode : null,
                LastEvaluated: a.EvaluatedAt);
        }).ToList();

        var metadata = ReadMetadata(s.MetadataJson);
        var anyFailed = s.Assertions.Any(a => a.State == AssertionState.Fail);
        var status = s.Status is DataContractStatus.Active or DataContractStatus.Broken
            ? anyFailed ? DataContractStatus.Broken : DataContractStatus.Active
            : s.Status;
        return new DataContract(
            s.Id,
            new TableIdentifier(s.DataSource, s.SchemaName, s.TableName),
            s.Version,
            status,
            metadata.SchemaColumns ?? [],
            assertions,
            ReadSla(s.SlaJson),
            metadata.OwnerTeam,
            s.CreatedAt,
            s.UpdatedAt);
    }

    private static LegacyRule ReadRule(string? json) => Read<LegacyRule>(json) ?? new LegacyRule(null, null, null);

    private static LegacyMetadata ReadMetadata(string? json) => Read<LegacyMetadata>(json) ?? new LegacyMetadata(null, null);

    private static DataContractSla? ReadSla(string? json) => Read<DataContractSla>(json);

    private static T? Read<T>(string? json) where T : class
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(json, Json);
        }
        catch (JsonException)
        {
            return null; // documentation fields of another writer never fail a read
        }
    }

    /// <param name="Name">The name an imported rule has in its document, when its id does not show it.</param>
    private sealed record LegacyRule(string? Description, string? Expression, string? Threshold, string? Name = null);

    private sealed record LegacyMetadata(string[]? SchemaColumns, string? OwnerTeam);
}
