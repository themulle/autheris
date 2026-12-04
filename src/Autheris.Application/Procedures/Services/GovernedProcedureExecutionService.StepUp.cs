using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

namespace Autheris.Application.Procedures.Services;

public sealed partial class GovernedProcedureExecutionService
{
    private readonly IHitLStepUpEnforcer? _hitlStepUpEnforcer;

    private async Task EnforceProcedureStepUpAsync(
        string procedureName,
        IReadOnlyDictionary<string, object?>? rawInputs,
        ClaimsPrincipal user,
        TenantId tenantId,
        Sid userSid,
        IReadOnlyDictionary<string, (TableAccessDecision Decision, TableMetadata Meta, IReadOnlySet<string>? SensitivityOnlyMasked)> decisions,
        CancellationToken ct)
    {
        if (_hitlStepUpEnforcer is null || decisions.Count == 0)
        {
            return;
        }

        var targets = new List<HitLStepUpTableTarget>(decisions.Count);
        foreach (var entry in decisions.Values)
        {
            targets.Add(new HitLStepUpTableTarget(entry.Meta.Identifier, entry.Decision, entry.Meta));
        }

        string canonicalArgs;
        try
        {
            canonicalArgs = rawInputs is { Count: > 0 }
                ? JsonSerializer.Serialize(rawInputs.OrderBy(static kv => kv.Key, System.StringComparer.Ordinal).ToDictionary(static kv => kv.Key, static kv => kv.Value))
                : "{}";
        }
        catch (Exception ex) when (ex is System.NotSupportedException or JsonException)
        {
            throw new System.ArgumentException("Invalid parameter.");
        }
        var payload = $"{procedureName.Trim().ToLowerInvariant()}|{canonicalArgs}";

        await _hitlStepUpEnforcer.EnforceAsync(
            new HitLStepUpRequest(
                Surface: "http:procedure",
                Principal: user,
                TenantId: tenantId.Value,
                RequesterSid: userSid.Value,
                Tables: targets,
                CanonicalPayload: payload),
            ct).ConfigureAwait(false);
    }
}
