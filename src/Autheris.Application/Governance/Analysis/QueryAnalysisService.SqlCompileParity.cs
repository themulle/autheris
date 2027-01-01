namespace Autheris.Application.Governance.Analysis;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Errors;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using TrinoSqlEngine.Ast.Emit;

public sealed partial class QueryAnalysisService
{
    private static readonly TimeSpan DryRunGroupResolutionLifetime = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Refusals that depend on the tables, columns and policies of the statement. They are reported next to the catalog stage (consent
    /// requests, unknown columns, output columns). Every other refusal concerns the statement itself and ends the item.
    /// </summary>
    private static readonly FrozenSet<string> TableLevelCompileCodes = new[]
    {
        "SQL_POLICY_DENIED",
        GovernedSqlErrorCodes.FilterOnMaskedColumn,
        GovernedSqlErrorCodes.AggregationOnMaskedColumn,
        "REQUIRED_FILTER_COLUMN_MISSING",
        "ROW_POLICY_EXPRESSION_NOT_ALLOWED",
        "TENANT_ID_COLLISION",
        GovernedSqlErrorCodes.EndpointDisabled,
        GovernedSqlErrorCodes.UnknownColumn
    }.ToFrozenSet(StringComparer.Ordinal);

    private sealed record SimulatedTargetResolution(
        ClaimsPrincipal EffectivePrincipal,
        ClaimsPrincipal DryRunCompilePrincipal,
        IReadOnlySet<Sid> ResolvedGroupSids);

    private async Task<SingleQueryAnalysisOutcome> AnalyzeSqlTextAsync(
        string sql,
        string queryName,
        ClaimsPrincipal effectivePrincipal,
        ClaimsPrincipal compilePrincipal,
        Sid effectiveSid,
        bool isAdmin,
        AnalysisScopeContext scopeContext,
        IReadOnlyList<Consent> activeConsents,
        IReadOnlyList<FieldSunsettingRule> sunsetRules,
        Dictionary<string, TableMetadata> tableLookup,
        string? compileDataSource,
        bool runCompileParity,
        StatementCost sqlCost,
        CancellationToken ct,
        TrinoSqlEngine.MaskedAggregateMode maskedAggregates = TrinoSqlEngine.MaskedAggregateMode.Refuse)
    {
        SqlCompileParityOutcome? compileOutcome = null;
        if (runCompileParity && _compileCheck is not null)
        {
            // The verdict of execution first: one dry run of the governed compile for the effective principal (or the resolved
            // dry-run principal when simulating a target). Anything it cannot classify is thrown (the analysis fails), never reported as valid.
            compileOutcome = maskedAggregates == TrinoSqlEngine.MaskedAggregateMode.Refuse
                ? await _compileCheck.CheckWithHintsAsync(sql, compilePrincipal, compileDataSource, scopeContext.IsReadOnly, ct).ConfigureAwait(false)
                : await _compileCheck.CheckWithHintsAsync(sql, compilePrincipal, compileDataSource, scopeContext.IsReadOnly, maskedAggregates, ct).ConfigureAwait(false);
            if (compileOutcome.Failure is { } compileFailure && !TableLevelCompileCodes.Contains(compileFailure.Code))
            {
                var rejected = new SingleQueryAnalysisOutcome();
                rejected.Diagnostics.Add(ToDiagnostic(compileFailure, queryName));
                return rejected;
            }
        }

        var outcome = await AnalyzeSqlTextCoreAsync(
            sql,
            queryName,
            effectivePrincipal,
            effectiveSid,
            isAdmin,
            scopeContext,
            activeConsents,
            sunsetRules,
            tableLookup,
            adHocStatement: runCompileParity,
            sqlCost: compileOutcome is { Failure: null, IndexHints.Count: > 0 } ? sqlCost with { IndexHints = compileOutcome.IndexHints } : sqlCost,
            ct).ConfigureAwait(false);

        if (compileOutcome is { Failure: null })
        {
            // The execution accepts the statement with its masked columns, so clear access to them can be requested but is not needed.
            for (var i = 0; i < outcome.MissingConsents.Count; i++)
            {
                outcome.MissingConsents[i] = outcome.MissingConsents[i] with { IsRequired = outcome.MissingConsents[i].Column is null };
            }

            outcome.Diagnostics.RemoveAll(static d => string.Equals(d.Code, QueryDiagnosticCodes.MaskedColumnInFilter, StringComparison.Ordinal));
            scopeContext.NestedReads.AddRange(SqlNestedColumnReads.Of(outcome.Statement, tableLookup));
        }

        if (compileOutcome?.Failure is { } failure)
        {
            if (!outcome.Diagnostics.Exists(d => string.Equals(d.Code, failure.Code, StringComparison.Ordinal)))
            {
                outcome.Diagnostics.Add(ToDiagnostic(failure, queryName));
            }
        }
        else if (compileOutcome is { IndexHints.Count: > 0 })
        {
            outcome.IndexHints.AddRange(compileOutcome.IndexHints);
        }

        return outcome;
    }

    /// <summary>
    /// Issue #1270: resolves a simulated target's groups the same way the identity pipeline resolves a real caller and mints a
    /// short-lived pipeline resolution marker strictly for the governed compile dry run. The returned principal never leaves
    /// <see cref="QueryAnalysisService"/> and never carries administrator or simulation roles.
    /// </summary>
    private async Task<SimulatedTargetResolution> ResolveSimulatedTargetForDryRunAsync(
        ClaimsPrincipal callerPrincipal,
        ClaimsPrincipal targetPrincipal,
        Sid targetSid,
        CancellationToken ct)
    {
        // A target that already carries a pipeline marker (e.g., an already-processed principal in group-gap analysis) keeps its
        // own pipeline status and group SIDs: a degraded or expired principal is never upgraded to complete.
        if (GroupResolutionClaims.HasPipelineMarker(targetPrincipal))
        {
            var sanitized = StripAdminAndSimulationRoles(targetPrincipal);
            var existingGroups = GroupResolutionClaims.Read(targetPrincipal, _timeProvider.GetUtcNow()) == GroupResolutionStatus.Complete
                ? (IReadOnlySet<Sid>)targetPrincipal.GetGroupSids()
                : new HashSet<Sid>();
            return new SimulatedTargetResolution(sanitized, sanitized, existingGroups);
        }

        var now = _timeProvider.GetUtcNow();
        var expiresAt = now.Add(DryRunGroupResolutionLifetime);
        var status = GroupResolutionStatus.Complete;
        var resolvedGroups = new HashSet<Sid>(targetPrincipal.GetGroupSids());

        var realm = ResolveSimulatedTargetRealm(callerPrincipal, targetSid);
        if (_groupSidResolver is not null && realm is not null &&
            realm.GroupSource is RealmGroupSource.Resolver or RealmGroupSource.None)
        {
            var scheme = targetPrincipal.Identity?.AuthenticationType ?? SimulatedTargetAuthenticationType;
            var resolution = await _groupSidResolver
                .ResolveAsync(targetPrincipal, realm, scheme, ct)
                .ConfigureAwait(false);
            status = resolution.Status;
            expiresAt = resolution.ExpiresAt;
            resolvedGroups.Clear();
            if (status == GroupResolutionStatus.Complete)
            {
                resolvedGroups.UnionWith(resolution.GroupSids);
            }
        }

        var effectivePrincipal = BuildSimulatedEvaluationPrincipal(targetPrincipal, resolvedGroups, status);
        var dryRunPrincipal = BuildDryRunSimulatedPrincipal(targetPrincipal, resolvedGroups, status, expiresAt);
        return new SimulatedTargetResolution(effectivePrincipal, dryRunPrincipal, resolvedGroups);
    }

    private static ClaimsPrincipal BuildSimulatedEvaluationPrincipal(
        ClaimsPrincipal targetPrincipal,
        IReadOnlySet<Sid> resolvedGroups,
        GroupResolutionStatus status)
    {
        var claims = new List<Claim>();
        foreach (var claim in targetPrincipal.Claims)
        {
            if (IsPipelineControlledClaim(claim.Type))
            {
                continue;
            }

            if (IsRoleClaimType(claim.Type) && IsAdminOrSimulationRole(claim.Value))
            {
                continue;
            }

            claims.Add(claim);
        }

        if (status == GroupResolutionStatus.Complete)
        {
            foreach (var groupSid in resolvedGroups)
            {
                claims.Add(IdentityClaimIssuers.CreateGroupSidClaim(groupSid.Value));
            }
        }

        return CreatePrincipalFromClaims(claims, SimulatedTargetAuthenticationType);
    }

    private IdentityRealm? ResolveSimulatedTargetRealm(ClaimsPrincipal callerPrincipal, Sid targetSid)
    {
        if (_realmRegistry is null)
        {
            return null;
        }

        var rawSubject = targetSid.Value;
        var sep = rawSubject.IndexOf('|', StringComparison.Ordinal);
        if (sep > 0)
        {
            var prefix = rawSubject[..sep].Trim();
            if (prefix.Length > 0 && _realmRegistry.TryGetRealm(prefix, out var prefixedRealm) && prefixedRealm is not null)
            {
                return prefixedRealm;
            }
        }

        var callerRealmId = callerPrincipal.FindFirst("autheris:realm")?.Value;
        if (!string.IsNullOrWhiteSpace(callerRealmId) &&
            _realmRegistry.TryGetRealm(callerRealmId.Trim(), out var callerRealm) &&
            callerRealm is not null)
        {
            return callerRealm;
        }

        return _realmRegistry.GetDefaultRealm()
            ?? (_realmRegistry.GetAllRealms() is { Count: 1 } single ? single[0] : null);
    }

    private static ClaimsPrincipal BuildDryRunSimulatedPrincipal(
        ClaimsPrincipal targetPrincipal,
        IReadOnlySet<Sid> resolvedGroups,
        GroupResolutionStatus status,
        DateTimeOffset expiresAt)
    {
        var claims = new List<Claim>();
        foreach (var claim in targetPrincipal.Claims)
        {
            if (IsPipelineControlledClaim(claim.Type))
            {
                continue;
            }

            if (IsRoleClaimType(claim.Type) && IsAdminOrSimulationRole(claim.Value))
            {
                continue;
            }

            claims.Add(claim);
        }

        if (status == GroupResolutionStatus.Complete)
        {
            foreach (var groupSid in resolvedGroups)
            {
                claims.Add(IdentityClaimIssuers.CreateGroupSidClaim(groupSid.Value));
            }
        }
        else
        {
            claims.Add(new Claim(RoleResolutionClaims.ClaimType, RoleResolutionClaims.Degraded, ClaimValueTypes.String, IdentityClaimIssuers.Pipeline));
        }

        claims.Add(GroupResolutionClaims.CreateStatus(status));
        claims.Add(GroupResolutionClaims.CreateExpiresAt(expiresAt));
        claims.Add(GroupResolutionClaims.CreateMarker());

        return CreatePrincipalFromClaims(claims, SimulatedTargetAuthenticationType);
    }

    private static ClaimsPrincipal StripAdminAndSimulationRoles(ClaimsPrincipal principal)
    {
        var hasDisallowed = principal.Claims.Any(static c => IsRoleClaimType(c.Type) && IsAdminOrSimulationRole(c.Value));
        if (!hasDisallowed)
        {
            return principal;
        }

        var filtered = principal.Claims.Where(static c => !(IsRoleClaimType(c.Type) && IsAdminOrSimulationRole(c.Value)));
        return CreatePrincipalFromClaims(filtered, principal.Identity?.AuthenticationType ?? SimulatedTargetAuthenticationType);
    }

    private static ClaimsPrincipal CreateScopeAnalysisPrincipal(ClaimsPrincipal source, string targetScope)
    {
        var claims = source.Claims
            .Where(c =>
                !Autheris.Domain.Security.TokenAccessScope.IsScopeClaimType(c.Type) &&
                !(IsRoleClaimType(c.Type) && IsAdminOrSimulationRole(c.Value)))
            .Append(new Claim("scp", targetScope));

        return CreatePrincipalFromClaims(claims, source.Identity?.AuthenticationType ?? "TargetScopeAnalysis");
    }

    private static bool IsPipelineControlledClaim(string claimType) =>
        string.Equals(claimType, GroupResolutionClaims.MarkerClaimType, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(claimType, GroupResolutionClaims.StatusClaimType, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(claimType, GroupResolutionClaims.ExpiresAtClaimType, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(claimType, RoleResolutionClaims.ClaimType, StringComparison.OrdinalIgnoreCase) ||
        GroupResolutionClaims.InboundGroupClaimTypes.Any(t => string.Equals(t, claimType, StringComparison.OrdinalIgnoreCase));

    private static bool IsRoleClaimType(string claimType) =>
        string.Equals(claimType, ClaimTypes.Role, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(claimType, "role", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(claimType, "roles", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(claimType, "gateway_role", StringComparison.OrdinalIgnoreCase);

    private static QueryValidationDiagnostic ToDiagnostic(SqlCompileParityFailure failure, string queryName) => new(
        failure.Code,
        failure.Message,
        QueryName: queryName,
        Column: string.Equals(failure.SubjectKind, SqlErrorSubject.ColumnName, StringComparison.Ordinal) ? failure.SubjectName : null,
        Location: failure.Line is { } line && failure.Column is { } column ? new QueryDiagnosticLocation(line, column) : null,
        Function: string.Equals(failure.SubjectKind, SqlErrorSubject.Function, StringComparison.Ordinal) ? failure.SubjectName : null,
        Construct: string.Equals(failure.SubjectKind, SqlErrorSubject.Construct, StringComparison.Ordinal) ? failure.SubjectName : null,
        Hint: failure.Hint,
        BlocksExecution: true);

    /// <summary>Statement the legacy parse refused although the compile did not: fixed message, no parser text.</summary>
    private static QueryValidationDiagnostic AdHocSyntaxDiagnostic(string queryName) => new(
        GovernedSqlErrorCodes.SyntaxError,
        GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.SyntaxError),
        QueryName: queryName,
        BlocksExecution: true);
}
