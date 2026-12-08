namespace Autheris.Tests.Unit.Policy.Explain;

using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Security;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>Real step-up enforcer and approval service over a classified table, for the trace service contributor tests.</summary>
internal sealed class StepUpFixture
{
    internal StepUpFixture(bool enabled = true, Autheris.Application.Audit.IAuditWriter? audit = null)
    {
        Options = Microsoft.Extensions.Options.Options.Create(new GatewayOptions { HitLStepUp = new HitLStepUpOptions { Enabled = enabled } });
        Approvals = new HitLStepUpApprovalService(Options, NullLogger<HitLStepUpApprovalService>.Instance);
        Enforcer = new HitLStepUpEnforcer(Options, Approvals, auditWriter: audit, logger: NullLogger<HitLStepUpEnforcer>.Instance);
    }

    internal IOptions<GatewayOptions> Options { get; }

    internal HitLStepUpApprovalService Approvals { get; }

    internal HitLStepUpEnforcer Enforcer { get; }

    internal static TableMetadata Sensitive() => TraceFixtures.Table("id", "ssn") with
    {
        ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>
        {
            ["ssn"] = [new ColumnClassification { TableColumnId = "ssn", Code = ClassificationScopes.PiiSpecialCode, Source = "TEST" }]
        }
    };

    internal static ClaimsPrincipal Principal(params string[] scopes) =>
        new(new ClaimsIdentity([new Claim("scope", string.Join(' ', scopes))], "test"));

    internal static HitLStepUpTableTarget Target(TableMetadata table) =>
        new(table.Identifier, TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear)), table);
}

/// <summary>Tier resolver that always answers one subject and quota policy.</summary>
internal sealed class FixedTierResolver : Autheris.Application.State.Caching.Interfaces.IClientTierResolver
{
    public System.Threading.Tasks.Task<Autheris.Application.State.Caching.Interfaces.ClientQuotaContext> ResolveAsync(
        ClaimsPrincipal? principal, string? apiKey, string? clientIp, System.Threading.CancellationToken ct = default) =>
        System.Threading.Tasks.Task.FromResult(new Autheris.Application.State.Caching.Interfaces.ClientQuotaContext(
            "sid-1", ClientTier.Standard, ClientQuotaPolicy.ForTier(ClientTier.Standard)));
}

/// <summary>Rate limiter that records which operations were called; every operation is a quota mutation or read of the counters.</summary>
internal sealed class RecordingRateLimiter : Autheris.Application.Common.Interfaces.IRateLimiterService
{
    private readonly List<string> _calls = [];

    internal IReadOnlyList<string> Calls => _calls;

    private System.Threading.Tasks.Task<T> Record<T>(string name, T result)
    {
        _calls.Add(name);
        return System.Threading.Tasks.Task.FromResult(result);
    }

    public System.Threading.Tasks.Task<Autheris.Application.Common.Interfaces.RateLimitResult> CheckPreAuthIpAsync(string ip, PreAuthIpRateLimitOptions options, System.Threading.CancellationToken ct = default) =>
        Record(nameof(CheckPreAuthIpAsync), new Autheris.Application.Common.Interfaces.RateLimitResult(true, 0));

    public System.Threading.Tasks.Task<Autheris.Application.Common.Interfaces.RateLimitResult> CheckPostAuthSidAsync(string sid, PostAuthSidRateLimitOptions options, System.Threading.CancellationToken ct = default) =>
        Record(nameof(CheckPostAuthSidAsync), new Autheris.Application.Common.Interfaces.RateLimitResult(true, 0));

    public System.Threading.Tasks.Task<CostQuotaResult> CheckCostQuotaAsync(string key, int requestedCost, ClientQuotaPolicy policy, System.Threading.CancellationToken ct = default) =>
        Record(nameof(CheckCostQuotaAsync), new CostQuotaResult(true, 0, 0));

    public System.Threading.Tasks.Task<CostQuotaResult> ReserveCostQuotaAsync(string key, int reservedCost, ClientQuotaPolicy policy, System.Threading.CancellationToken ct = default) =>
        Record(nameof(ReserveCostQuotaAsync), new CostQuotaResult(true, 0, 0));

    public System.Threading.Tasks.Task<CostQuotaResult> SettleCostQuotaAsync(string key, int reservedCost, int actualCost, ClientQuotaPolicy policy, System.Threading.CancellationToken ct = default) =>
        Record(nameof(SettleCostQuotaAsync), new CostQuotaResult(true, 0, 0));

    public System.Threading.Tasks.Task<Autheris.Application.Common.Interfaces.CallerBucketState?> GetBucketStateAsync(string key, ClientQuotaPolicy policy, System.Threading.CancellationToken ct = default) =>
        Record<Autheris.Application.Common.Interfaces.CallerBucketState?>(nameof(GetBucketStateAsync), null);

    public System.Threading.Tasks.Task<Autheris.Application.Common.Interfaces.CallerBucketState?> GetBucketStateAsync(string key, System.Threading.CancellationToken ct = default) =>
        Record<Autheris.Application.Common.Interfaces.CallerBucketState?>(nameof(GetBucketStateAsync), null);
}
