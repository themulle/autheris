using System.Collections.Generic;
using Autheris.Domain.Options;

namespace Autheris.Api.Configuration;

/// <summary>
/// Settings that are accepted at startup but have no effect. Each one is reported once as a startup
/// warning, so an operator does not assume a setting is active where it is not.
/// </summary>
public static class InertOptionWarnings
{
    private static readonly CdcStreamConsumersOptions ConsumerDefaults = new();
    private static readonly CrossSourceOptions JoinDefaults = new();

    /// <summary>Returns one message per configured setting that is partly or fully inert.</summary>
    public static IReadOnlyList<string> Collect(GatewayOptions options)
    {
        System.ArgumentNullException.ThrowIfNull(options);
        var warnings = new List<string>();

        var workflow = options.Classification.Workflow;
        if (!workflow.Profiles.ContainsKey(workflow.ActiveProfile))
        {
            warnings.Add("Gateway:Classification:Workflow:ActiveProfile names no configured profile; the ENTERPRISE_HYBRID profile is used.");
        }

        var consumers = options.CdcStream.Consumers;
        if (consumers.MaxConsumersPerStream != ConsumerDefaults.MaxConsumersPerStream
            || consumers.MaxInFlight != ConsumerDefaults.MaxInFlight
            || consumers.MaxAttempts != ConsumerDefaults.MaxAttempts
            || consumers.MaxConsecutiveFailures != ConsumerDefaults.MaxConsecutiveFailures
            || consumers.HandlerTimeoutSeconds != ConsumerDefaults.HandlerTimeoutSeconds
            || consumers.MaxAbandonedHandlers != ConsumerDefaults.MaxAbandonedHandlers
            || consumers.IdentityMaxAgeDays != ConsumerDefaults.IdentityMaxAgeDays)
        {
            warnings.Add("Gateway:CdcStream:Consumers settings are validated but not used by any consumer; changing them has no effect.");
        }

        if (options.RateLimiting.PreAuthIpRateLimit.QueueLimit != 0)
        {
            warnings.Add("Gateway:RateLimiting:PreAuthIpRateLimit:QueueLimit has no effect: a request over the limit is refused, never queued.");
        }

        if (options.Webhooks.Subscriptions.Exists(static s => s.PropagateTraceContext))
        {
            warnings.Add("Gateway:Webhooks:Subscriptions:*:PropagateTraceContext has no effect: deliveries carry no trace context.");
        }

        if (options.CrossSource.MaxTablesPerSubtree != JoinDefaults.MaxTablesPerSubtree || options.WebSql.CrossSource.MaxTablesPerSubtree != JoinDefaults.MaxTablesPerSubtree)
        {
            warnings.Add("Gateway:CrossSource:MaxTablesPerSubtree and Gateway:WebSql:CrossSource:MaxTablesPerSubtree have no effect: joins are not pushed down to a source.");
        }

        return warnings;
    }
}
