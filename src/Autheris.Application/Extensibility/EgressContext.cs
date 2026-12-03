namespace Autheris.Application.Extensibility;

public sealed class EgressContext
{
    public required IngressContext IngressContext { get; init; }
    public int StatusCode { get; set; } = 200;
    public string? ResponseBodyText { get; set; }
    public ReadOnlyMemory<byte>? ResponseBytes { get; set; }
    public IDictionary<string, string> Headers { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public TimeSpan Elapsed { get; init; }
    public IDictionary<string, object?> Items => IngressContext.Items;

    /// <summary>
    /// Evaluation status observed from the request's audit/governance pipeline (for example <c>Evaluated</c>, <c>Denied</c>,
    /// <c>Error</c>, <c>Exempt</c>, or <c>NotEvaluated</c>).
    /// </summary>
    public string? GovernanceStatus { get; set; }

    /// <summary>Lineage digest produced during egress interception so callers can persist it in audit records.</summary>
    public string? AuditLineageHash { get; set; }
}
