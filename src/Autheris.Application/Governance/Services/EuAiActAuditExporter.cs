namespace Autheris.Application.Governance.Services;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Audit;
using Autheris.Domain.Model;

/// <summary>
/// F-AI-12-B: Implementation of EU AI Act Article 10 Compliance Certificate Exporter.
/// </summary>
public sealed class EuAiActAuditExporter : IEuAiActAuditExporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private readonly IAuditChainExportSource? _auditSource;
    private readonly IAuditLogRepository _auditRepo;

    public EuAiActAuditExporter(
        IAuditLogRepository auditRepo,
        IAuditChainExportSource? auditSource = null)
    {
        _auditRepo = auditRepo ?? throw new ArgumentNullException(nameof(auditRepo));
        _auditSource = auditSource;
    }

    public async Task<EuAiActArticle10Certificate> GenerateCertificateAsync(CancellationToken ct = default)
    {

        var certId = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;

        // 1. Fetch current audit chain tail hash via verified anchor
        var anchor = _auditSource?.GetVerifiedChainAnchor();
        if (anchor is null || string.IsNullOrWhiteSpace(anchor.EntryHash))
        {
            // Without a verified chain anchor the certificate would bind to nothing: none is issued.
            throw new AuditUnavailableException("No verified audit chain anchor is available.");
        }

        var effectiveTailHash = anchor.EntryHash;

        // 2. Lineage summary: the counts are not collected here, so none is stated.
        var lineageSummary = new AuditLineageSummary(
            TotalAuditEvents: null,
            TotalPerturbations: null,
            SmallCohortSuppressionCount: null
        );

        // 3. Compute cryptographic integrity seal over certificate payload bound to tail hash
        var sealInput = $"{certId}:{now:O}:{effectiveTailHash}";
        var sealHash = SHA256.HashData(Encoding.UTF8.GetBytes(sealInput));
        var integritySeal = Convert.ToHexStringLower(sealHash);

        return new EuAiActArticle10Certificate(
            CertificateId: certId,
            IssuedAtUtc: now,
            Specification: "EU AI Act Article 10 (Data Governance & Privacy-Preserving AI)",
            AuditLineage: lineageSummary,
            AuditChainTailHash: effectiveTailHash,
            IntegritySealSha256: integritySeal
        );
    }

    public string ExportCertificateToJson(EuAiActArticle10Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return JsonSerializer.Serialize(certificate, JsonOptions);
    }
}
