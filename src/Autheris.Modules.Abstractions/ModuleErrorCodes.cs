namespace Autheris.Modules.Abstractions;

/// <summary>
/// Error codes modules use in problem responses. Each value equals the host constant of the same name
/// (enforced by an architecture test).
/// </summary>
public static class ModuleErrorCodes
{
    public const string BadRequest = "BAD_REQUEST";
    public const string ResourceNotFound = "RESOURCE_NOT_FOUND";
    public const string ServiceUnavailable = "SERVICE_UNAVAILABLE";
    public const string AccessDenied = "ACCESS_DENIED";
    public const string InvalidJson = "INVALID_JSON";
    public const string MissingRequiredField = "MISSING_REQUIRED_FIELD";
    public const string PayloadTooLarge = "PAYLOAD_TOO_LARGE";
    public const string RateLimitExceeded = "RATE_LIMIT_EXCEEDED";
    public const string ContractImportRejected = "CONTRACT_IMPORT_REJECTED";
    public const string ContractImportConflict = "CONTRACT_IMPORT_CONFLICT";
    public const string ContractImportBusy = "CONTRACT_IMPORT_BUSY";
    public const string GlossaryImportRejected = "GLOSSARY_IMPORT_REJECTED";
    public const string GlossaryImportConflict = "GLOSSARY_IMPORT_CONFLICT";
    public const string GlossaryImportBusy = "GLOSSARY_IMPORT_BUSY";
    public const string MetadataProposalConflict = "METADATA_PROPOSAL_CONFLICT";
    public const string MetadataProposalSelectionChanged = "METADATA_PROPOSAL_SELECTION_CHANGED";
    public const string MetadataProposalsInterrupted = "METADATA_PROPOSALS_INTERRUPTED";
}
