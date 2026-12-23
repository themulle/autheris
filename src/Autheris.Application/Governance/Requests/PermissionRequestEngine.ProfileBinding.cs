using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.ProfileAssignments;
using Autheris.Domain.Model;

namespace Autheris.Application.Governance.Requests;

public sealed partial class PermissionRequestEngine
{
    /// <summary>
    /// The context of a profile assignment request: it records the content of the profile at submission, so every approval decides on
    /// the content the approvers saw.
    /// </summary>
    private async Task<string?> BuildProfileContextAsync(Guid? profileId, CancellationToken ct)
    {
        if (profileId is not { } id || _accessProfileRepository is null)
        {
            return null;
        }

        var profile = await _accessProfileRepository.GetProfileAsync(id.ToString("D"), ct).ConfigureAwait(false);
        return profile is null
            ? null
            : JsonSerializer.Serialize(new ProfileAssignmentRequestContext(
                id, profile.Name, profile.MaskingMode, [], [], ProfileFingerprint: ProfileAssignmentSnapshots.Fingerprint(profile)));
    }

    /// <summary>Refuses an approval of a profile assignment whose profile content changed after the request was submitted.</summary>
    private async Task EnsureProfileUnchangedAsync(ConsentRequest req, CancellationToken ct)
    {
        if (req.RequestKind != ConsentRequestKind.ProfileAssignment || req.ProfileId is not { } profileId ||
            _accessProfileRepository is null || ProfileAssignmentSnapshots.ReadFingerprint(req) is not { } submitted)
        {
            return;
        }

        var profile = await _accessProfileRepository.GetProfileAsync(profileId.ToString("D"), ct).ConfigureAwait(false)
            ?? throw new ConsentDecisionException("NOT_FOUND", $"Access profile '{profileId:D}' was not found.", 404);
        if (!string.Equals(ProfileAssignmentSnapshots.Fingerprint(profile), submitted, StringComparison.Ordinal))
        {
            throw new ConsentDecisionException(
                "PROFILE_CHANGED",
                "The access profile changed after the request was submitted; the request must be submitted again.",
                409);
        }
    }
}
