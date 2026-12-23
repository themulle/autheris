using System;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Fakes;

/// <summary>Creates a request together with its follow-up writes for in-memory repositories, which have no transaction.</summary>
public static class ConsentRequestCreation
{
    /// <summary>Creates the request, runs the follow-up without a transaction and removes the request again when the follow-up fails.</summary>
    public static async Task<ConsentRequest> CreateThenFollowUpAsync(
        IConsentApprovalRepository repository, ConsentRequest request, Func<DbTransaction?, ConsentRequest, Task> followUp, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(followUp);
        var created = await repository.CreateConsentRequestAsync(request, ct).ConfigureAwait(false);
        try
        {
            await followUp(null, created).ConfigureAwait(false);
        }
        catch
        {
            try
            {
                await repository.DeleteConsentRequestAsync(created.Id, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Preserve the original failure.
            }

            throw;
        }

        return created;
    }
}
