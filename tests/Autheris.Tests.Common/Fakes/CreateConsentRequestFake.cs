using System;
using System.Data.Common;
using System.Threading.Tasks;
using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Fakes;

/// <summary>The create call of a faked approval repository: returns the request and runs the in-transaction follow-up of the overload, without a transaction.</summary>
public static class CreateConsentRequestFake
{
    public static async Task<ConsentRequest> RunAsync(object?[] args)
    {
        var request = (ConsentRequest)args[0]!;
        if (args.Length > 1 && args[1] is Func<DbTransaction?, ConsentRequest, Task> followUp)
        {
            await followUp(null, request).ConfigureAwait(false);
        }

        return request;
    }
}
