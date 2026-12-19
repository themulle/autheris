namespace Autheris.Tests.Unit.Identity;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Shouldly;
using Xunit;

public sealed class BasicAuthenticationSemaphoreTests
{
    [Fact]
    public async Task GetOrCreateSemaphore_ConcurrentCallsAcrossConfigChange_NeverThrowObjectDisposedException()
    {
        var tasks = new List<Task>(16);
        for (int i = 0; i < 16; i++)
        {
            int workerId = i;
            tasks.Add(Task.Run(async () =>
            {
                for (int iteration = 0; iteration < 50; iteration++)
                {
                    int limit = ((workerId + iteration) % 4) + 1;
                    var sem = BasicAuthenticationHandler.GetOrCreateSemaphore(limit);
                    await sem.WaitAsync();
                    try
                    {
                        await Task.Yield();
                    }
                    finally
                    {
                        sem.Release();
                    }
                }
            }));
        }

        await Should.NotThrowAsync(() => Task.WhenAll(tasks));
    }
}
