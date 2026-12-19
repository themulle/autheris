namespace Autheris.Tests.Unit.Persistence;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

public sealed class NativeEnvironmentConcurrencyTests
{
    [Fact]
    public async Task Concurrent_Set_and_GetNative_do_not_corrupt_values()
    {
        var name = "AUTHERIS_TEST_NATIVE_ENV_" + Guid.NewGuid().ToString("N");
        var expected = new[] { "alpha-value-0001", "beta-value-00000002" };

        try
        {
            NativeEnvironment.Set(name, expected[0]);

            var writers = Enumerable.Range(0, 4).Select(w => Task.Run(() =>
            {
                for (var i = 0; i < 100; i++)
                {
                    NativeEnvironment.Set(name, expected[(w + i) % expected.Length]);
                }
            }));

            var readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
            {
                for (var i = 0; i < 200; i++)
                {
                    var value = NativeEnvironment.GetNative(name);
                    expected.ShouldContain(value);
                }
            }));

            await Task.WhenAll(writers.Concat(readers));
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, null);
        }
    }
}
