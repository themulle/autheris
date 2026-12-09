using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Autheris.Tests.Unit.Api;

internal static class ProblemBodyTestSupport
{
    public static async Task<string> BodyAsync(IResult result)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return await new StreamReader(ctx.Response.Body).ReadToEndAsync();
    }

    public static int StatusOf(IResult result) => result is IStatusCodeHttpResult s ? s.StatusCode ?? 200 : 200;
}
